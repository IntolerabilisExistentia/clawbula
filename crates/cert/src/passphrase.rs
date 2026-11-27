//! Passphrase input for encrypted CA private keys.
//!
//! - Interactive prompts read from `/dev/tty` with echo disabled rather than stdin,
//!   which may carry the key via `--ca-key -`. New passphrases are prompted twice
//!   until both entries match.
//! - Non-interactive callers can pass `--passphrase-file` (including `/dev/fd/N`),
//!   which reads the first line.
//! - Empty passphrases are rejected.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

// Maximum accepted passphrase length in bytes; longer inputs are rejected rather than truncated.
const MAX_LEN: usize = 1024;

pub type Passphrase = Zeroizing<Vec<u8>>;

/// Reads a new passphrase from `file`, or prompts twice on `/dev/tty` until they match.
pub fn new_passphrase(file: Option<&Path>, key: &Path) -> Result<Passphrase> {
    if let Some(file) = file {
        return from_file(file);
    }
    let mut tty = Tty::open()?;
    loop {
        let first = tty.ask(&prompt(key))?;
        if first.is_empty() {
            tty.say("The passphrase must not be empty. Try again.\n")?;
            continue;
        }
        let second = tty.ask("Enter same passphrase again: ")?;
        if first == second {
            return Ok(first);
        }
        tty.say("Passphrases do not match. Try again.\n")?;
    }
}

/// Reads an existing key's passphrase from `file`, or prompts once on `/dev/tty`.
pub fn passphrase(file: Option<&Path>, key: &Path) -> Result<Passphrase> {
    if let Some(file) = file {
        return from_file(file);
    }
    let p = Tty::open()?.ask(&prompt(key))?;
    ensure!(!p.is_empty(), "empty passphrase");
    Ok(p)
}

fn prompt(key: &Path) -> String {
    if key == Path::new("-") {
        "Enter passphrase for the CA key: ".to_string()
    } else {
        format!("Enter passphrase for {}: ", key.display())
    }
}

fn from_file(path: &Path) -> Result<Passphrase> {
    let ctx = || format!("reading the passphrase from {}", path.display());
    let mut data = Zeroizing::new(Vec::new());
    File::open(path)
        .with_context(ctx)?
        .take(MAX_LEN as u64 + 2)
        .read_to_end(&mut data)
        .with_context(ctx)?;
    let line = data.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    ensure!(
        line.len() <= MAX_LEN,
        "the passphrase in {} is longer than {MAX_LEN} bytes",
        path.display()
    );
    ensure!(
        !line.is_empty(),
        "the first line of {} is empty, not a passphrase",
        path.display()
    );
    Ok(Zeroizing::new(line.to_vec()))
}

struct Tty(File);

impl Tty {
    fn open() -> Result<Tty> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("no terminal to ask for the passphrase on (use --passphrase-file)")?;
        Ok(Tty(f))
    }

    fn say(&mut self, s: &str) -> Result<()> {
        self.0
            .write_all(s.as_bytes())
            .context("writing to the terminal")
    }

    fn ask(&mut self, prompt: &str) -> Result<Passphrase> {
        self.say(prompt)?;
        let line = {
            let _off = EchoOff::new(self.0.as_raw_fd())?;
            read_line(&mut self.0)
        };
        // Echo was disabled, so emit the newline manually after Enter.
        self.say("\n")?;
        line
    }
}

fn read_line(tty: &mut File) -> Result<Passphrase> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LEN));
    // Drain the rest of an overlong line so trailing bytes are not left for the shell.
    let mut too_long = false;
    let mut byte = [0u8; 1];
    loop {
        match tty.read(&mut byte) {
            Ok(0) => bail!("end of input at the passphrase prompt"),
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() == MAX_LEN => too_long = true,
            Ok(_) => line.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("reading from the terminal"),
        }
    }
    ensure!(!too_long, "the passphrase is longer than {MAX_LEN} bytes");
    Ok(line)
}

// Saved terminal settings for restoring echo from the signal handler.
static SAVED: OnceLock<(RawFd, libc::termios)> = OnceLock::new();

// Signals intercepted during prompting so terminal echo is restored before exiting.
const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

extern "C" fn restore_and_die(sig: libc::c_int) {
    // Only async-signal-safe calls here.
    if let Some((fd, t)) = SAVED.get() {
        unsafe { libc::tcsetattr(*fd, libc::TCSANOW, t) };
    }
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// RAII guard that disables terminal echo and installs signal handlers until dropped.
struct EchoOff {
    fd: RawFd,
    termios: libc::termios,
    old_actions: [libc::sigaction; SIGNALS.len()],
}

impl EchoOff {
    fn new(fd: RawFd) -> Result<EchoOff> {
        let mut termios = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
            return Err(std::io::Error::last_os_error()).context("reading terminal settings");
        }
        // All prompts in this process share the same `/dev/tty` and initial termios state.
        let _ = SAVED.set((fd, termios));
        let mut old_actions = [unsafe { std::mem::zeroed::<libc::sigaction>() }; SIGNALS.len()];
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = restore_and_die as *const () as libc::sighandler_t;
        for (sig, old) in SIGNALS.iter().zip(&mut old_actions) {
            unsafe { libc::sigaction(*sig, &action, old) };
        }
        let mut off = termios;
        off.c_lflag &= !(libc::ECHO | libc::ECHONL);
        let me = EchoOff {
            fd,
            termios,
            old_actions,
        };
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &off) } != 0 {
            return Err(std::io::Error::last_os_error()).context("turning terminal echo off");
        }
        Ok(me)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.termios);
            for (sig, old) in SIGNALS.iter().zip(&self.old_actions) {
                libc::sigaction(*sig, old, std::ptr::null_mut());
            }
        }
    }
}
