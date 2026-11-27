//! The `clawbula` daemon CLI: runs a `clawbula_net::Instance`, handles SIGHUP/SIGINT/SIGTERM,
//! notifies systemd, and serves the status control socket.

mod config;
mod control;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use clawbula_core::config::Config;
use clawbula_core::node::Node;
use clawbula_core::time::Now;
use tracing::{debug, error, info, warn};

use clawbula_net::logging::Logging;
use clawbula_net::{Instance, StartOptions};

use crate::control::ControlServer;

#[derive(Debug, Parser, PartialEq, Eq)]
#[command(name = "clawbula", version, about = "clawbula overlay VPN node")]
pub struct Args {
    /// A TOML config file, or a directory of *.toml files merged in name
    /// order.
    #[arg(short, long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
    /// Check the config and print it as TOML with every default filled in,
    /// then exit. A non-zero exit status means the config is faulty.
    #[arg(short, long)]
    pub test: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Show the running node and its peers, from its control socket. With
    /// no --socket or --config: every node with a socket in /run/clawbula.
    Status {
        /// The control socket.
        #[arg(short, long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Print the JSON the socket answers.
        #[arg(long)]
        json: bool,
        /// Show the node's counters too.
        #[arg(long)]
        stats: bool,
    },
}

/// Sends `READY=1` to `$NOTIFY_SOCKET` per `sd_notify(3)` if configured.
fn notify_ready() {
    use std::os::unix::net::UnixDatagram;
    let Ok(sock_name) = std::env::var("NOTIFY_SOCKET") else {
        debug!("NOTIFY_SOCKET systemd env var not set, not sending ready signal");
        return;
    };
    if sock_name.is_empty() {
        debug!("NOTIFY_SOCKET systemd env var not set, not sending ready signal");
        return;
    }
    let sock = match UnixDatagram::unbound() {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "failed to connect to the systemd notification socket");
            return;
        }
    };
    let _ = sock.set_write_timeout(Some(Duration::from_secs(1)));
    let r = if let Some(abs) = sock_name.strip_prefix('@') {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(abs.as_bytes())
            .and_then(|a| sock.connect_addr(&a))
    } else {
        sock.connect(&sock_name)
    };
    if let Err(e) = r {
        warn!(error = %e, "failed to connect to the systemd notification socket");
        return;
    }
    if let Err(e) = sock.send(b"READY=1") {
        warn!(error = %e, "failed to notify systemd");
        return;
    }
    debug!("notified systemd the service is ready");
}

fn block_signals() -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

fn wait_signal(set: &libc::sigset_t, timeout: Duration) -> Option<libc::c_int> {
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_nsec: timeout.subsec_nanos() as _,
    };
    let r = unsafe { libc::sigtimedwait(set, std::ptr::null_mut(), &ts) };
    (r > 0).then_some(r)
}

fn signal_name(s: libc::c_int) -> &'static str {
    match s {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGTERM => "SIGTERM",
        _ => "signal",
    }
}

/// Handles SIGHUP by reloading config and PKI material into `inst`.
///
/// Keeps the running node on error, except when `e.applied()` is true (the new
/// node is already active and failed routes will be retried).
fn reload(path: &Path, logging: &Logging, inst: &Instance) {
    debug!("SIGHUP: reloading the config");
    let cfg = match config::load(path) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "config reload failed, keeping the running config");
            return;
        }
    };
    let material = match config::load_material(&cfg) {
        Ok(m) => m,
        Err(e) => {
            error!(error = %e, "config reload failed: cannot read the PKI files, keeping the running config");
            return;
        }
    };
    match inst.reload(&cfg, &material) {
        Ok(()) => logging.reload(&cfg.logging),
        // Reload already logged the error and activated the new node.
        Err(e) if e.applied() => logging.reload(&cfg.logging),
        Err(e) => error!(error = %e, "config reload failed, keeping the running config"),
    }
}

/// Implements `--test`: prints the resolved config and validates node construction without opening devices.
fn config_test(cfg: &Config) -> Result<(), String> {
    let mut shown = cfg.clone();
    shown.psk = cfg.psk.redacted();
    print!("{}", shown.to_toml_string());
    let material =
        config::load_material(cfg).map_err(|e| format!("Failed to load PKI from config: {e}"))?;
    let node = Node::new(cfg, &material, Now::system()).map_err(|e| e.to_string())?;
    // Printed so operators can verify peers share the same network key.
    println!("# network id: {}", node.network_id());
    Ok(())
}

fn status(config: Option<&Path>, socket: Option<PathBuf>, json: bool, stats: bool) -> i32 {
    let sockets = match (socket, config) {
        (Some(s), _) => vec![s],
        (None, Some(c)) => {
            let cfg = match config::load(c) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("failed to load config: {e}");
                    return 1;
                }
            };
            let dev = cfg.tun.dev.as_deref().filter(|d| !d.is_empty());
            if !cfg.tun.disabled && dev.is_none() && cfg.control.socket.is_none() {
                eprintln!(
                    "tun.dev is not set, so the socket is named after the device the OS picked: use --socket, or no --config"
                );
                return 1;
            }
            let tun = if cfg.tun.disabled { None } else { dev };
            match control::socket_path(&cfg, tun) {
                Some(p) => vec![p],
                None => {
                    eprintln!(
                        "control.socket is empty in {}: no control socket",
                        c.display()
                    );
                    return 1;
                }
            }
        }
        (None, None) => {
            let found = control::sockets();
            if found.is_empty() {
                eprintln!(
                    "no control socket in {}: is clawbula running? (--socket or --config to pick one)",
                    control::RUN_DIR
                );
                return 1;
            }
            found
        }
    };
    let opts = control::show::Options {
        color: std::io::stdout().is_terminal(),
        stats,
    };
    let mut code = 0;
    for (i, path) in sockets.iter().enumerate() {
        let answer = match control::request(path, "status") {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{}: {e}", path.display());
                code = 1;
                continue;
            }
        };
        if json {
            print!("{answer}");
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&answer) else {
            eprintln!("{}: not a status: {answer:?}", path.display());
            code = 1;
            continue;
        };
        if i > 0 {
            println!();
        }
        print!("{}", control::show::render(&v, opts));
    }
    code
}

/// Starts the control socket; failures are non-fatal and only disable `clawbula status`.
fn start_control(cfg: &Config, inst: &Instance) -> Option<ControlServer> {
    let tun = (inst.tun_name() != "disabled").then(|| inst.tun_name());
    let path = control::socket_path(cfg, tun)?;
    match ControlServer::start(&path, inst.status_source()) {
        Ok(s) => Some(s),
        Err(e) => {
            warn!(path = %path.display(), error = %e, "no control socket: `clawbula status` will not work");
            None
        }
    }
}

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args = Args::parse();
    if let Some(Command::Status {
        socket,
        json,
        stats,
    }) = args.command
    {
        return status(args.config.as_deref(), socket, json, stats);
    }
    let Some(path) = args.config else {
        eprintln!("--config is required");
        return 2;
    };

    let cfg = match config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load config: {e}");
            return 1;
        }
    };
    let logging = match Logging::init(&cfg.logging) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to apply logging config: {e}");
            return 1;
        }
    };

    if args.test {
        return match config_test(&cfg) {
            Ok(()) => 0,
            Err(e) => {
                error!(error = %e, "failed to start");
                1
            }
        };
    }

    // Block signals before spawning any threads so worker threads inherit the
    // mask and only `sigtimedwait` below receives them.
    let sigset = block_signals();
    let material = match config::load_material(&cfg) {
        Ok(m) => m,
        Err(e) => {
            error!(error = %e, "failed to start");
            return 1;
        }
    };
    let inst = match Instance::start(&cfg, &material, StartOptions::default()) {
        Ok(i) => i,
        Err(e) => {
            error!(error = %e, "failed to start");
            return 1;
        }
    };
    let ctl = start_control(&cfg, &inst);
    notify_ready();

    let mut code = 0;
    loop {
        match wait_signal(&sigset, Duration::from_millis(500)) {
            Some(libc::SIGHUP) => reload(&path, &logging, &inst),
            Some(s) => {
                info!(signal = %signal_name(s), "stopping");
                break;
            }
            None => {
                if inst.is_stopped() {
                    error!("stopping after a fatal error");
                    code = 2;
                    break;
                }
            }
        }
    }
    if let Some(c) = ctl {
        c.stop();
    }
    inst.stop();
    info!("stopped");
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(std::iter::once("clawbula").chain(a.iter().copied()))
    }

    #[test]
    fn flag_syntax() {
        let want = Args {
            config: Some("x.toml".into()),
            test: true,
            command: None,
        };
        assert_eq!(p(&["--config", "x.toml", "--test"]).unwrap(), want);
        assert_eq!(p(&["--config=x.toml", "--test"]).unwrap(), want);
        assert_eq!(p(&["-c", "x.toml", "-t"]).unwrap(), want);
        assert_eq!(p(&["-tc", "x.toml"]).unwrap(), want);
        assert_eq!(
            p(&[]).unwrap(),
            Args {
                config: None,
                test: false,
                command: None,
            }
        );
        let status = |socket: Option<&str>, json: bool, stats: bool| Command::Status {
            socket: socket.map(PathBuf::from),
            json,
            stats,
        };
        assert_eq!(
            p(&["status"]).unwrap().command,
            Some(status(None, false, false))
        );
        let a = p(&["status", "-c", "x.toml", "--json"]).unwrap();
        assert_eq!(a.config, Some("x.toml".into()));
        assert_eq!(a.command, Some(status(None, true, false)));
        let a = p(&["-c", "x.toml", "status", "--socket", "/s", "--stats"]).unwrap();
        assert_eq!(a.config, Some("x.toml".into()));
        assert_eq!(a.command, Some(status(Some("/s"), false, true)));
        assert!(p(&["--nope"]).is_err());
        assert!(p(&["--config"]).is_err());
        assert!(p(&["stray"]).is_err());
        let kind = |a: &[&str]| p(a).unwrap_err().kind();
        assert_eq!(kind(&["-h"]), clap::error::ErrorKind::DisplayHelp);
        assert_eq!(kind(&["--help"]), clap::error::ErrorKind::DisplayHelp);
        assert_eq!(kind(&["-V"]), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(kind(&["--version"]), clap::error::ErrorKind::DisplayVersion);
    }
}
