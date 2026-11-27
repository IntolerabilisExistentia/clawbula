//! Unix stream control socket backing `clawbula status`.
//!
//! Each connection sends one request line and receives one JSON line: `status\n`
//! returns [`clawbula_net::Status`], and any other command returns `{"error": "..."}`.
//! A single thread handles connections sequentially with short per-connection timeouts.
//!
//! The socket is bound to a temporary path, chmodded to `0600`, and renamed into place
//! so it is never exposed with wider permissions. Stale sockets from crashed instances
//! are replaced, while active sockets owned by another process are left untouched.

pub mod show;

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use clawbula_core::config::Config;
use tracing::{debug, info};

use clawbula_net::StatusSource;
use clawbula_net::linux::Shutdown;

/// Default directory for control sockets.
pub const RUN_DIR: &str = "/run/clawbula";
const CONN_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST: u64 = 256;

/// Returns the control socket path for `cfg`, or `None` if `control.socket` is explicitly empty.
///
/// When `control.socket` is unset, defaults to `<RUN_DIR>/<tun>.sock` (or `clawbula.sock`
/// if `tun` is `None`).
pub fn socket_path(cfg: &Config, tun: Option<&str>) -> Option<PathBuf> {
    match cfg.control.socket.as_deref() {
        Some("") => None,
        Some(p) => Some(PathBuf::from(p)),
        None => Some(Path::new(RUN_DIR).join(format!("{}.sock", tun.unwrap_or("clawbula")))),
    }
}

pub struct ControlServer {
    path: PathBuf,
    stop: Arc<Shutdown>,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
    pub fn start(path: &Path, src: StatusSource) -> io::Result<ControlServer> {
        let listener = bind(path)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(Shutdown::new()?);
        let st = stop.clone();
        let thread = std::thread::Builder::new()
            .name("control".into())
            .spawn(move || serve(listener, &st, &src))?;
        info!(path = %path.display(), "control socket listening");
        Ok(ControlServer {
            path: path.to_path_buf(),
            stop,
            thread: Some(thread),
        })
    }

    /// Stops the server thread and removes the socket file.
    pub fn stop(mut self) {
        self.stop.trigger();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn bind(path: &Path) -> io::Result<UnixListener> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir
        && !dir.exists()
    {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process serves this socket",
                ));
            }
            debug!(path = %path.display(), "removing a stale control socket");
            fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the path exists and is not a socket",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    let listener = UnixListener::bind(&tmp)?;
    let placed = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = placed {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(listener)
}

fn serve(listener: UnixListener, stop: &Shutdown, src: &StatusSource) {
    loop {
        if stop.wait(listener.as_raw_fd(), libc::POLLIN).is_err() {
            return;
        }
        loop {
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    debug!(error = %e, "control socket accept failed");
                    std::thread::sleep(Duration::from_millis(50));
                    break;
                }
            };
            if let Err(e) = answer(stream, src) {
                debug!(error = %e, "control connection failed");
            }
        }
    }
}

fn answer(stream: UnixStream, src: &StatusSource) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(CONN_TIMEOUT))?;
    stream.set_write_timeout(Some(CONN_TIMEOUT))?;
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_REQUEST)).read_line(&mut line)?;
    let mut out = match line.trim() {
        "status" => serde_json::to_string(&src.status()).map_err(io::Error::other)?,
        other => serde_json::json!({ "error": format!("unknown request {other:?}") }).to_string(),
    };
    out.push('\n');
    (&stream).write_all(out.as_bytes())
}

/// Sends a single request line to the control socket at `path` and returns the response.
pub fn request(path: &Path, request: &str) -> io::Result<String> {
    let mut s = UnixStream::connect(path)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(format!("{request}\n").as_bytes())?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}

/// Lists `*.sock` files in [`RUN_DIR`] in sorted order.
pub fn sockets() -> Vec<PathBuf> {
    let Ok(dir) = fs::read_dir(RUN_DIR) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = dir
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sock"))
        .collect();
    v.sort();
    v
}
