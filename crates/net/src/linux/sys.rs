//! Shared libc helpers and Linux kernel constants.
//!
//! Kernel constants are defined locally rather than imported from `libc` so
//! the crate builds across Linux and Android targets.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

// <linux/if_tun.h>
pub(crate) const IFF_TUN: libc::c_short = 0x0001;
pub(crate) const IFF_NO_PI: libc::c_short = 0x1000;
pub(crate) const IFF_VNET_HDR: libc::c_short = 0x4000;
// TUNSETOFFLOAD flags.
pub(crate) const TUN_F_CSUM: libc::c_uint = 0x01;
pub(crate) const TUN_F_TSO4: libc::c_uint = 0x02;
pub(crate) const TUN_F_TSO6: libc::c_uint = 0x04;
pub(crate) const TUN_F_TSO_ECN: libc::c_uint = 0x08;
pub(crate) const TUN_F_USO4: libc::c_uint = 0x20;
pub(crate) const TUN_F_USO6: libc::c_uint = 0x40;
// _IOW('T', 208, unsigned int).
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc64"
)))]
pub(crate) const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
#[cfg(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc64"
))]
pub(crate) const TUNSETOFFLOAD: libc::c_ulong = 0x8004_54d0;
pub(crate) const IFF_TUN_EXCL: libc::c_short = 0x8000u16 as libc::c_short;
pub(crate) const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
// _IOW('T', 202, int); the direction bits differ on a few architectures.
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc64"
)))]
pub(crate) const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
#[cfg(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc64"
))]
pub(crate) const TUNSETIFF: libc::c_ulong = 0x8004_54ca;

// <linux/sockios.h>
pub(crate) const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
pub(crate) const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
pub(crate) const SIOCGIFMTU: libc::c_ulong = 0x8921;
pub(crate) const SIOCSIFMTU: libc::c_ulong = 0x8922;

// <net/if.h>
pub(crate) const IFF_UP: libc::c_short = 0x1;
pub(crate) const IFF_RUNNING: libc::c_short = 0x40;
pub(crate) const IFNAMSIZ: usize = 16;

// <linux/udp.h>
pub(crate) const SOL_UDP: libc::c_int = 17;
pub(crate) const UDP_SEGMENT: libc::c_int = 103;
pub(crate) const UDP_GRO: libc::c_int = 104;

// <asm-generic/socket.h>
pub(crate) const SO_REUSEPORT: libc::c_int = 15;
pub(crate) const SO_RCVBUFFORCE: libc::c_int = 33;
pub(crate) const SO_SNDBUFFORCE: libc::c_int = 32;
pub(crate) const SO_MARK: libc::c_int = 36;

/// `struct ifreq` with the union viewed as flags (`c_short`) or an integer value (MTU, txqlen).
#[repr(C)]
pub(crate) struct IfReq {
    pub name: [u8; IFNAMSIZ],
    pub data: IfReqData,
}

#[repr(C)]
pub(crate) union IfReqData {
    pub flags: libc::c_short,
    pub value: libc::c_int,
    // Kernel ifreq union is 24 bytes (struct ifmap / sockaddr).
    _pad: [u8; 24],
}

impl IfReq {
    pub fn new(name: &str) -> IfReq {
        let mut req = IfReq {
            name: [0; IFNAMSIZ],
            data: IfReqData { _pad: [0; 24] },
        };
        let b = name.as_bytes();
        let n = b.len().min(IFNAMSIZ - 1);
        req.name[..n].copy_from_slice(&b[..n]);
        req
    }

    pub fn name(&self) -> String {
        let end = self.name.iter().position(|&c| c == 0).unwrap_or(IFNAMSIZ);
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }
}

pub(crate) fn cmsg_space(payload: usize) -> usize {
    unsafe { libc::CMSG_SPACE(payload as u32) as usize }
}

pub(crate) fn cmsg_len(payload: usize) -> usize {
    unsafe { libc::CMSG_LEN(payload as u32) as usize }
}

pub(crate) fn cvt<T: Default + PartialOrd>(r: T) -> io::Result<T> {
    if r < T::default() {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub(crate) fn retry_eintr<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => return r,
        }
    }
}

/// # Safety
/// `arg` must point to a value of the type the ioctl `req` expects.
pub(crate) unsafe fn ioctl<T>(fd: RawFd, req: libc::c_ulong, arg: *mut T) -> io::Result<()> {
    // The request argument is c_ulong on glibc and c_int on musl/bionic.
    let r = unsafe { libc::ioctl(fd, req as _, arg) };
    cvt(r).map(|_| ())
}

pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    if flags & libc::O_NONBLOCK == 0 {
        cvt(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    }
    Ok(())
}

pub(crate) fn setsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    cvt(r).map(|_| ())
}

pub(crate) fn getsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<i32> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    cvt(r).map(|_| value)
}

/// Error payload returned by I/O calls after shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("use of closed file descriptor")
    }
}

impl std::error::Error for Closed {}

/// Returns the error used by data-path calls after shutdown. Test with [`is_closed`].
pub fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, Closed)
}

/// Returns true if `err` was created by [`closed_error`].
pub fn is_closed(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|e| e.is::<Closed>())
}

/// Shutdown signal for blocking poll loops, combining an eventfd with an atomic flag.
#[derive(Debug)]
pub struct Shutdown {
    fd: OwnedFd,
    flag: AtomicBool,
}

impl Shutdown {
    pub fn new() -> io::Result<Shutdown> {
        let fd = cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        Ok(Shutdown {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            flag: AtomicBool::new(false),
        })
    }

    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Signals shutdown and wakes all threads blocked in `wait*`. Idempotent.
    pub fn trigger(&self) {
        if self.flag.swap(true, Ordering::AcqRel) {
            return;
        }
        let one: u64 = 1;
        // Never read; a single increment cannot overflow the u64 eventfd counter.
        unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                (&one as *const u64).cast(),
                size_of::<u64>(),
            );
        }
    }

    /// Blocks until `fd` reports `events` or shutdown is triggered. Returns
    /// [`closed_error`] on shutdown or hangup/error.
    pub fn wait(&self, fd: RawFd, events: libc::c_short) -> io::Result<()> {
        self.wait_timeout(fd, events, None).map(|_| ())
    }

    /// Like [`Shutdown::wait`], returning `Ok(false)` on timeout.
    pub fn wait_timeout(
        &self,
        fd: RawFd,
        events: libc::c_short,
        timeout: Option<std::time::Duration>,
    ) -> io::Result<bool> {
        const PROBLEM: libc::c_short = libc::POLLHUP | libc::POLLNVAL | libc::POLLERR;
        let ms = timeout.map_or(-1, |t| t.as_millis().min(i32::MAX as u128) as libc::c_int);
        let mut pfds = [
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let n = retry_eintr(|| cvt(unsafe { libc::poll(pfds.as_mut_ptr(), 2, ms) }))?;
        if pfds[1].revents & (libc::POLLIN | PROBLEM) != 0 || pfds[0].revents & PROBLEM != 0 {
            return Err(closed_error());
        }
        Ok(n > 0)
    }

    /// Polls `fds` for readability alongside the shutdown eventfd, returning
    /// [`closed_error`] once shutdown is triggered.
    pub fn wait_readable(
        &self,
        fds: &[RawFd],
        timeout: Option<std::time::Duration>,
    ) -> io::Result<bool> {
        let all: Vec<RawFd> = std::iter::once(self.fd.as_raw_fd())
            .chain(fds.iter().copied())
            .collect();
        let r = poll_readable(&all, timeout);
        if self.is_set() {
            return Err(closed_error());
        }
        r
    }
}

/// Polls `fds` for readability up to `timeout`, returning `Ok(false)` on timeout.
///
/// Unlike [`Shutdown::wait_timeout`], `POLLERR` and `POLLHUP` count as readable
/// so sockets such as netlink can report `ENOBUFS` on the next `recv`. Returns
/// [`closed_error`] if any fd reports `POLLNVAL`.
pub(crate) fn poll_readable(
    fds: &[RawFd],
    timeout: Option<std::time::Duration>,
) -> io::Result<bool> {
    let ms = timeout.map_or(-1, |t| t.as_millis().min(i32::MAX as u128) as libc::c_int);
    let mut pfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let n = retry_eintr(|| {
        cvt(unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, ms) })
    })?;
    if pfds.iter().any(|p| p.revents & libc::POLLNVAL != 0) {
        return Err(closed_error());
    }
    Ok(n > 0)
}

/// Eventfd-based wake-up signal for threads blocked in [`poll_readable`].
#[derive(Debug)]
pub(crate) struct Kick {
    fd: OwnedFd,
}

impl Kick {
    pub fn new() -> io::Result<Kick> {
        let fd = cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        Ok(Kick {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn kick(&self) {
        let one: u64 = 1;
        // Fails with EAGAIN only on u64 overflow, in which case the fd is already readable.
        unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                (&one as *const u64).cast(),
                size_of::<u64>(),
            );
        }
    }

    /// Resets the wake-up state and returns whether it had been kicked.
    pub fn clear(&self) -> bool {
        let mut v: u64 = 0;
        let r = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                (&mut v as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
        r == size_of::<u64>() as isize
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_error_roundtrip() {
        assert!(is_closed(&closed_error()));
        assert!(!is_closed(&io::Error::from_raw_os_error(libc::EBADF)));
        assert!(!is_closed(&io::Error::other("x")));
    }

    #[test]
    fn ifreq_layout() {
        assert_eq!(size_of::<IfReq>(), 40);
        let r = IfReq::new("clawbula1");
        assert_eq!(r.name(), "clawbula1");
        // Names longer than IFNAMSIZ-1 are truncated, leaving the NUL.
        let r = IfReq::new("abcdefghijklmnopqrstuvwxyz");
        assert_eq!(r.name(), "abcdefghijklmno");
    }

    #[test]
    fn shutdown_wakes_waiter() {
        let sd = std::sync::Arc::new(Shutdown::new().unwrap());
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let sd2 = sd.clone();
        let rfd = r.as_raw_fd();
        let t = std::thread::spawn(move || sd2.wait(rfd, libc::POLLIN));
        std::thread::sleep(std::time::Duration::from_millis(50));
        sd.trigger();
        let err = t.join().unwrap().unwrap_err();
        assert!(is_closed(&err));
        assert!(sd.is_set());
        drop(w);
    }
}
