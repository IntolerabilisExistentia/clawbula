//! Conversions between `SocketAddr` and kernel `sockaddr_in`/`sockaddr_in6`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Union holding either an IPv4 or IPv6 kernel socket address.
#[repr(C)]
#[derive(Clone, Copy)]
pub union RawSockaddr {
    pub v4: libc::sockaddr_in,
    pub v6: libc::sockaddr_in6,
}

impl Default for RawSockaddr {
    fn default() -> Self {
        // All zeros is valid (AF_UNSPEC) for both variants.
        unsafe { std::mem::zeroed() }
    }
}

impl std::fmt::Debug for RawSockaddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RawSockaddr({:?})",
            from_raw(self, size_of::<Self>() as libc::socklen_t)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("IPv6 remote address on an IPv4 socket")]
pub struct FamilyMismatch;

/// Maps IPv4 addresses into `::ffff:0:0/96`; leaves IPv6 addresses unchanged.
pub fn to_v6_mapped(ip: std::net::IpAddr) -> Ipv6Addr {
    match ip {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped(),
        std::net::IpAddr::V6(a) => a,
    }
}

/// Encodes `addr` into `out` for an IPv4 (`v4_socket = true`) or dual-stack
/// IPv6 socket and returns its byte length.
///
/// On an IPv4 socket, IPv4 and IPv4-mapped IPv6 addresses become `sockaddr_in`,
/// while native IPv6 addresses fail with [`FamilyMismatch`]. On an IPv6 socket,
/// IPv4 addresses are mapped into `::ffff:0:0/96`. Flow info is zeroed; IPv6
/// scope IDs are preserved.
pub fn to_raw(
    addr: SocketAddr,
    v4_socket: bool,
    out: &mut RawSockaddr,
) -> Result<libc::socklen_t, FamilyMismatch> {
    if v4_socket {
        let ip = match addr {
            SocketAddr::V4(a) => *a.ip(),
            SocketAddr::V6(a) => a.ip().to_ipv4_mapped().ok_or(FamilyMismatch)?,
        };
        out.v4 = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: addr.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        };
        return Ok(size_of::<libc::sockaddr_in>() as libc::socklen_t);
    }
    let scope_id = match addr {
        SocketAddr::V6(a) => a.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    out.v6 = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: addr.port().to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: to_v6_mapped(addr.ip()).octets(),
        },
        sin6_scope_id: scope_id,
    };
    Ok(size_of::<libc::sockaddr_in6>() as libc::socklen_t)
}

/// Decodes a kernel-populated sockaddr, unmapping IPv4-mapped IPv6 addresses
/// and zeroing IPv6 flow info and scope ID so peer addresses compare equal.
/// Returns `None` for unsupported families or truncated lengths.
pub fn from_raw(raw: &RawSockaddr, len: libc::socklen_t) -> Option<SocketAddr> {
    let family = unsafe { raw.v4.sin_family } as i32;
    match family {
        libc::AF_INET if len as usize >= size_of::<libc::sockaddr_in>() => {
            let a = unsafe { raw.v4 };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 if len as usize >= size_of::<libc::sockaddr_in6>() => {
            let a = unsafe { raw.v6 };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            let port = u16::from_be(a.sin6_port);
            Some(match ip.to_ipv4_mapped() {
                Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
                None => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn v4_socket() {
        let mut raw = RawSockaddr::default();
        let n = to_raw(sa("10.1.2.3:4242"), true, &mut raw).unwrap();
        assert_eq!(n, 16);
        let bytes: [u8; 16] = unsafe { std::mem::transmute(raw.v4) };
        assert_eq!(&bytes[2..8], &[0x10, 0x92, 10, 1, 2, 3]);
        assert_eq!(
            u16::from_ne_bytes([bytes[0], bytes[1]]),
            libc::AF_INET as u16
        );
        assert_eq!(from_raw(&raw, n), Some(sa("10.1.2.3:4242")));

        let n = to_raw(sa("[::ffff:10.1.2.3]:1"), true, &mut raw).unwrap();
        assert_eq!(from_raw(&raw, n), Some(sa("10.1.2.3:1")));
        assert_eq!(
            to_raw(sa("[2001:db8::1]:1"), true, &mut raw),
            Err(FamilyMismatch)
        );
    }

    #[test]
    fn v6_socket() {
        let mut raw = RawSockaddr::default();
        let n = to_raw(sa("10.1.2.3:4242"), false, &mut raw).unwrap();
        assert_eq!(n, 28);
        let v6 = unsafe { raw.v6 };
        assert_eq!(v6.sin6_family as i32, libc::AF_INET6);
        assert_eq!(
            Ipv6Addr::from(v6.sin6_addr.s6_addr),
            "::ffff:10.1.2.3".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(u16::from_be(v6.sin6_port), 4242);
        // Mapped sources come back unmapped.
        assert_eq!(from_raw(&raw, n), Some(sa("10.1.2.3:4242")));

        let a = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 9, 7, 3));
        let n = to_raw(a, false, &mut raw).unwrap();
        let v6 = unsafe { raw.v6 };
        assert_eq!((v6.sin6_flowinfo, v6.sin6_scope_id), (0, 3));
        assert_eq!(from_raw(&raw, n), Some(sa("[fe80::1]:9")));
    }

    #[test]
    fn from_raw_rejects_garbage() {
        let raw = RawSockaddr::default();
        assert_eq!(from_raw(&raw, 28), None);
        let mut raw = RawSockaddr::default();
        to_raw(sa("[2001:db8::1]:1"), false, &mut raw).unwrap();
        assert_eq!(from_raw(&raw, 16), None);
    }
}
