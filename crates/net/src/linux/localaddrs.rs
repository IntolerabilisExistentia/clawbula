//! Local interface address enumeration for lighthouse advertisement and
//! on-link checks.
//!
//! Uses `getifaddrs(3)`, which Bionic implements on Android with an unbound
//! `RTM_GETADDR` dump and `SIOCGIFNAME` (both permitted in the app sandbox).
//! On Linux, an `RTM_GETLINK` dump classifies virtual and down interfaces
//! for default exclusion (see [`exclusion`]).

use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use clawbula_core::node::LocalInterface;
use ipnet::IpNet;

/// Returns `Some(addr)` if the address may be advertised (neither loopback
/// nor link-local), unmapping IPv4-mapped IPv6 addresses.
pub fn advertisable(addr: IpAddr) -> Option<IpAddr> {
    let addr = addr.to_canonical();
    let excluded = match addr {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unicast_link_local(),
    };
    (!excluded).then_some(addr)
}

/// Enumerates local interfaces with their advertisable addresses and prefixes,
/// omitting `own_tun`.
///
/// On Linux, populates `default_exclude` via [`exclusion`]. On Android, link
/// dumps are restricted by the sandbox so no interface is marked excluded.
pub fn local_interfaces(own_tun: Option<&str>) -> io::Result<Vec<LocalInterface>> {
    let mut out = interface_addrs()?;
    out.retain(|i| Some(i.name.as_str()) != own_tun);
    #[cfg(target_os = "linux")]
    classify(&mut out);
    Ok(out)
}

/// Populates `default_exclude` from a netlink link dump; leaves all interfaces
/// included on failure.
#[cfg(target_os = "linux")]
fn classify(ifs: &mut [LocalInterface]) {
    let mut nl = match crate::linux::netlink::Netlink::new() {
        Ok(nl) => nl,
        Err(e) => {
            tracing::debug!(error = %e, "no netlink socket, no interface is excluded by default");
            return;
        }
    };
    let mut links = match nl.link_list() {
        Ok((links, _)) => links,
        Err(e) => {
            tracing::debug!(error = %e, "failed to list the links, no interface is excluded by default");
            return;
        }
    };
    match nl.default_route_ifs(0) {
        Ok(ifs) => {
            for l in &mut links {
                l.default_route = ifs.contains(&l.index);
            }
        }
        Err(e) => {
            tracing::debug!(error = %e, "failed to list the routes, no default route exception")
        }
    }
    for i in ifs {
        // getifaddrs reports IPv4 aliases by their label (e.g., "eth0:1").
        let base = i.name.split(':').next().unwrap_or(&i.name);
        if let Some(l) = links
            .iter()
            .find(|l| l.name == i.name)
            .or_else(|| links.iter().find(|l| l.name == base))
        {
            i.default_exclude = exclusion(l, &links);
        }
    }
}

/// `IFLA_INFO_KIND` values excluded by default unless carrying a default route.
pub const VIRTUAL_KINDS: &[&str] = &[
    "veth",
    "tun", // tun and tap
    "wireguard",
    "dummy",
    "vxlan",
    "geneve",
    "gre",
    "gretap",
    "ip6gre",
    "ip6gretap",
    "ipip",
    "ip6tnl",
    "sit",
    "ifb",
    "vti",
    "vti6",
    "xfrm",
    "nlmon",
];

const IFF_UP: u32 = 0x1;
const IFF_LOWER_UP: u32 = 0x1_0000;
// IF_OPER_* (<linux/if.h>).
const IF_OPER_NOTPRESENT: u8 = 1;
const IF_OPER_DOWN: u8 = 2;
const IF_OPER_LOWERLAYERDOWN: u8 = 3;

/// Link metadata from an `RTM_GETLINK` dump used by [`exclusion`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// `ifi_flags` (`IFF_*`).
    pub flags: u32,
    /// `IFLA_OPERSTATE` (`IF_OPER_*`); 0 (unknown) when absent.
    pub operstate: u8,
    /// `IFLA_INFO_KIND` (e.g., `veth`, `bridge`, `vlan`); empty for hardware links.
    pub kind: String,
    /// `IFLA_MASTER` index of the owning bridge or bond; 0 if none.
    pub master: u32,
    /// Whether a main-table default route (`0.0.0.0/0` or `::/0`) exits via this link.
    pub default_route: bool,
}

/// Returns an exclusion reason if `link` should be skipped by default, or
/// `None` if its addresses should be used.
///
/// Rules (first match wins):
/// 1. Interface is down (`IFF_UP` unset) or has no carrier (`IFF_LOWER_UP`
///    unset, or operstate is `down`, `lowerlayerdown`, or `notpresent`):
///    excluded.
/// 2. Carries a main-table default route: included regardless of kind (e.g., a
///    container's `eth0` veth or an underlay VPN).
/// 3. Kind is in [`VIRTUAL_KINDS`]: excluded.
/// 4. Kind is `bridge` with no physical port (a port that is neither a bridge
///    nor in [`VIRTUAL_KINDS`]): excluded.
/// 5. All other links: included.
pub fn exclusion(link: &Link, links: &[Link]) -> Option<String> {
    if link.flags & IFF_UP == 0 {
        return Some("down".into());
    }
    if link.flags & IFF_LOWER_UP == 0
        || matches!(
            link.operstate,
            IF_OPER_NOTPRESENT | IF_OPER_DOWN | IF_OPER_LOWERLAYERDOWN
        )
    {
        return Some("no carrier".into());
    }
    if link.default_route {
        return None;
    }
    if VIRTUAL_KINDS.contains(&link.kind.as_str()) {
        return Some(format!("virtual link ({})", link.kind));
    }
    if link.kind == "bridge" {
        let mut ports = links.iter().filter(|p| p.master == link.index).peekable();
        if ports.peek().is_none() {
            return Some("bridge without ports".into());
        }
        let physical = |p: &Link| p.kind != "bridge" && !VIRTUAL_KINDS.contains(&p.kind.as_str());
        if !ports.any(physical) {
            return Some("bridge without a physical port".into());
        }
    }
    None
}

fn interface_addrs() -> io::Result<Vec<LocalInterface>> {
    let mut out: Vec<LocalInterface> = Vec::new();
    for_each_ifaddr(|name, ip, prefix| {
        let Some(ip) = advertisable(ip) else {
            return;
        };
        let host = if ip.is_ipv4() { 32 } else { 128 };
        let Ok(ip) = IpNet::new(ip, prefix.unwrap_or(host).min(host)) else {
            return;
        };
        match out.iter_mut().find(|i| i.name == name) {
            Some(i) => {
                if !i.nets.contains(&ip) {
                    i.nets.push(ip)
                }
            }
            None => out.push(LocalInterface::new(name, vec![ip])),
        }
    })?;
    Ok(out)
}

/// Watches kernel address and link change notifications over rtnetlink.
///
/// Events indicate only that state changed; callers should re-read addresses
/// with [`local_interfaces`]. Android API 30+ blocks binding rtnetlink sockets,
/// so [`AddrWatcher::new`] may fail there.
pub struct AddrWatcher {
    sub: crate::linux::netlink::Subscription,
    shutdown: crate::linux::sys::Shutdown,
}

impl AddrWatcher {
    pub fn new() -> io::Result<AddrWatcher> {
        use crate::linux::netlink::{RTMGRP_IPV4_IFADDR, RTMGRP_IPV6_IFADDR, RTMGRP_LINK};
        Ok(AddrWatcher {
            sub: crate::linux::netlink::Subscription::new(
                RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_LINK,
            )?,
            shutdown: crate::linux::sys::Shutdown::new()?,
        })
    }

    /// Blocks until an address or link changes or the kernel drops
    /// notifications (`ENOBUFS`). Returns [`crate::linux::closed_error`] after
    /// [`AddrWatcher::shutdown`].
    pub fn wait(&self) -> io::Result<()> {
        use crate::linux::netlink::{RTM_DELADDR, RTM_DELLINK, RTM_NEWADDR, RTM_NEWLINK};
        const TYPES: [u16; 4] = [RTM_NEWADDR, RTM_DELADDR, RTM_NEWLINK, RTM_DELLINK];
        loop {
            if self.shutdown.is_set() {
                return Err(crate::linux::closed_error());
            }
            if self.sub.drain(&TYPES)? {
                return Ok(());
            }
            // POLLERR indicates an overrun; the next recv reports ENOBUFS, which counts as a change.
            self.shutdown.wait_readable(&[self.sub.fd()], None)?;
        }
    }

    /// Wakes any thread blocked in [`AddrWatcher::wait`] and fails subsequent
    /// calls with [`crate::linux::closed_error`].
    pub fn shutdown(&self) {
        self.shutdown.trigger();
    }
}

/// Calls `f(name, ip, prefix_len)` for each IPv4/IPv6 address from `getifaddrs(3)`.
fn for_each_ifaddr(mut f: impl FnMut(&str, IpAddr, Option<u8>)) -> io::Result<()> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let Some(ip) = (unsafe { sockaddr_ip(ifa.ifa_addr) }) else {
            continue;
        };
        let prefix = unsafe { sockaddr_ip(ifa.ifa_netmask) }.map(|m| match m {
            IpAddr::V4(m) => u32::from(m).leading_ones() as u8,
            IpAddr::V6(m) => u128::from(m).leading_ones() as u8,
        });
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        f(&name, ip, prefix);
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(())
}

/// # Safety
/// `sa` must be null or point to a valid sockaddr of its family's size.
unsafe fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    match unsafe { (*sa).sa_family } as i32 {
        libc::AF_INET => {
            let a = unsafe { &*sa.cast::<libc::sockaddr_in>() };
            Some(IpAddr::V4(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes())))
        }
        libc::AF_INET6 => {
            let a = unsafe { &*sa.cast::<libc::sockaddr_in6>() };
            Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn advertisable_addrs() {
        assert_eq!(advertisable(ip("127.0.0.1")), None);
        assert_eq!(advertisable(ip("::1")), None);
        assert_eq!(advertisable(ip("169.254.10.10")), None);
        assert_eq!(advertisable(ip("fe80::1")), None);
        assert_eq!(advertisable(ip("::ffff:127.0.0.1")), None);
        assert_eq!(advertisable(ip("10.0.0.5")), Some(ip("10.0.0.5")));
        assert_eq!(advertisable(ip("::ffff:10.0.0.5")), Some(ip("10.0.0.5")));
        assert_eq!(advertisable(ip("fd00::5")), Some(ip("fd00::5")));
    }

    const UP: u32 = IFF_UP | IFF_LOWER_UP;
    const IF_OPER_UP: u8 = 6;

    fn link(index: u32, name: &str, kind: &str, master: u32) -> Link {
        Link {
            index,
            name: name.into(),
            flags: UP,
            operstate: IF_OPER_UP,
            kind: kind.into(),
            master,
            default_route: false,
        }
    }

    fn verdicts(links: &[Link]) -> Vec<(&str, Option<String>)> {
        links
            .iter()
            .map(|l| (l.name.as_str(), exclusion(l, links)))
            .collect()
    }

    #[test]
    fn exclusion_state() {
        let mut l = link(2, "eth0", "", 0);
        assert_eq!(exclusion(&l, &[]), None);
        // Unknown operstate (drivers that do not report one) is fine.
        l.operstate = 0;
        assert_eq!(exclusion(&l, &[]), None);
        l.operstate = IF_OPER_DOWN;
        assert_eq!(exclusion(&l, &[]).as_deref(), Some("no carrier"));
        l.operstate = IF_OPER_LOWERLAYERDOWN;
        assert_eq!(exclusion(&l, &[]).as_deref(), Some("no carrier"));
        l.operstate = IF_OPER_UP;
        l.flags = IFF_UP;
        assert_eq!(exclusion(&l, &[]).as_deref(), Some("no carrier"));
        l.flags = IFF_LOWER_UP;
        assert_eq!(exclusion(&l, &[]).as_deref(), Some("down"));
        l.flags = 0;
        assert_eq!(exclusion(&l, &[]).as_deref(), Some("down"));
    }

    #[test]
    fn exclusion_kinds() {
        for kind in VIRTUAL_KINDS {
            let l = link(3, "x", kind, 0);
            assert_eq!(exclusion(&l, &[]), Some(format!("virtual link ({kind})")));
        }
        for kind in ["", "vlan", "bond", "macvlan", "ppp", "dsa", "team"] {
            assert_eq!(exclusion(&link(3, "x", kind, 0), &[]), None, "{kind}");
        }
    }

    #[test]
    fn exclusion_default_route() {
        let route = |mut l: Link| {
            l.default_route = true;
            l
        };
        // Inside a container: eth0 is a veth and carries the default route;
        // a nested Docker bridge still goes.
        let container = [
            link(1, "lo", "", 0),
            route(link(2, "eth0", "veth", 0)),
            link(3, "docker0", "bridge", 0),
            link(4, "veth9f", "veth", 3),
        ];
        let v = |s: &str| Some(s.to_string());
        assert_eq!(
            verdicts(&container),
            [
                ("lo", None),
                ("eth0", None),
                ("docker0", v("bridge without a physical port")),
                ("veth9f", v("virtual link (veth)")),
            ]
        );
        // VPN over VPN: the default route goes through wg0, whose tunnel runs
        // over eth0; both are used. Another VPN without it is not.
        let vpn = [
            link(2, "eth0", "", 0),
            route(link(3, "wg0", "wireguard", 0)),
            link(4, "tun0", "tun", 0),
        ];
        assert_eq!(
            verdicts(&vpn),
            [
                ("eth0", None),
                ("wg0", None),
                ("tun0", v("virtual link (tun)")),
            ]
        );
        // A bridge with a default route but only virtual ports is used.
        let br = [route(link(3, "br0", "bridge", 0)), link(4, "v", "veth", 3)];
        assert_eq!(exclusion(&br[0], &br), None);
        // A default route does not make a link without carrier usable.
        let mut l = route(link(3, "wg0", "wireguard", 0));
        l.flags = IFF_UP;
        assert_eq!(exclusion(&l, &[]).as_deref(), Some("no carrier"));
    }

    #[test]
    fn exclusion_bridges() {
        // A Docker host: docker0 with container veths, an idle compose
        // bridge, libvirt's bridge with a tap, a podman bridge.
        let docker = [
            link(1, "lo", "", 0),
            link(2, "eth0", "", 0),
            link(3, "docker0", "bridge", 0),
            link(4, "vethab12", "veth", 3),
            link(5, "br-0123456789ab", "bridge", 0),
            link(6, "virbr0", "bridge", 0),
            link(7, "vnet0", "tun", 6),
            link(8, "cni-podman0", "bridge", 0),
            link(9, "veth0cd3", "veth", 8),
        ];
        let v = |s: &str| Some(s.to_string());
        assert_eq!(
            verdicts(&docker),
            [
                ("lo", None),
                ("eth0", None),
                ("docker0", v("bridge without a physical port")),
                ("vethab12", v("virtual link (veth)")),
                ("br-0123456789ab", v("bridge without ports")),
                ("virbr0", v("bridge without a physical port")),
                ("vnet0", v("virtual link (tun)")),
                ("cni-podman0", v("bridge without a physical port")),
                ("veth0cd3", v("virtual link (veth)")),
            ]
        );

        // OpenWrt: br-lan over DSA ports and Wi-Fi, PPPoE over a VLAN of
        // the WAN port, a guest bridge with only a Wi-Fi AP.
        let openwrt = [
            link(2, "eth0", "", 0),
            link(3, "lan1", "dsa", 10),
            link(4, "lan2", "dsa", 10),
            link(5, "wan", "dsa", 0),
            link(6, "phy0-ap0", "", 10),
            link(10, "br-lan", "bridge", 0),
            link(11, "wan.7", "vlan", 0),
            link(12, "pppoe-wan", "ppp", 0),
            link(13, "br-guest", "bridge", 0),
            link(14, "phy1-ap0", "", 13),
            link(15, "wg0", "wireguard", 0),
        ];
        assert!(
            verdicts(&openwrt)
                .iter()
                .all(|(n, r)| r.is_none() == (*n != "wg0")),
            "{:?}",
            verdicts(&openwrt)
        );

        // A host bridge with the NIC and VM taps; one over a bond; one whose
        // only port is a VLAN of the NIC.
        let host = [
            link(2, "eth0", "", 20),
            link(3, "tap0", "tun", 20),
            link(20, "br0", "bridge", 0),
            link(4, "eth1", "", 5),
            link(5, "bond0", "bond", 21),
            link(21, "br1", "bridge", 0),
            link(6, "eth2", "", 0),
            link(7, "eth2.10", "vlan", 22),
            link(22, "br10", "bridge", 0),
        ];
        let kept: Vec<&str> = verdicts(&host)
            .into_iter()
            .filter(|(_, r)| r.is_none())
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            kept,
            [
                "eth0", "br0", "eth1", "bond0", "br1", "eth2", "eth2.10", "br10"
            ]
        );

        // A down bridge is down, whatever its ports.
        let mut br = link(20, "br0", "bridge", 0);
        br.flags = IFF_UP;
        assert_eq!(
            exclusion(&br, &[link(2, "eth0", "", 20)]).as_deref(),
            Some("no carrier")
        );
    }
}
