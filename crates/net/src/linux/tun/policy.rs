//! Policy-based routing separating underlay and overlay traffic on Linux.
//!
//! All clawbula routes (overlay networks with `IFA_F_NOPREFIXROUTE`,
//! `tun.routes`, and unsafe routes) go into a dedicated routing table `T`
//! (`tun.route_table`), leaving `main` untouched for underlay routing. Two
//! rules per address family direct lookups:
//!
//! ```text
//! P      fwmark M lookup main         clawbula's own UDP (listen.so_mark): underlay only
//! P+1    not fwmark M lookup T        all other traffic: overlay routes first
//! 32766  lookup main                  system fallback
//! ```
//!
//! Rule `P+1` skips marked packets so clawbula's own traffic never enters `T`
//! even when `main` has no matching route.
//!
//! To preserve longest-prefix semantics across both tables, `T` also receives
//! `throw` routes (see [`throws`]) for main-table prefixes strictly more
//! specific than a covering unsafe route, keeping directly attached LANs,
//! container bridges, and other VPNs outside a full tunnel. Throw routes never
//! override overlay networks or `tun.routes`. [`RouteWatcher`] monitors kernel
//! events so throws and rules stay synchronized.

use std::io;

use ipnet::IpNet;

use crate::linux::netlink::Netlink;
use crate::linux::netlink::{
    KernelRoute, KernelRule, NlMsg, RT_TABLE_MAIN, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_ROUTE, RTN_THROW,
    RTPROT_CLAWBULA, Subscription, parse_route_msg,
};

/// Policy routing parameters (`tun.route_table`, `listen.so_mark`, `tun.rule_priority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub table: u32,
    pub mark: u32,
    /// Priority of the first rule; the second rule is installed at `priority + 1`.
    pub priority: u32,
}

impl Default for Policy {
    fn default() -> Self {
        use clawbula_core::config::{DEFAULT_ROUTE_TABLE, DEFAULT_RULE_PRIORITY, DEFAULT_SO_MARK};
        Policy {
            table: DEFAULT_ROUTE_TABLE,
            mark: DEFAULT_SO_MARK,
            priority: DEFAULT_RULE_PRIORITY,
        }
    }
}

pub(crate) const FAMILIES: [u8; 2] = [libc::AF_INET as u8, libc::AF_INET6 as u8];

pub(crate) fn family_of(net: &IpNet) -> u8 {
    match net {
        IpNet::V4(_) => libc::AF_INET as u8,
        IpNet::V6(_) => libc::AF_INET6 as u8,
    }
}

impl Policy {
    pub(crate) fn rules(&self, family: u8) -> [KernelRule; 2] {
        [
            KernelRule {
                family,
                priority: self.priority,
                table: RT_TABLE_MAIN,
                fwmark: Some(self.mark),
                invert: false,
                other: false,
            },
            KernelRule {
                family,
                priority: self.priority + 1,
                table: self.table,
                fwmark: Some(self.mark),
                invert: true,
                other: false,
            },
        ]
    }

    /// Returns true if `r` belongs to clawbula, including stale rules left by
    /// an earlier run at a different priority.
    fn is_ours(&self, r: &KernelRule) -> bool {
        !r.other
            && (r.table == self.table
                || (r.table == RT_TABLE_MAIN && r.fwmark == Some(self.mark) && !r.invert))
    }

    pub(crate) fn throw_route(&self, dst: IpNet) -> KernelRoute {
        KernelRoute {
            dst,
            oif: 0,
            mtu: 0,
            advmss: 0,
            scope: 0,
            prefsrc: None,
            protocol: RTPROT_CLAWBULA,
            rtype: RTN_THROW,
            table: self.table,
            priority: 0,
        }
    }
}

/// Removes all clawbula policy rules and flushes clawbula-owned routes from our
/// table, including leftovers from an earlier crash. Logs errors.
pub(crate) fn clear(nl: &mut Netlink, p: &Policy) {
    for family in FAMILIES {
        match nl.rule_list(family) {
            Ok(rules) => {
                // Without filtering, the kernel dump may include other families.
                for r in rules.iter().filter(|r| r.family == family && p.is_ours(r)) {
                    if let Err(e) = nl.rule_del(r) {
                        tracing::warn!(rule = ?r, error = %e, "failed to remove a policy rule");
                    }
                }
            }
            // Policy routing may be unavailable for this family (e.g., IPv6 disabled).
            Err(e) => tracing::debug!(family, error = %e, "failed to list the policy rules"),
        }
        match nl.route_list(family) {
            Ok((routes, _)) => {
                // Leave foreign routes intact.
                for r in routes.iter().filter(|r| {
                    r.table == p.table
                        && r.protocol == RTPROT_CLAWBULA
                        && family_of(&r.dst) == family
                }) {
                    if let Err(e) = nl.route_entry_del(r) {
                        tracing::debug!(route = %r.dst, error = %e, "failed to flush a route from our table");
                    }
                }
            }
            Err(e) => tracing::debug!(family, error = %e, "failed to list the routes"),
        }
    }
}

/// Computes sorted throw routes for our table: main-table prefixes strictly
/// more specific than their longest covering unsafe route, excluding prefixes
/// covered by `keep` (overlay networks and `tun.routes`).
pub(crate) fn throws(unsafe_routes: &[IpNet], keep: &[IpNet], main: &[IpNet]) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = main
        .iter()
        .filter(|m| {
            let covering = unsafe_routes
                .iter()
                .filter(|u| u.contains(*m))
                .map(|u| u.prefix_len())
                .max();
            covering.is_some_and(|len| len < m.prefix_len()) && !keep.iter().any(|k| k.contains(*m))
        })
        .map(|m| m.trunc())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Resolves default-route interface indices `oifs` to sorted unique names,
/// excluding `tun`.
pub(crate) fn rp_filter_candidates(oifs: &[u32], tun: &str) -> Vec<String> {
    let name = |i: u32| {
        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
        let p = unsafe { libc::if_indextoname(i, buf.as_mut_ptr()) };
        (!p.is_null()).then(|| {
            unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        })
    };
    let mut out: Vec<String> = oifs.iter().filter_map(|&i| name(i)).collect();
    out.retain(|n| n != tun);
    out.sort();
    out.dedup();
    out
}

fn read_rp_filter(conf: &str) -> Option<u8> {
    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{conf}/rp_filter"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Returns interfaces in `ifaces` with strict reverse-path filtering (`rp_filter = 1`).
///
/// Inbound UDP replies arrive unmarked, so under a full tunnel their reverse
/// lookup routes into the TUN device and strict `rp_filter` drops them. Loose
/// mode (2) allows any route out of that interface. The kernel applies
/// `max(conf/all, conf/<if>)`. `src_valid_mark` does not help because replies
/// carry no mark unless restored via conntrack.
pub(crate) fn strict_rp_filter(ifaces: &[String]) -> Vec<String> {
    let all = read_rp_filter("all").unwrap_or(0);
    ifaces
        .iter()
        .filter(|i| effective_rp_filter(all, read_rp_filter(i).unwrap_or(0)) == 1)
        .cloned()
        .collect()
}

/// Effective `rp_filter` mode: `max(conf/all/rp_filter, conf/<if>/rp_filter)`.
pub(crate) fn effective_rp_filter(all: u8, iface: u8) -> u8 {
    all.max(iface)
}

/// Watches rtnetlink route, link, address, and rule events that can disturb
/// our routing setup.
///
/// Wakes on main-table or our-table route changes, rule deletions, and link or
/// address changes on our TUN interface (IPv4 flushes device routes on
/// link-down without emitting route delete messages). Can also be woken
/// explicitly via [`RouteWatcher::kick`].
pub struct RouteWatcher {
    sub: Subscription,
    kick: crate::linux::sys::Kick,
    stop: std::sync::atomic::AtomicBool,
    table: u32,
    index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    Timeout,
    /// Relevant netlink event, or `ENOBUFS` overrun.
    Change,
    /// Explicit wake via [`RouteWatcher::kick`].
    Kick,
}

impl RouteWatcher {
    pub fn new(table: u32, index: u32) -> io::Result<RouteWatcher> {
        use crate::linux::netlink::{
            RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_RULE, RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_RULE, RTMGRP_LINK,
        };
        Ok(RouteWatcher {
            sub: Subscription::new(
                RTMGRP_IPV4_ROUTE
                    | RTMGRP_IPV6_ROUTE
                    | RTMGRP_LINK
                    | RTMGRP_IPV4_IFADDR
                    | RTMGRP_IPV6_IFADDR
                    | RTMGRP_IPV4_RULE
                    | RTMGRP_IPV6_RULE,
            )?,
            kick: crate::linux::sys::Kick::new()?,
            stop: std::sync::atomic::AtomicBool::new(false),
            table,
            index,
        })
    }

    fn is_relevant(&self, m: &NlMsg<'_>) -> bool {
        use crate::linux::netlink::{RTM_DELRULE, addr_msg_index, link_msg_index};
        if let Some(r) = parse_route_msg(m) {
            // Includes replacements in our table; self-triggered events cost one no-op reconcile.
            return r.table == RT_TABLE_MAIN || r.table == self.table;
        }
        m.ty == RTM_DELRULE
            || link_msg_index(m) == Some(self.index)
            || addr_msg_index(m) == Some(self.index)
    }

    /// Blocks up to `timeout` until a relevant netlink change (or overrun) or
    /// kick occurs. Returns [`crate::linux::closed_error`] after
    /// [`RouteWatcher::shutdown`].
    pub fn wait(&self, timeout: Option<std::time::Duration>) -> io::Result<Wake> {
        use std::sync::atomic::Ordering;
        let deadline = timeout.map(|t| std::time::Instant::now() + t);
        loop {
            let kicked = self.kick.clear();
            if self.stop.load(Ordering::Acquire) {
                return Err(crate::linux::closed_error());
            }
            let changed = self.sub.drain_matching(|m| self.is_relevant(m))?;
            if kicked {
                return Ok(Wake::Kick);
            }
            if changed {
                return Ok(Wake::Change);
            }
            let left = deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()));
            if left.is_some_and(|l| l.is_zero()) {
                return Ok(Wake::Timeout);
            }
            crate::linux::sys::poll_readable(&[self.sub.fd(), self.kick.fd()], left)?;
        }
    }

    /// Drains any queued notifications without blocking.
    pub fn drain(&self) -> io::Result<()> {
        self.sub.drain_matching(|_| false).map(|_| ())
    }

    /// Wakes [`RouteWatcher::wait`] with [`Wake::Kick`].
    pub fn kick(&self) {
        self.kick.kick();
    }

    /// Wakes any waiter in [`RouteWatcher::wait`] and fails subsequent calls
    /// with [`crate::linux::closed_error`].
    pub fn shutdown(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.kick.kick();
    }
}

/// Probes whether the kernel supports IPv6 policy routing (`IPV6_MULTIPLE_TABLES`).
///
/// Without it, an `AF_INET6` rule dump falls back to all families and contains
/// no IPv6 rules, and routes added to custom tables land in `main`. Returns
/// `Ok(false)` only when the kernel reports IPv6 tables unsupported; transient
/// errors are returned so the caller can retry.
pub(crate) fn has_ipv6_tables(nl: &mut Netlink) -> io::Result<bool> {
    match nl.rule_list(libc::AF_INET6 as u8) {
        Ok(rules) => Ok(rules.iter().any(|r| r.family == libc::AF_INET6 as u8)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::EPROTONOSUPPORT)
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(v: &[&str]) -> Vec<IpNet> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn throws_for_more_specific_main_routes() {
        let main = nets(&[
            "0.0.0.0/0",
            "192.168.1.0/24",
            "172.17.0.0/16",
            "10.0.0.0/8",
            "10.42.5.0/24",
            "192.168.1.1/32",
            "::/0",
            "fe80::/64",
            "2001:db8::/64",
        ]);
        let keep = nets(&["10.42.0.0/16", "fd42::/64"]);
        // A full tunnel: every more specific system route falls through,
        // the default routes and the overlay do not.
        assert_eq!(
            throws(&nets(&["0.0.0.0/0", "::/0"]), &keep, &main),
            nets(&[
                "10.0.0.0/8",
                "172.17.0.0/16",
                "192.168.1.0/24",
                "192.168.1.1/32",
                "2001:db8::/64",
                "fe80::/64"
            ])
        );
        // Only IPv4: the IPv6 routes are not covered.
        assert_eq!(
            throws(&nets(&["0.0.0.0/0"]), &keep, &main).len(),
            4,
            "v4 only"
        );
        // An unsafe route equal to the LAN wins; one inside it too; the
        // host route inside the LAN is more specific than both.
        assert_eq!(
            throws(&nets(&["192.168.1.0/24"]), &keep, &main),
            nets(&["192.168.1.1/32"])
        );
        assert_eq!(
            throws(&nets(&["192.168.1.0/25"]), &keep, &main),
            nets(&["192.168.1.1/32"])
        );
        // The longest covering unsafe route decides.
        assert_eq!(
            throws(&nets(&["0.0.0.0/0", "192.168.0.0/16"]), &keep, &main),
            nets(&[
                "10.0.0.0/8",
                "172.17.0.0/16",
                "192.168.1.0/24",
                "192.168.1.1/32"
            ])
        );
        assert!(throws(&[], &keep, &main).is_empty());
    }

    #[test]
    fn rp_filter_modes() {
        assert_eq!(effective_rp_filter(0, 1), 1);
        assert_eq!(effective_rp_filter(1, 0), 1);
        assert_eq!(effective_rp_filter(1, 2), 2);
        assert_eq!(effective_rp_filter(2, 1), 2);
        assert_eq!(effective_rp_filter(0, 0), 0);
    }

    #[test]
    fn rules_and_ownership() {
        let p = Policy {
            table: 42420,
            mark: 7,
            priority: 100,
        };
        let [a, b] = p.rules(libc::AF_INET6 as u8);
        assert_eq!(
            (a.priority, a.table, a.fwmark, a.invert),
            (100, RT_TABLE_MAIN, Some(7), false)
        );
        assert_eq!(
            (b.priority, b.table, b.fwmark, b.invert),
            (101, 42420, Some(7), true)
        );
        assert!(p.is_ours(&a) && p.is_ours(&b));
        let stale = KernelRule {
            priority: 5,
            fwmark: None,
            ..b
        };
        assert!(p.is_ours(&stale));
        // Alike, but with a selector of someone else's: not ours.
        assert!(!p.is_ours(&KernelRule { other: true, ..b }));
        assert!(!p.is_ours(&KernelRule { other: true, ..a }));
        let main = KernelRule {
            priority: 32766,
            fwmark: None,
            ..a
        };
        assert!(!p.is_ours(&main));
        let t = p.throw_route("10.0.0.0/8".parse().unwrap());
        assert_eq!((t.rtype, t.table, t.oif), (RTN_THROW, 42420, 0));
    }
}
