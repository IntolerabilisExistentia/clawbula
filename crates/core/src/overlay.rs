//! The overlay address range: the union of all trusted CAs' `networks`.
//! Overlay addresses belong exclusively to certificates that claim them, so
//! this range is subtracted from every unsafe route and unsafe network (e.g.,
//! an unsafe `0.0.0.0/0` means everything outside the overlay).

use std::net::IpAddr;

use ipnet::IpNet;

use crate::firewall::prefix::Prefix;

/// How an unsafe route or unsafe network relates to the overlay range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// Outside the overlay range.
    Disjoint,
    /// Equal to or inside an overlay network: nothing is left once the overlay
    /// is subtracted. Ignored with a warning, or refused when signing.
    Inside,
    /// Strictly contains an overlay network and is not `0.0.0.0/0` or
    /// `::/0`: probably a mistake (`10.0.0.0/8` around `10.42.0.0/16`).
    Contains,
    /// `0.0.0.0/0` or `::/0`: everything except the overlay.
    Everything,
}

/// The overlay range, compiled for the per-packet checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overlay {
    /// Truncated, sorted, without networks inside another one.
    networks: Vec<IpNet>,
    prefixes: Vec<Prefix>,
}

impl Overlay {
    /// No overlay range: nothing is subtracted.
    pub const EMPTY: Overlay = Overlay {
        networks: Vec::new(),
        prefixes: Vec::new(),
    };

    /// The union of `networks` (host bits are dropped).
    pub fn new(networks: impl IntoIterator<Item = IpNet>) -> Overlay {
        let mut all: Vec<IpNet> = networks.into_iter().map(|n| n.trunc()).collect();
        all.sort();
        all.dedup();
        let networks: Vec<IpNet> = all
            .iter()
            .filter(|n| !all.iter().any(|o| o != *n && o.contains(*n)))
            .copied()
            .collect();
        let prefixes = networks.iter().map(Prefix::new).collect();
        Overlay { networks, prefixes }
    }

    pub fn networks(&self) -> &[IpNet] {
        &self.networks
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    #[inline]
    pub fn contains(&self, addr: IpAddr) -> bool {
        self.prefixes.iter().any(|p| p.contains(addr))
    }

    pub fn relation(&self, net: &IpNet) -> Relation {
        if self.networks.iter().any(|o| o.contains(net)) {
            Relation::Inside
        } else if net.prefix_len() == 0 {
            Relation::Everything
        } else if self.networks.iter().any(|o| net.contains(o)) {
            Relation::Contains
        } else {
            Relation::Disjoint
        }
    }

    /// Returns overlay networks strictly contained in any prefix of `nets`,
    /// where a longest-prefix match over `nets` must still reject overlay IPs.
    pub(crate) fn inside_any(&self, nets: &[IpNet]) -> impl Iterator<Item = &IpNet> {
        self.networks.iter().filter(move |o| {
            nets.iter()
                .any(|n| n.prefix_len() < o.prefix_len() && n.contains(*o))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn union_and_relations() {
        let o = Overlay::new([
            net("10.42.0.5/16"),
            net("10.42.7.0/24"),
            net("fd42::1/64"),
            net("10.42.0.0/16"),
        ]);
        assert_eq!(o.networks(), &[net("10.42.0.0/16"), net("fd42::/64")]);
        assert!(o.contains("10.42.9.9".parse().unwrap()));
        assert!(o.contains("fd42::77".parse().unwrap()));
        assert!(!o.contains("10.43.0.1".parse().unwrap()));
        assert!(!o.contains("::ffff:10.42.0.1".parse().unwrap()));

        assert_eq!(o.relation(&net("10.42.0.0/16")), Relation::Inside);
        assert_eq!(o.relation(&net("10.42.5.0/24")), Relation::Inside);
        assert_eq!(o.relation(&net("10.0.0.0/8")), Relation::Contains);
        assert_eq!(o.relation(&net("fd00::/8")), Relation::Contains);
        assert_eq!(o.relation(&net("0.0.0.0/0")), Relation::Everything);
        assert_eq!(o.relation(&net("::/0")), Relation::Everything);
        assert_eq!(o.relation(&net("192.168.0.0/16")), Relation::Disjoint);
        assert_eq!(o.relation(&net("10.43.0.0/16")), Relation::Disjoint);

        let inside: Vec<_> = o
            .inside_any(&[net("0.0.0.0/0"), net("192.168.0.0/16")])
            .collect();
        assert_eq!(inside, [&net("10.42.0.0/16")]);
        assert_eq!(o.inside_any(&[net("10.42.0.0/16")]).count(), 0);

        // A /0 overlay covers every route of its family.
        let all = Overlay::new([net("0.0.0.0/0")]);
        assert_eq!(all.relation(&net("0.0.0.0/0")), Relation::Inside);
        assert_eq!(all.relation(&net("::/0")), Relation::Everything);
    }
}
