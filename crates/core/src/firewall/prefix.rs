//! A prefix compiled to integer mask-and-compare form, for the per-packet
//! address checks (`IpNet::contains` recomputes the network every call).

use std::net::IpAddr;

use ipnet::IpNet;

#[inline(always)]
pub(crate) fn addr_bits(a: IpAddr) -> (u128, bool) {
    match a {
        IpAddr::V4(v) => (u32::from(v) as u128, false),
        IpAddr::V6(v) => (u128::from(v), true),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Prefix {
    bits: u128,
    mask: u128,
    len: u8,
    v6: bool,
}

impl Prefix {
    pub fn new(n: &IpNet) -> Prefix {
        let (b, v6) = addr_bits(n.addr());
        let width: u32 = if v6 { 128 } else { 32 };
        let len = n.prefix_len();
        let full = if v6 { u128::MAX } else { u32::MAX as u128 };
        let mask = if len == 0 {
            0
        } else {
            (u128::MAX << (width - len as u32)) & full
        };
        Prefix {
            bits: b & mask,
            mask,
            len,
            v6,
        }
    }

    pub fn host(a: IpAddr) -> Prefix {
        let (bits, v6) = addr_bits(a);
        let (mask, len) = if v6 {
            (u128::MAX, 128)
        } else {
            (u32::MAX as u128, 32)
        };
        Prefix {
            bits,
            mask,
            len,
            v6,
        }
    }

    #[inline(always)]
    pub fn contains(&self, a: IpAddr) -> bool {
        let (b, v6) = addr_bits(a);
        v6 == self.v6 && b & self.mask == self.bits
    }

    pub fn len(&self) -> u8 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_contains_matches_ipnet() {
        let cases = [
            "0.0.0.0/0",
            "10.1.2.3/8",
            "10.1.2.3/32",
            "1.2.3.4/24",
            "::/0",
            "fd00::1/7",
            "fd00::1/128",
            "::ffff:1.2.3.4/120",
        ];
        let addrs = [
            "10.9.9.9",
            "11.0.0.1",
            "10.1.2.3",
            "1.2.3.200",
            "1.2.4.1",
            "fd12::1",
            "fe00::1",
            "fd00::1",
            "::ffff:1.2.3.9",
            "1.2.3.9",
        ];
        for c in cases {
            let n: IpNet = c.parse().unwrap();
            let p = Prefix::new(&n);
            for a in addrs {
                let a: IpAddr = a.parse().unwrap();
                assert_eq!(p.contains(a), n.contains(&a), "{c} {a}");
            }
        }
        assert_eq!(
            Prefix::host("1.2.3.4".parse().unwrap()),
            Prefix::new(&"1.2.3.4/32".parse().unwrap())
        );
    }
}
