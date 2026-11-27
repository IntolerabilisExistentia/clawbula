//! `virtio_net_hdr` decoding, validation, and encoding for TUN devices opened
//! with `IFF_VNET_HDR`.

use clawbula_core::packet::gso::{self, GsoError, GsoProto, Superpacket};

/// Legacy `struct virtio_net_hdr` size (without `TUNSETVNETHDRSZ`).
pub const LEN: usize = 10;

pub const F_NEEDS_CSUM: u8 = 1;
pub const F_DATA_VALID: u8 = 2;
pub const F_RSC_INFO: u8 = 4;

pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_UDP: u8 = 3;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;
pub const GSO_ECN: u8 = 0x80;

/// Header for plain writes; the kernel write path checks only for `F_NEEDS_CSUM`.
pub const VALID: [u8; LEN] = [F_DATA_VALID, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Decoded `virtio_net_hdr` in host byte order (`TUNSETVNETLE` is not set).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    /// Includes the `GSO_ECN` qualifier bit.
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn decode(b: &[u8; LEN]) -> VnetHdr {
        let u = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        VnetHdr {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u(2),
            gso_size: u(4),
            csum_start: u(6),
            csum_offset: u(8),
        }
    }

    pub fn encode(&self) -> [u8; LEN] {
        let mut b = [0u8; LEN];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        b
    }

    pub fn base_type(&self) -> u8 {
        self.gso_type & !GSO_ECN
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VnetError {
    #[error("virtio RSC_INFO flag not supported on tun reads")]
    RscInfo,
    #[error("unsupported virtio gso type {0:#x}")]
    GsoType(u8),
    #[error("virtio gso type {0:#x} does not match the ip version")]
    IpVersion(u8),
    #[error("virtio gso type {0:#x} with zero gso_size")]
    ZeroGsoSize(u8),
    #[error("virtio GSO_ECN qualifier on non-TCP gso type {0:#x}")]
    Ecn(u8),
    #[error(transparent)]
    Gso(#[from] GsoError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded {
    Packet,
    Super(Superpacket),
}

/// Processes a TUN read header: completes partial checksums in place for plain
/// packets, or validates and corrects superpacket geometry.
pub fn decode(hdr: &VnetHdr, pkt: &mut [u8]) -> Result<Decoded, VnetError> {
    if hdr.flags & F_RSC_INFO != 0 {
        return Err(VnetError::RscInfo);
    }
    let base = hdr.base_type();
    if base == GSO_NONE {
        if hdr.flags & F_NEEDS_CSUM != 0 {
            gso::finish_checksum(pkt, hdr.csum_start as usize, hdr.csum_offset as usize)?;
        }
        return Ok(Decoded::Packet);
    }
    if pkt.len() < 20 {
        return Err(GsoError::TooShort.into());
    }
    let version = pkt[0] >> 4;
    let proto = match base {
        GSO_TCPV4 if version == 4 => GsoProto::Tcp,
        GSO_TCPV6 if version == 6 => GsoProto::Tcp,
        GSO_UDP_L4 if version == 4 || version == 6 => GsoProto::Udp,
        GSO_TCPV4 | GSO_TCPV6 | GSO_UDP_L4 => return Err(VnetError::IpVersion(hdr.gso_type)),
        // GSO_UDP (UFO) and anything unknown.
        _ => return Err(VnetError::GsoType(hdr.gso_type)),
    };
    if hdr.gso_size == 0 {
        return Err(VnetError::ZeroGsoSize(hdr.gso_type));
    }
    if hdr.gso_type & GSO_ECN != 0 && proto != GsoProto::Tcp {
        return Err(VnetError::Ecn(hdr.gso_type));
    }
    let sp = Superpacket {
        proto,
        csum_start: hdr.csum_start as usize,
        hdr_len: hdr.hdr_len as usize,
        gso_size: hdr.gso_size as usize,
    }
    .correct(pkt)?;
    let at = sp.csum_start + hdr.csum_offset as usize;
    if at + 1 >= pkt.len() {
        return Err(GsoError::TooShort.into());
    }
    Ok(Decoded::Super(sp))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp4(pay: usize) -> Vec<u8> {
        let mut p = vec![0u8; 40 + pay];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((40 + pay) as u16).to_be_bytes());
        p[9] = 6;
        p[32] = 0x50;
        p
    }

    #[test]
    fn roundtrip() {
        let h = VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type: GSO_TCPV6 | GSO_ECN,
            hdr_len: 60,
            gso_size: 1220,
            csum_start: 40,
            csum_offset: 16,
        };
        assert_eq!(VnetHdr::decode(&h.encode()), h);
        assert_eq!(h.base_type(), GSO_TCPV6);
        assert_eq!(VnetHdr::decode(&VALID).flags, F_DATA_VALID);
    }

    // The ECN bit is accepted on TCP types and rejected on UDP_L4; the type must
    // match the packet's IP version.
    #[test]
    fn gso_types() {
        let mut p = tcp4(100);
        let h = |gso_type: u8| VnetHdr {
            flags: F_NEEDS_CSUM,
            gso_type,
            hdr_len: 40,
            gso_size: 50,
            csum_start: 20,
            csum_offset: 16,
        };
        let sp = |proto| {
            Decoded::Super(Superpacket {
                proto,
                csum_start: 20,
                hdr_len: 40,
                gso_size: 50,
            })
        };
        assert_eq!(decode(&h(GSO_TCPV4), &mut p), Ok(sp(GsoProto::Tcp)));
        assert_eq!(
            decode(&h(GSO_TCPV4 | GSO_ECN), &mut p),
            Ok(sp(GsoProto::Tcp))
        );
        assert_eq!(
            decode(&h(GSO_TCPV6), &mut p),
            Err(VnetError::IpVersion(GSO_TCPV6))
        );
        assert_eq!(
            decode(&h(GSO_TCPV6 | GSO_ECN), &mut p),
            Err(VnetError::IpVersion(GSO_TCPV6 | GSO_ECN))
        );
        assert_eq!(
            decode(&h(GSO_UDP), &mut p),
            Err(VnetError::GsoType(GSO_UDP))
        );
        assert_eq!(
            decode(&h(GSO_ECN), &mut p),
            Ok(Decoded::Packet),
            "bare ECN is GSO_NONE"
        );
        let mut u = tcp4(100);
        u[9] = 17;
        let uh = VnetHdr {
            csum_offset: 6,
            ..h(GSO_UDP_L4)
        };
        assert_eq!(
            decode(&uh, &mut u),
            Ok(Decoded::Super(Superpacket {
                proto: GsoProto::Udp,
                csum_start: 20,
                hdr_len: 28,
                gso_size: 50,
            }))
        );
        let ue = VnetHdr {
            gso_type: GSO_UDP_L4 | GSO_ECN,
            ..uh
        };
        assert_eq!(
            decode(&ue, &mut u),
            Err(VnetError::Ecn(GSO_UDP_L4 | GSO_ECN))
        );
        // A zero gso_size is rejected.
        assert_eq!(
            decode(
                &VnetHdr {
                    gso_size: 0,
                    ..h(GSO_TCPV4)
                },
                &mut p
            ),
            Err(VnetError::ZeroGsoSize(GSO_TCPV4))
        );
        assert_eq!(
            decode(
                &VnetHdr {
                    flags: F_RSC_INFO,
                    ..h(GSO_TCPV4)
                },
                &mut p
            ),
            Err(VnetError::RscInfo)
        );
        // Checksum field past the end of the packet.
        let mut short = tcp4(0);
        assert!(
            decode(
                &VnetHdr {
                    csum_offset: 19,
                    ..h(GSO_TCPV4)
                },
                &mut short
            )
            .is_err()
        );
        assert!(decode(&h(GSO_TCPV4), &mut p[..30]).is_err());
    }

    #[test]
    fn plain_packet_checksum_finished() {
        let mut p = tcp4(3);
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[40..].copy_from_slice(b"abc");
        let mut want = p.clone();
        clawbula_core::packet::set_transport_checksum(&mut want);
        // The kernel leaves the pseudo-header sum (not inverted).
        let ps = clawbula_core::packet::ipv4_pseudoheader_checksum(
            &[10, 0, 0, 1],
            &[10, 0, 0, 2],
            6,
            23,
        );
        let ps = ((ps >> 16) + (ps & 0xffff)) as u16;
        p[36..38].copy_from_slice(&ps.to_be_bytes());
        let h = VnetHdr {
            flags: F_NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 16,
            ..VnetHdr::default()
        };
        assert_eq!(decode(&h, &mut p), Ok(Decoded::Packet));
        assert_eq!(p, want);
        // Without NEEDS_CSUM the packet is left alone.
        let mut q = want.clone();
        assert_eq!(decode(&VnetHdr::default(), &mut q), Ok(Decoded::Packet));
        assert_eq!(q, want);
        let bad = VnetHdr {
            csum_offset: 100,
            ..h
        };
        assert!(decode(&bad, &mut q).is_err());
    }
}
