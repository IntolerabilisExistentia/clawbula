//! Segmentation of TSO/USO superpackets from a TUN opened with offloads.
//! [`Segmenter`] writes each segment (its own IP length, ID and checksum, TCP
//! sequence and flags, a complete L4 checksum) into a caller buffer and never
//! modifies the source, so a segment can be built straight into the buffer it
//! is sent from. Decoding the virtio header is the driver's job.

use super::checksum::{
    arr4, arr16, checksum, fold, ipv4_pseudoheader_checksum, ipv6_pseudoheader_checksum,
};
use super::{IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, IPV4_HEADER_LEN, IPV6_HEADER_LEN, be16};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GsoProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superpacket {
    pub proto: GsoProto,
    /// Offset of the transport header, including any IPv6 extension headers.
    pub csum_start: usize,
    /// L3 + L4 header length. The kernel's value is not trusted; see
    /// [`Superpacket::correct`].
    pub hdr_len: usize,
    /// Payload bytes per segment (the MSS for TCP).
    pub gso_size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GsoError {
    #[error("packet too short")]
    TooShort,
    #[error("gso size is zero")]
    ZeroGsoSize,
    #[error("unsupported ip version")]
    IpVersion,
    #[error("bad l3 header length")]
    BadL3Header,
    #[error("bad transport header length")]
    BadL4Header,
    #[error("header longer than {MAX_HDR_LEN} bytes")]
    HeaderTooLong,
    #[error("ip protocol does not match the gso type")]
    Protocol,
}

/// Largest L3+L4 header a superpacket may carry (options included).
pub const MAX_HDR_LEN: usize = 120;

/// TCP flags cleared on every segment except the last.
const TCP_FIN_PSH: u8 = 0x01 | 0x08;
/// Cleared on every segment except the first (RFC 3168 6.1.2).
const TCP_CWR: u8 = 0x80;

impl Superpacket {
    /// Recomputes `hdr_len` from the packet: on the forwarding path the
    /// kernel's value can be the length of the whole first segment.
    pub fn correct(mut self, pkt: &[u8]) -> Result<Superpacket, GsoError> {
        self.hdr_len = match self.proto {
            GsoProto::Udp => self.csum_start + 8,
            GsoProto::Tcp => {
                let at = self.csum_start + 12;
                if pkt.len() <= at {
                    return Err(GsoError::TooShort);
                }
                let th = ((pkt[at] >> 4) as usize) * 4;
                if !(20..=60).contains(&th) {
                    return Err(GsoError::BadL4Header);
                }
                self.csum_start + th
            }
        };
        if pkt.len() < self.hdr_len {
            return Err(GsoError::TooShort);
        }
        Ok(self)
    }
}

/// Cuts one superpacket into segments. Construction validates the headers;
/// [`Segmenter::write`] then cannot fail.
#[derive(Debug, Clone)]
pub struct Segmenter<'a> {
    pkt: &'a [u8],
    sp: Superpacket,
    v4: bool,
    count: usize,
    payload_len: usize,
    l4_hdr_len: usize,
    /// Pseudo-header sum over the addresses and protocol (the per-segment
    /// length is added per segment).
    pseudo: u32,
    seq: u32,
    flags: u8,
    ip_id: u16,
}

impl<'a> Segmenter<'a> {
    /// `pkt` is the whole superpacket as the kernel returned it. Its IP
    /// length fields are ignored (rewritten per segment).
    pub fn new(pkt: &'a [u8], sp: Superpacket) -> Result<Segmenter<'a>, GsoError> {
        if sp.gso_size == 0 {
            return Err(GsoError::ZeroGsoSize);
        }
        if pkt.len() < IPV4_HEADER_LEN
            || pkt.len() < sp.hdr_len
            || pkt.len() > 65535 + IPV6_HEADER_LEN
        {
            return Err(GsoError::TooShort);
        }
        if sp.hdr_len > MAX_HDR_LEN {
            return Err(GsoError::HeaderTooLong);
        }
        let v4 = match pkt[0] >> 4 {
            4 => true,
            6 => false,
            _ => return Err(GsoError::IpVersion),
        };
        let proto = match sp.proto {
            GsoProto::Tcp => IP_PROTOCOL_TCP,
            GsoProto::Udp => IP_PROTOCOL_UDP,
        };
        let cs = sp.csum_start;
        if v4 {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < IPV4_HEADER_LEN || ihl != cs {
                return Err(GsoError::BadL3Header);
            }
            if pkt[9] != proto {
                return Err(GsoError::Protocol);
            }
        } else {
            if pkt.len() < IPV6_HEADER_LEN || cs < IPV6_HEADER_LEN {
                return Err(GsoError::BadL3Header);
            }
            // Without extension headers the next header must match; with
            // them the kernel's csum_start is authoritative.
            if cs == IPV6_HEADER_LEN && pkt[6] != proto {
                return Err(GsoError::Protocol);
            }
        }
        if sp.hdr_len < cs {
            return Err(GsoError::BadL4Header);
        }
        let l4_hdr_len = sp.hdr_len - cs;
        match sp.proto {
            GsoProto::Tcp => {
                if pkt.len() < cs + 20 || ((pkt[cs + 12] >> 4) as usize) * 4 != l4_hdr_len {
                    return Err(GsoError::BadL4Header);
                }
            }
            GsoProto::Udp => {
                if l4_hdr_len != 8 {
                    return Err(GsoError::BadL4Header);
                }
            }
        }
        let payload_len = pkt.len() - sp.hdr_len;
        let count = payload_len.div_ceil(sp.gso_size).max(1);
        let pseudo = if v4 {
            ipv4_pseudoheader_checksum(arr4(pkt, 12), arr4(pkt, 16), proto as u32, 0)
        } else {
            ipv6_pseudoheader_checksum(arr16(pkt, 8), arr16(pkt, 24), proto as u32, 0)
        };
        let (seq, flags) = match sp.proto {
            GsoProto::Tcp => (
                u32::from_be_bytes([pkt[cs + 4], pkt[cs + 5], pkt[cs + 6], pkt[cs + 7]]),
                pkt[cs + 13],
            ),
            GsoProto::Udp => (0, 0),
        };
        Ok(Segmenter {
            pkt,
            sp,
            v4,
            count,
            payload_len,
            l4_hdr_len,
            pseudo,
            seq,
            flags,
            ip_id: if v4 { be16(pkt, 4) } else { 0 },
        })
    }

    pub fn packet(&self) -> &'a [u8] {
        self.pkt
    }

    pub fn geometry(&self) -> Superpacket {
        self.sp
    }

    /// Number of segments (at least one, even without payload).
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn segment_len(&self, i: usize) -> usize {
        self.sp.hdr_len + self.segment_payload(i).len()
    }

    #[cfg(test)]
    pub fn max_segment_len(&self) -> usize {
        self.sp.hdr_len + self.sp.gso_size.min(self.payload_len)
    }

    fn segment_payload(&self, i: usize) -> &'a [u8] {
        let start = (i * self.sp.gso_size).min(self.payload_len);
        let end = (start + self.sp.gso_size).min(self.payload_len);
        &self.pkt[self.sp.hdr_len + start..self.sp.hdr_len + end]
    }

    /// Writes segment `i` (< [`Segmenter::count`]) into the front of `out`
    /// and returns its length, or `None` if `out` is too small.
    pub fn write(&self, i: usize, out: &mut [u8]) -> Option<usize> {
        debug_assert!(i < self.count);
        let hl = self.sp.hdr_len;
        let cs = self.sp.csum_start;
        let payload = self.segment_payload(i);
        let len = hl + payload.len();
        let out = out.get_mut(..len)?;
        out[..hl].copy_from_slice(&self.pkt[..hl]);
        out[hl..].copy_from_slice(payload);

        if self.v4 {
            out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            out[4..6].copy_from_slice(&self.ip_id.wrapping_add(i as u16).to_be_bytes());
            out[10] = 0;
            out[11] = 0;
            let c = !checksum(&out[..cs], 0);
            out[10..12].copy_from_slice(&c.to_be_bytes());
        } else {
            out[4..6].copy_from_slice(&((len - IPV6_HEADER_LEN) as u16).to_be_bytes());
        }

        let l4_len = len - cs;
        let csum_at = match self.sp.proto {
            GsoProto::Tcp => {
                let seq = self.seq.wrapping_add((i * self.sp.gso_size) as u32);
                out[cs + 4..cs + 8].copy_from_slice(&seq.to_be_bytes());
                let mut f = self.flags;
                if i != 0 {
                    f &= !TCP_CWR;
                }
                if i != self.count - 1 {
                    f &= !TCP_FIN_PSH;
                }
                out[cs + 13] = f;
                cs + 16
            }
            GsoProto::Udp => {
                out[cs + 4..cs + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
                cs + 6
            }
        };
        out[csum_at] = 0;
        out[csum_at + 1] = 0;
        let pseudo = fold(self.pseudo.wrapping_add(l4_len as u32));
        let mut c = !checksum(&out[cs..], pseudo);
        if c == 0 && self.sp.proto == GsoProto::Udp {
            c = 0xffff;
        }
        out[csum_at..csum_at + 2].copy_from_slice(&c.to_be_bytes());
        debug_assert_eq!(self.l4_hdr_len, hl - cs);
        Some(len)
    }
}

/// Completes the partial checksum the kernel left (the pseudo-header sum at
/// `csum_start + csum_offset`) in place. A UDP result of zero becomes 0xffff.
pub fn finish_checksum(
    pkt: &mut [u8],
    csum_start: usize,
    csum_offset: usize,
) -> Result<(), GsoError> {
    let at = csum_start + csum_offset;
    if at + 2 > pkt.len() {
        return Err(GsoError::TooShort);
    }
    let partial = be16(pkt, at);
    pkt[at] = 0;
    pkt[at + 1] = 0;
    let mut c = !checksum(&pkt[csum_start..], partial);
    if csum_offset == 6 && c == 0 {
        c = 0xffff;
    }
    pkt[at..at + 2].copy_from_slice(&c.to_be_bytes());
    Ok(())
}

#[cfg(test)]
#[path = "gso_tests.rs"]
mod tests;
