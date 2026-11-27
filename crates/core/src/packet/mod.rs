//! IP packet inspection for the firewall and the data plane: parsing into the
//! firewall's 5-tuple, reject and echo reply construction, and checksums.
//! Nothing here allocates or panics, whatever bytes it is handed.

mod checksum;
pub mod gso;
mod reject;

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use checksum::{
    checksum, ipv4_pseudoheader_checksum, ipv6_pseudoheader_checksum, set_transport_checksum,
    tcpip_checksum,
};
pub use reject::{create_icmp_echo_response, create_reject_packet};

pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;

pub const IP_PROTOCOL_ICMP: u8 = 1;
pub const IP_PROTOCOL_TCP: u8 = 6;
pub const IP_PROTOCOL_UDP: u8 = 17;
pub const IP_PROTOCOL_ICMPV6: u8 = 58;
pub const ICMPV6_TYPE_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_TYPE_ECHO_REPLY: u8 = 129;

#[cfg(test)]
pub const MAX_IPV4_REJECT_PACKET_SIZE: usize = IPV4_HEADER_LEN + 8 + 60 + 8;
pub const MAX_IPV6_REJECT_PACKET_SIZE: usize = IPV6_HEADER_LEN + 8 + 1000;
/// A buffer this large always fits any reject packet.
pub const MAX_REJECT_PACKET_SIZE: usize = MAX_IPV6_REJECT_PACKET_SIZE;

const MIN_FW_PACKET_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    #[error("packet is too short")]
    PacketTooShort,
    #[error("packet is an unknown ip version")]
    UnknownIpVersion,
    #[error("invalid ipv4 header length")]
    Ipv4InvalidHeaderLength,
    #[error("ipv4 packet is too short")]
    Ipv4PacketTooShort,
    #[error("ipv6 packet is too short")]
    Ipv6PacketTooShort,
    /// Extension header chain truncated, too long, or running past the packet.
    #[error("could not find payload in ipv6 packet")]
    Ipv6CouldNotFindPayload,
}

/// The firewall's 5-tuple, oriented from our side, plus parse byproducts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParsedPacket {
    /// Our address: destination for incoming packets, source for outgoing.
    pub local_addr: IpAddr,
    pub remote_addr: IpAddr,
    /// Zero for ICMP.
    pub local_port: u16,
    /// For ICMP echo this is the identifier, used only for conntrack.
    pub remote_port: u16,
    pub protocol: u8,
    /// True only for non-first fragments, which carry no transport header.
    pub fragment: bool,
    /// Any fragmentation at all.
    pub frag_any: bool,
    /// Offset of the transport header (of the fragment header for a non-first
    /// IPv6 fragment).
    pub ip_hdr_len: usize,
}

impl Default for ParsedPacket {
    fn default() -> Self {
        ParsedPacket {
            local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            local_port: 0,
            remote_port: 0,
            protocol: 0,
            fragment: false,
            frag_any: false,
            ip_hdr_len: 0,
        }
    }
}

impl fmt::Display for ParsedPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{LocalAddr:{} RemoteAddr:{} LocalPort:{} RemotePort:{} Protocol:",
            self.local_addr, self.remote_addr, self.local_port, self.remote_port
        )?;
        match self.protocol {
            IP_PROTOCOL_TCP => write!(f, "tcp")?,
            IP_PROTOCOL_ICMP => write!(f, "icmp")?,
            IP_PROTOCOL_ICMPV6 => write!(f, "icmpv6")?,
            IP_PROTOCOL_UDP => write!(f, "udp")?,
            p => write!(f, "unknown {p}")?,
        }
        write!(f, " Fragment:{}}}", self.fragment)
    }
}

#[inline(always)]
fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

#[inline(always)]
fn v4_at(b: &[u8], at: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]))
}

#[inline(always)]
fn v6_at(b: &[u8], at: usize) -> IpAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[at..at + 16]);
    IpAddr::V6(Ipv6Addr::from(a))
}

/// Returns the declared IPv4 or IPv6 packet length if `data` contains at least
/// that many bytes, allowing receivers to strip trailing `obfs::DataPad` bytes.
#[inline]
pub fn ip_len(data: &[u8]) -> Option<usize> {
    let n = match *data.first()? >> 4 {
        4 if data.len() >= 4 => be16(data, 2) as usize,
        6 if data.len() >= 6 => IPV6_HEADER_LEN + be16(data, 4) as usize,
        _ => return None,
    };
    (n <= data.len()).then_some(n)
}

impl ParsedPacket {
    /// Validates an IP packet and extracts the fields the firewall needs.
    /// `incoming` selects the orientation: packets decrypted from a peer have
    /// a remote source, packets read from the tun a local one.
    pub fn parse(data: &[u8], incoming: bool) -> Result<ParsedPacket, PacketError> {
        if data.is_empty() {
            return Err(PacketError::PacketTooShort);
        }
        match data[0] >> 4 {
            4 => parse_v4(data, incoming),
            6 => parse_v6(data, incoming),
            _ => Err(PacketError::UnknownIpVersion),
        }
    }
}

fn parse_v4(data: &[u8], incoming: bool) -> Result<ParsedPacket, PacketError> {
    if data.len() < IPV4_HEADER_LEN {
        return Err(PacketError::Ipv4PacketTooShort);
    }

    let ihl = ((data[0] & 0x0f) as usize) << 2;
    if ihl < IPV4_HEADER_LEN {
        return Err(PacketError::Ipv4InvalidHeaderLength);
    }

    let flagsfrags = be16(data, 6);
    let fragment = flagsfrags & 0x1fff != 0;
    let frag_any = flagsfrags & 0x3fff != 0;
    let protocol = data[9];

    let mut min_len = ihl;
    if !fragment {
        min_len += if protocol == IP_PROTOCOL_ICMP {
            MIN_FW_PACKET_LEN + 2
        } else {
            MIN_FW_PACKET_LEN
        };
    }
    if data.len() < min_len {
        return Err(PacketError::Ipv4InvalidHeaderLength);
    }

    let src = v4_at(data, 12);
    let dst = v4_at(data, 16);
    let (local_addr, remote_addr) = if incoming { (dst, src) } else { (src, dst) };

    let (local_port, remote_port) = if fragment {
        (0, 0)
    } else if protocol == IP_PROTOCOL_ICMP {
        // Orientation does not matter for ICMP; the identifier is the "port".
        (0, be16(data, ihl + 4))
    } else if incoming {
        (be16(data, ihl + 2), be16(data, ihl))
    } else {
        (be16(data, ihl), be16(data, ihl + 2))
    };

    Ok(ParsedPacket {
        local_addr,
        remote_addr,
        local_port,
        remote_port,
        protocol,
        fragment,
        frag_any,
        ip_hdr_len: ihl,
    })
}

fn parse_v6(data: &[u8], incoming: bool) -> Result<ParsedPacket, PacketError> {
    let len = data.len();
    if len < IPV6_HEADER_LEN {
        return Err(PacketError::Ipv6PacketTooShort);
    }

    let src = v6_at(data, 8);
    let dst = v6_at(data, 24);
    let (local_addr, remote_addr) = if incoming { (dst, src) } else { (src, dst) };

    let up = ipv6_find_upper_protocol(data)?;
    let mut p = ParsedPacket {
        local_addr,
        remote_addr,
        local_port: 0,
        remote_port: 0,
        protocol: up.next_header,
        fragment: up.is_fragment,
        frag_any: up.any_fragment,
        ip_hdr_len: up.offset,
    };
    if up.is_fragment {
        return Ok(p);
    }

    let off = up.offset;
    match up.next_header {
        IP_PROTOCOL_ICMPV6 => {
            // Only echo requests and replies carry an identifier we read.
            if len < off + 4 {
                return Err(PacketError::Ipv6PacketTooShort);
            }
            if matches!(data[off], ICMPV6_TYPE_ECHO_REQUEST | ICMPV6_TYPE_ECHO_REPLY) {
                if len < off + 6 {
                    return Err(PacketError::Ipv6PacketTooShort);
                }
                p.remote_port = be16(data, off + 4);
            }
        }
        IP_PROTOCOL_TCP | IP_PROTOCOL_UDP => {
            if len < off + 4 {
                return Err(PacketError::Ipv6PacketTooShort);
            }
            if incoming {
                p.remote_port = be16(data, off);
                p.local_port = be16(data, off + 2);
            } else {
                p.local_port = be16(data, off);
                p.remote_port = be16(data, off + 2);
            }
        }
        // Protocols the firewall doesn't inspect get no ports.
        _ => {}
    }
    Ok(p)
}

/// Result of [`ipv6_find_upper_protocol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6UpperProtocol {
    /// For a non-first fragment, the fragmented protocol.
    pub next_header: u8,
    /// For a non-first fragment, the fragment header, as there is no
    /// transport header.
    pub offset: usize,
    pub is_fragment: bool,
    pub any_fragment: bool,
}

/// Walks the extension header chain (Hop-by-Hop, Routing, Fragment, Destination
/// Options, AH); any other next header is terminal. Fails on truncation or
/// more than 8 extension headers.
pub fn ipv6_find_upper_protocol(packet: &[u8]) -> Result<Ipv6UpperProtocol, PacketError> {
    const MAX_IPV6_EXT_HEADERS: usize = 8;
    const ERR: PacketError = PacketError::Ipv6CouldNotFindPayload;
    if packet.len() < IPV6_HEADER_LEN {
        return Err(ERR);
    }
    let mut next_header = packet[6];
    let mut offset = IPV6_HEADER_LEN;
    let mut any_fragment = false;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            0 | 43 | 60 => {
                if packet.len() < offset + 2 {
                    return Err(ERR);
                }
                next_header = packet[offset];
                offset += (packet[offset + 1] as usize + 1) << 3;
            }
            44 => {
                if packet.len() < offset + 8 {
                    return Err(ERR);
                }
                any_fragment = true;
                if packet[offset + 2] != 0 || packet[offset + 3] & 0xf8 != 0 {
                    return Ok(Ipv6UpperProtocol {
                        next_header: packet[offset],
                        offset,
                        is_fragment: true,
                        any_fragment,
                    });
                }
                next_header = packet[offset];
                offset += 8;
            }
            51 => {
                if packet.len() < offset + 2 {
                    return Err(ERR);
                }
                next_header = packet[offset];
                offset += (packet[offset + 1] as usize + 2) << 2;
            }
            _ => {
                if offset > packet.len() {
                    return Err(ERR);
                }
                return Ok(Ipv6UpperProtocol {
                    next_header,
                    offset,
                    is_fragment: false,
                    any_fragment,
                });
            }
        }
    }
    Err(ERR)
}

/// Destination address of a raw IP packet, without any other validation.
#[inline]
#[cfg(test)]
pub fn destination_addr(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= IPV4_HEADER_LEN => Some(v4_at(packet, 16)),
        6 if packet.len() >= IPV6_HEADER_LEN => Some(v6_at(packet, 24)),
        _ => None,
    }
}

#[inline]
#[cfg(test)]
pub fn source_addr(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= IPV4_HEADER_LEN => Some(v4_at(packet, 12)),
        6 if packet.len() >= IPV6_HEADER_LEN => Some(v6_at(packet, 8)),
        _ => None,
    }
}
