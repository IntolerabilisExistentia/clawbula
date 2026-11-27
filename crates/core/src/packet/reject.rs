//! Reject (ICMP unreachable / TCP RST) and ICMP echo reply construction.

use super::checksum::{
    arr4, arr16, ipv4_pseudoheader_checksum, ipv6_pseudoheader_checksum, tcpip_checksum,
};
use super::{IPV4_HEADER_LEN, IPV6_HEADER_LEN, ipv6_find_upper_protocol};

#[inline(always)]
fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline(always)]
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

#[inline(always)]
fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Builds the reject answering `packet` into `out`: a TCP RST for TCP, else
/// an ICMP(v6) administratively prohibited. `None` when no reject should be
/// sent (non-first fragments, ICMP errors, malformed input) or `out` is too
/// small.
pub fn create_reject_packet(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER_LEN {
                return None;
            }
            if packet[6] & 0x1f != 0 || packet[7] != 0 {
                return None;
            }
            match packet[9] {
                6 => ipv4_reject_tcp(packet, out),
                _ => ipv4_reject_icmp(packet, out),
            }
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return None;
            }
            let up = ipv6_find_upper_protocol(packet).ok()?;
            if up.is_fragment {
                return None;
            }
            match up.next_header {
                6 => ipv6_reject_tcp(packet, out, up.offset),
                p => ipv6_reject_icmp(packet, out, p, up.offset),
            }
        }
        _ => None,
    }
}

fn write_ipv4_header(hdr: &mut [u8], total_len: usize, proto: u8, packet: &[u8]) {
    hdr[0] = (4 << 4) | (IPV4_HEADER_LEN >> 2) as u8;
    hdr[1] = 0;
    put16(hdr, 2, total_len as u16);
    hdr[4..8].fill(0);
    hdr[8] = 64;
    hdr[9] = proto;
    hdr[10] = 0;
    hdr[11] = 0;
    hdr[12..16].copy_from_slice(&packet[16..20]);
    hdr[16..20].copy_from_slice(&packet[12..16]);
    let c = tcpip_checksum(&hdr[..IPV4_HEADER_LEN], 0);
    put16(hdr, 10, c);
}

fn ipv4_reject_icmp(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    let ihl = ((packet[0] & 0x0f) as usize) << 2;
    if packet.len() < ihl {
        return None;
    }
    // Never answer an ICMP error with an ICMP error.
    if packet[9] == 1 && packet.len() > ihl && matches!(packet[ihl], 3 | 4 | 5 | 11 | 12) {
        return None;
    }
    // The body is the original header plus the first 8 bytes of payload.
    let body_len = packet.len().min(ihl + 8);
    let out_len = IPV4_HEADER_LEN + 8 + body_len;
    if out_len > out.len() {
        return None;
    }
    let out = &mut out[..out_len];
    let (hdr, icmp) = out.split_at_mut(IPV4_HEADER_LEN);
    write_ipv4_header(hdr, out_len, 1, packet);

    icmp[0] = 3; // destination unreachable
    icmp[1] = 13; // communication administratively prohibited
    icmp[2..8].fill(0);
    icmp[8..].copy_from_slice(&packet[..body_len]);
    let c = tcpip_checksum(icmp, 0);
    put16(icmp, 2, c);
    Some(out_len)
}

/// Fills a TCP RST answering `tcp_in` as Linux netfilter does
/// (`nf_reject_ipv4.c`).
fn write_tcp_rst(tcp_out: &mut [u8], tcp_in: &[u8]) {
    const TCP_LEN: usize = 20;
    let mut seq = 0u32;
    let mut ack_seq = 0u32;
    let mut flags = 0b0000_0100u8;
    if tcp_in[13] & 0b0001_0000 != 0 {
        seq = get32(tcp_in, 8);
    } else {
        let syn = ((tcp_in[13] & 0b10) >> 1) as u32;
        let fin = (tcp_in[13] & 0b1) as u32;
        let data_off = ((tcp_in[12] >> 4) as u32) << 2;
        ack_seq = get32(tcp_in, 4)
            .wrapping_add(syn)
            .wrapping_add(fin)
            .wrapping_add(tcp_in.len() as u32)
            .wrapping_sub(data_off);
        flags |= 0b0001_0000;
    }
    tcp_out[0..2].copy_from_slice(&tcp_in[2..4]);
    tcp_out[2..4].copy_from_slice(&tcp_in[0..2]);
    put32(tcp_out, 4, seq);
    put32(tcp_out, 8, ack_seq);
    tcp_out[12] = ((TCP_LEN >> 2) << 4) as u8;
    tcp_out[13] = flags;
    tcp_out[14..20].fill(0);
}

fn ipv4_reject_tcp(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    const TCP_LEN: usize = 20;
    let ihl = ((packet[0] & 0x0f) as usize) << 2;
    let out_len = IPV4_HEADER_LEN + TCP_LEN;
    if packet.len() < ihl + TCP_LEN || out_len > out.len() {
        return None;
    }
    let out = &mut out[..out_len];
    let (hdr, tcp) = out.split_at_mut(IPV4_HEADER_LEN);
    write_ipv4_header(hdr, out_len, 6, packet);
    write_tcp_rst(tcp, &packet[ihl..]);
    let csum = ipv4_pseudoheader_checksum(arr4(hdr, 12), arr4(hdr, 16), 6, TCP_LEN as u32);
    let c = tcpip_checksum(tcp, csum);
    put16(tcp, 16, c);
    Some(out_len)
}

fn write_ipv6_header(hdr: &mut [u8], payload_len: usize, next: u8, packet: &[u8]) {
    hdr[0] = 6 << 4;
    hdr[1..4].fill(0);
    put16(hdr, 4, payload_len as u16);
    hdr[6] = next;
    hdr[7] = 64;
    hdr[8..24].copy_from_slice(&packet[24..40]);
    hdr[24..40].copy_from_slice(&packet[8..24]);
}

fn ipv6_reject_icmp(packet: &[u8], out: &mut [u8], proto: u8, offset: usize) -> Option<usize> {
    if proto == 58 && packet.len() > offset && (1..=4).contains(&packet[offset]) {
        return None;
    }
    // As much of the original as fits in 1000 bytes, to stay under any tunnel MTU.
    let body_len = packet.len().min(1000);
    let out_len = IPV6_HEADER_LEN + 8 + body_len;
    if out_len > out.len() {
        return None;
    }
    let out = &mut out[..out_len];
    let (hdr, icmp) = out.split_at_mut(IPV6_HEADER_LEN);
    let payload_len = out_len - IPV6_HEADER_LEN;
    write_ipv6_header(hdr, payload_len, 58, packet);

    icmp[0] = 1;
    icmp[1] = 1;
    icmp[2..8].fill(0);
    icmp[8..].copy_from_slice(&packet[..body_len]);
    let csum =
        ipv6_pseudoheader_checksum(arr16(hdr, 8), arr16(hdr, 24), 58, payload_len as u16 as u32);
    let c = tcpip_checksum(icmp, csum);
    put16(icmp, 2, c);
    Some(out_len)
}

fn ipv6_reject_tcp(packet: &[u8], out: &mut [u8], offset: usize) -> Option<usize> {
    const TCP_LEN: usize = 20;
    let out_len = IPV6_HEADER_LEN + TCP_LEN;
    if packet.len() < offset + TCP_LEN || out_len > out.len() {
        return None;
    }
    let out = &mut out[..out_len];
    let (hdr, tcp) = out.split_at_mut(IPV6_HEADER_LEN);
    write_ipv6_header(hdr, TCP_LEN, 6, packet);
    write_tcp_rst(tcp, &packet[offset..]);
    let csum = ipv6_pseudoheader_checksum(arr16(hdr, 8), arr16(hdr, 24), 6, TCP_LEN as u32);
    let c = tcpip_checksum(tcp, csum);
    put16(tcp, 16, c);
    Some(out_len)
}

/// Builds the ICMP(v6) echo reply to a simple, unfragmented echo request.
/// `None` when `packet` is not such a request or `out` is shorter than it.
pub fn create_icmp_echo_response(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    match packet.first()? >> 4 {
        4 => icmpv4_echo_response(packet, out),
        6 => icmpv6_echo_response(packet, out),
        _ => None,
    }
}

fn icmpv4_echo_response(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = packet.len();
    if !((28..=9001).contains(&n) && packet[0] == 0x45 && packet[9] == 0x01 && packet[20] == 0x08) {
        return None;
    }
    if packet[7] != 0 || packet[6] & 0x2f != 0 {
        return None;
    }
    if out.len() < n {
        return None;
    }
    let out = &mut out[..n];
    out.copy_from_slice(packet);
    let (ip, icmp) = out.split_at_mut(20);
    ip[12..16].copy_from_slice(&packet[16..20]);
    ip[16..20].copy_from_slice(&packet[12..16]);
    ip[10] = 0;
    ip[11] = 0;
    let c = tcpip_checksum(ip, 0);
    put16(ip, 10, c);

    icmp[0] = 0;
    icmp[2] = 0;
    icmp[3] = 0;
    let c = tcpip_checksum(icmp, 0);
    put16(icmp, 2, c);
    Some(n)
}

fn icmpv6_echo_response(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = packet.len();
    if !(IPV6_HEADER_LEN + 8..=9001).contains(&n) {
        return None;
    }
    if packet[6] != 58 || packet[IPV6_HEADER_LEN] != 128 {
        return None;
    }
    if out.len() < n {
        return None;
    }
    let out = &mut out[..n];
    out.copy_from_slice(packet);
    out[8..24].copy_from_slice(&packet[24..40]);
    out[24..40].copy_from_slice(&packet[8..24]);
    let (hdr, icmp) = out.split_at_mut(IPV6_HEADER_LEN);
    icmp[0] = 129;
    icmp[2] = 0;
    icmp[3] = 0;
    let csum = ipv6_pseudoheader_checksum(arr16(hdr, 8), arr16(hdr, 24), 58, icmp.len() as u32);
    let c = tcpip_checksum(icmp, csum);
    put16(icmp, 2, c);
    Some(n)
}
