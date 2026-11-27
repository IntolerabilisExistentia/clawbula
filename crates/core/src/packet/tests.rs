use super::checksum::fold;
use super::*;

use rand::{Rng, SeedableRng, rngs::StdRng};
use sha2::{Digest, Sha256};

fn a(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn be16_at(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32_at(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// A bare IPv4 header: IHL from the options, total length as given,
/// everything else zero.
fn v4_header(total_len: u16, proto: u8, src: [u8; 4], dst: [u8; 4], options: &[u8]) -> Vec<u8> {
    let hl = 20 + options.len();
    let mut b = vec![0u8; hl];
    b[0] = 0x40 | (hl >> 2) as u8;
    b[2..4].copy_from_slice(&total_len.to_be_bytes());
    b[9] = proto;
    b[12..16].copy_from_slice(&src);
    b[16..20].copy_from_slice(&dst);
    b[20..].copy_from_slice(options);
    b
}

fn v6_packet(src: &str, dst: &str, next: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 40 + payload.len()];
    b[0] = 0x60;
    b[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    b[6] = next;
    b[7] = 64;
    let IpAddr::V6(s) = a(src) else { panic!() };
    let IpAddr::V6(d) = a(dst) else { panic!() };
    b[8..24].copy_from_slice(&s.octets());
    b[24..40].copy_from_slice(&d.octets());
    b[40..].copy_from_slice(payload);
    b
}

const LL_ROUTERS: &str = "ff02::2";
const LL_NODES: &str = "ff02::1";

#[test]
fn new_packet_v4() {
    assert_eq!(
        ParsedPacket::parse(&[], true),
        Err(PacketError::PacketTooShort)
    );
    assert_eq!(
        ParsedPacket::parse(&[0x40], true),
        Err(PacketError::Ipv4PacketTooShort)
    );
    assert_eq!(
        ParsedPacket::parse(&[0x60], true),
        Err(PacketError::Ipv6PacketTooShort)
    );

    let b = v4_header(100, 0, [10, 0, 0, 1], [10, 0, 0, 2], &[0, 1, 0, 2]);
    assert_eq!(
        ParsedPacket::parse(&b, true),
        Err(PacketError::Ipv4InvalidHeaderLength)
    );

    assert_eq!(
        ParsedPacket::parse(&[0u8; 20], true),
        Err(PacketError::UnknownIpVersion)
    );

    let mut b = [0u8; 20];
    b[0] = 4 << 4 | (8 >> 2 & 0x0f);
    assert_eq!(
        ParsedPacket::parse(&b, true),
        Err(PacketError::Ipv4InvalidHeaderLength)
    );

    let mut b = v4_header(
        100,
        IP_PROTOCOL_TCP,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &[0, 1, 0, 2],
    );
    b.extend_from_slice(&[0, 3, 0, 4]);
    let p = ParsedPacket::parse(&b, true).unwrap();
    assert_eq!(p.protocol, IP_PROTOCOL_TCP);
    assert_eq!(p.local_addr, a("10.0.0.2"));
    assert_eq!(p.remote_addr, a("10.0.0.1"));
    assert_eq!(p.remote_port, 3);
    assert_eq!(p.local_port, 4);
    assert!(!p.fragment);

    let mut b = v4_header(100, 2, [10, 0, 0, 1], [10, 0, 0, 2], &[0, 1, 0, 2]);
    b.extend_from_slice(&[0, 5, 0, 6]);
    let p = ParsedPacket::parse(&b, false).unwrap();
    assert_eq!(p.protocol, 2);
    assert_eq!(p.local_addr, a("10.0.0.1"));
    assert_eq!(p.remote_addr, a("10.0.0.2"));
    assert_eq!(p.remote_port, 6);
    assert_eq!(p.local_port, 5);
    assert!(!p.fragment);
}

#[test]
fn new_packet_v6() {
    // Hop-by-hop with nothing after it is a truncated chain.
    let b = v6_packet(LL_ROUTERS, LL_NODES, 0, &[]);
    assert_eq!(
        ParsedPacket::parse(&b, true),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );

    let mut hbh = v6_packet(
        LL_ROUTERS,
        LL_NODES,
        60,
        &[58, 0, 1, 4, 0, 0, 0, 0, 128, 0, 0, 0],
    );
    hbh[7] = 128;
    assert_eq!(
        ParsedPacket::parse(&hbh[..41], true),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );
    assert_eq!(
        ParsedPacket::parse(&hbh[..49], true),
        Err(PacketError::Ipv6PacketTooShort)
    );

    let icmp = v6_packet(LL_ROUTERS, LL_NODES, 58, &[128, 0, 0x12, 0x34]);
    assert!(ParsedPacket::parse(&icmp, true).is_err());

    let echo = v6_packet(
        LL_ROUTERS,
        LL_NODES,
        58,
        &[128, 0, 0x12, 0x34, 0xab, 0xcd, 0x04, 0xd2],
    );
    let p = ParsedPacket::parse(&echo, true).unwrap();
    assert_eq!(p.protocol, IP_PROTOCOL_ICMPV6);
    assert_eq!(p.remote_addr, a("ff02::2"));
    assert_eq!(p.local_addr, a("ff02::1"));
    assert_eq!(p.remote_port, 0xabcd);
    assert_eq!(p.local_port, 0);
    assert!(!p.fragment);

    let min = v6_packet(LL_ROUTERS, LL_NODES, 58, &[1, 0, 0, 0]);
    let p = ParsedPacket::parse(&min, true).unwrap();
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (58, 0, 0, false)
    );

    // ESP, no next header, reserved protocol: terminal, no ports
    for proto in [50u8, 59, 255] {
        let mut b = echo.clone();
        b[6] = proto;
        let p = ParsedPacket::parse(&b, true).unwrap();
        assert_eq!(p.protocol, proto);
        assert_eq!(p.remote_addr, a("ff02::2"));
        assert_eq!(p.local_addr, a("ff02::1"));
        assert_eq!((p.remote_port, p.local_port, p.fragment), (0, 0, false));
    }

    let udp = v6_packet(
        LL_ROUTERS,
        LL_NODES,
        17,
        &[0x8d, 0x1b, 0, 22, 0, 12, 0, 0, 0xde, 0xad, 0xbe, 0xef],
    );
    let p = ParsedPacket::parse(&udp, true).unwrap();
    assert_eq!(p.protocol, IP_PROTOCOL_UDP);
    assert_eq!(p.remote_addr, a("ff02::2"));
    assert_eq!(p.local_addr, a("ff02::1"));
    assert_eq!((p.remote_port, p.local_port), (36123, 22));
    let p = ParsedPacket::parse(&udp, false).unwrap();
    assert_eq!(p.local_addr, a("ff02::2"));
    assert_eq!(p.remote_addr, a("ff02::1"));
    assert_eq!((p.local_port, p.remote_port), (36123, 22));
    assert_eq!(
        ParsedPacket::parse(&udp[..udp.len() - 10], false),
        Err(PacketError::Ipv6PacketTooShort)
    );

    let mut tcp = udp.clone();
    tcp[6] = IP_PROTOCOL_TCP;
    let p = ParsedPacket::parse(&tcp, true).unwrap();
    assert_eq!((p.protocol, p.remote_port, p.local_port), (6, 36123, 22));
    let p = ParsedPacket::parse(&tcp, false).unwrap();
    assert_eq!((p.local_port, p.remote_port), (36123, 22));
    assert_eq!(
        ParsedPacket::parse(&tcp[..tcp.len() - 10], false),
        Err(PacketError::Ipv6PacketTooShort)
    );

    // UDP behind AH: payload length 4 -> (4+2)*4 = 24 bytes
    let mut ah = vec![17u8, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ah.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]);
    ah.extend_from_slice(&[0x8d, 0x1b, 0x00, 0x16, 0, 0, 0, 0]);
    let b = v6_packet(LL_ROUTERS, LL_NODES, 51, &ah);
    let p = ParsedPacket::parse(&b, true).unwrap();
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (17, 36123, 22, false)
    );
    assert_eq!(
        ParsedPacket::parse(&b[..41], true),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );
    assert_eq!(
        ParsedPacket::parse(&b[..40], true),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );
}

#[test]
fn new_packet_ipv6_fragment() {
    let udp = [0x8d, 0x1b, 0x00, 0x16, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef];
    let mut first_payload = vec![17u8, 0, 0, 1, 0, 0, 0, 1];
    first_payload.extend_from_slice(&udp);
    let first = v6_packet(LL_ROUTERS, LL_NODES, 44, &first_payload);

    let p = ParsedPacket::parse(&first, true).unwrap();
    assert_eq!(p.remote_addr, a("ff02::2"));
    assert_eq!(p.local_addr, a("ff02::1"));
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (17, 36123, 22, false)
    );
    let p = ParsedPacket::parse(&first, false).unwrap();
    assert_eq!(p.local_addr, a("ff02::2"));
    assert_eq!(
        (p.protocol, p.local_port, p.remote_port, p.fragment),
        (17, 36123, 22, false)
    );

    let second = v6_packet(
        LL_ROUTERS,
        LL_NODES,
        44,
        &[17, 0, 0xb9, 1, 0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef],
    );
    let p = ParsedPacket::parse(&second, true).unwrap();
    assert_eq!(p.remote_addr, a("ff02::2"));
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (17, 0, 0, true)
    );
    let p = ParsedPacket::parse(&second, false).unwrap();
    assert_eq!(p.local_addr, a("ff02::2"));
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (17, 0, 0, true)
    );

    assert_eq!(
        ParsedPacket::parse(&second[..second.len() - 10], false),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );
}

#[test]
fn new_packet_v6_ext_header_overflow() {
    let real = 40 + 2048;
    let forged = 48;
    let mut pkt = vec![0u8; real + 4];
    pkt[0] = 0x60;
    pkt[6] = 60;
    pkt[40] = IP_PROTOCOL_TCP;
    pkt[41] = 255;
    pkt[forged + 2..forged + 4].copy_from_slice(&443u16.to_be_bytes());
    pkt[real + 2..real + 4].copy_from_slice(&22u16.to_be_bytes());
    let p = ParsedPacket::parse(&pkt, true).unwrap();
    assert_eq!(p.protocol, IP_PROTOCOL_TCP);
    assert_eq!(p.local_port, 22);
}

#[test]
fn new_packet_v6_ext_header_past_buffer() {
    let mut pkt = vec![0u8; 48];
    pkt[0] = 0x60;
    pkt[6] = 60;
    pkt[7] = 64;
    pkt[40] = 132;
    pkt[41] = 255;
    assert_eq!(
        ParsedPacket::parse(&pkt, true),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );
}

#[test]
fn new_packet_v6_ext_header_confusion() {
    let mut pkt = vec![0u8; 52];
    pkt[0] = 0x60;
    pkt[6] = 132;
    pkt[7] = 64;
    pkt[40..42].copy_from_slice(&0x1100u16.to_be_bytes());
    pkt[42..44].copy_from_slice(&445u16.to_be_bytes());
    pkt[48..50].copy_from_slice(&53u16.to_be_bytes());
    pkt[50..52].copy_from_slice(&53u16.to_be_bytes());
    let p = ParsedPacket::parse(&pkt, true).unwrap();
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (132, 0, 0, false)
    );

    let mut chained = vec![0u8; 60];
    chained[0] = 0x60;
    chained[6] = 0;
    chained[7] = 64;
    chained[40] = 132;
    chained[41] = 0;
    chained[48..50].copy_from_slice(&0x1100u16.to_be_bytes());
    chained[50..52].copy_from_slice(&445u16.to_be_bytes());
    let p = ParsedPacket::parse(&chained, true).unwrap();
    assert_eq!(
        (p.protocol, p.remote_port, p.local_port, p.fragment),
        (132, 0, 0, false)
    );
}

#[test]
fn new_packet_parsed_fields() {
    let mut v4 = vec![0u8; 28];
    v4[0] = 0x45;
    v4[9] = IP_PROTOCOL_TCP;
    v4[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    let p = ParsedPacket::parse(&v4, true).unwrap();
    assert_eq!((p.ip_hdr_len, p.frag_any, p.fragment), (20, false, false));

    let mut ff = vec![0u8; 28];
    ff[0] = 0x45;
    ff[9] = IP_PROTOCOL_UDP;
    ff[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let p = ParsedPacket::parse(&ff, true).unwrap();
    assert_eq!((p.ip_hdr_len, p.frag_any, p.fragment), (20, true, false));

    let mut nf = vec![0u8; 28];
    nf[0] = 0x45;
    nf[9] = IP_PROTOCOL_UDP;
    nf[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());
    let p = ParsedPacket::parse(&nf, true).unwrap();
    assert!(p.fragment && p.frag_any);

    let mut opts = vec![0u8; 32];
    opts[0] = 0x46;
    opts[9] = IP_PROTOCOL_TCP;
    opts[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    let p = ParsedPacket::parse(&opts, true).unwrap();
    assert_eq!((p.ip_hdr_len, p.frag_any), (24, false));

    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60;
    v6[6] = IP_PROTOCOL_TCP;
    let p = ParsedPacket::parse(&v6, true).unwrap();
    assert_eq!((p.ip_hdr_len, p.frag_any), (40, false));

    let mut hbh = vec![0u8; 60];
    hbh[0] = 0x60;
    hbh[6] = 0;
    hbh[40] = IP_PROTOCOL_TCP;
    let p = ParsedPacket::parse(&hbh, true).unwrap();
    assert_eq!((p.ip_hdr_len, p.frag_any), (48, false));

    let mut f6 = vec![0u8; 60];
    f6[0] = 0x60;
    f6[6] = 44;
    f6[40] = IP_PROTOCOL_UDP;
    let p = ParsedPacket::parse(&f6, true).unwrap();
    assert_eq!(
        (p.frag_any, p.fragment, p.protocol),
        (true, false, IP_PROTOCOL_UDP)
    );

    let mut f6n = f6.clone();
    f6n[42..44].copy_from_slice(&0x0008u16.to_be_bytes());
    let p = ParsedPacket::parse(&f6n, true).unwrap();
    assert!(p.fragment && p.frag_any);
}

#[test]
fn address_extraction() {
    let v4 = v4_header(20, 17, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    assert_eq!(destination_addr(&v4), Some(a("10.0.0.2")));
    assert_eq!(source_addr(&v4), Some(a("10.0.0.1")));
    assert_eq!(destination_addr(&v4[..19]), None);
    let v6 = v6_packet("fd00::1", "fd00::2", 17, &[]);
    assert_eq!(destination_addr(&v6), Some(a("fd00::2")));
    assert_eq!(source_addr(&v6), Some(a("fd00::1")));
    assert_eq!(destination_addr(&v6[..39]), None);
    assert_eq!(destination_addr(&[]), None);
    assert_eq!(destination_addr(&[0x50; 64]), None);
}

#[test]
fn create_reject_packet_v4() {
    let mut b = v4_header(20, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    b.extend_from_slice(&[0, 3, 0, 4]);
    let expected = 20 + 8 + 20 + 4;
    let mut out = vec![0u8; expected];
    assert_eq!(create_reject_packet(&b, &mut out), Some(expected));

    let mut b = v4_header(60, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 40]);
    b.extend_from_slice(&[0, 3, 0, 4, 0, 0, 0, 0]);
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    assert_eq!(
        create_reject_packet(&b, &mut out),
        Some(MAX_IPV4_REJECT_PACKET_SIZE)
    );

    let mut b = v4_header(60, 6, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 40]);
    b.extend_from_slice(&[0, 3, 0, 4]);
    b.extend_from_slice(&[0; 16]);
    let mut out = vec![0u8; 40];
    assert_eq!(create_reject_packet(&b, &mut out), Some(40));
}

#[test]
fn create_reject_packet_no_fragment() {
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    let mut b = v4_header(20, 17, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    b.extend_from_slice(&[0; 8]);
    b[6] = 0;
    b[7] = 1;
    assert_eq!(create_reject_packet(&b, &mut out), None);
    b[6] = 0x20;
    b[7] = 0;
    assert!(create_reject_packet(&b, &mut out).is_some());
    b[6] = 0;
    assert!(create_reject_packet(&b, &mut out).is_some());
    b[6] = 0x40;
    assert!(create_reject_packet(&b, &mut out).is_some());
}

#[test]
fn create_reject_packet_ipv6_no_fragment() {
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    let mut payload = vec![17u8, 0, 0, 9, 0, 0, 0, 1];
    payload.extend_from_slice(&[0; 8]);
    let p = v6_packet("fd00::1", "fd00::2", 44, &payload);
    assert_eq!(create_reject_packet(&p, &mut out), None);
    payload[2] = 0;
    payload[3] = 1;
    let p = v6_packet("fd00::1", "fd00::2", 44, &payload);
    assert!(create_reject_packet(&p, &mut out).is_some());
}

#[test]
fn create_reject_packet_no_icmp_error() {
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    for t in [3u8, 4, 5, 11, 12] {
        let mut b = v4_header(20, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        b.extend_from_slice(&[t, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(create_reject_packet(&b, &mut out), None, "type {t}");
    }
    for t in [0u8, 8, 13, 14] {
        let mut b = v4_header(20, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        b.extend_from_slice(&[t, 0, 0, 0, 0, 0, 0, 0]);
        assert!(create_reject_packet(&b, &mut out).is_some(), "type {t}");
    }
}

#[test]
fn create_reject_packet_respects_cap() {
    let inner = v6_packet("fd00::1", "fd00::2", 17, &[0; 20]);
    let seg_len = inner.len() + 32;
    let sentinel = [0xabu8; 16];
    let mut backing = vec![0u8; seg_len + 16];
    backing[seg_len..].copy_from_slice(&sentinel);
    // The Rust API cannot overrun: the slice length is the capacity.
    assert_eq!(create_reject_packet(&inner, &mut backing[..seg_len]), None);
    assert_eq!(&backing[seg_len..], &sentinel);
    assert!(create_reject_packet(&inner, &mut backing).is_some());
}

#[test]
fn create_reject_packet_ipv6_icmp() {
    let mut udp = [0u8; 20];
    udp[1] = 0x50;
    udp[2] = 0x01;
    udp[3] = 0xbb;
    let packet = v6_packet("fd00::1", "fd00::2", 17, &udp);
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    let n = create_reject_packet(&packet, &mut out).unwrap();
    let r = &out[..n];
    assert_eq!(n, 40 + 8 + packet.len());
    assert_eq!(r[0] & 0xf0, 0x60);
    assert_eq!(r[6], 58);
    assert_eq!(&r[8..24], &packet[24..40]);
    assert_eq!(&r[24..40], &packet[8..24]);
    assert_eq!((r[40], r[41]), (1, 1));
    assert_eq!(&r[48..], &packet[..]);
    let cs = ipv6_pseudoheader_checksum(
        r[8..24].try_into().unwrap(),
        r[24..40].try_into().unwrap(),
        58,
        (n - 40) as u32,
    );
    assert_eq!(tcpip_checksum(&r[40..], cs), 0);

    let large = v6_packet("fd00::1", "fd00::2", 17, &[0; 1200]);
    let n = create_reject_packet(&large, &mut out).unwrap();
    assert_eq!(n, 40 + 8 + 1000);
    assert_eq!(&out[48..n], &large[..1000]);
}

fn tcp_payload(seq: u32, ack: u32, flags: u8) -> [u8; 20] {
    let mut t = [0u8; 20];
    t[1] = 0x50;
    t[2] = 0x01;
    t[3] = 0xbb;
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = (20 >> 2) << 4;
    t[13] = flags;
    t
}

#[test]
fn create_reject_packet_ipv6_tcp() {
    let packet = v6_packet("fd00::1", "fd00::2", 6, &tcp_payload(1000, 0, 0b10));
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    let n = create_reject_packet(&packet, &mut out).unwrap();
    assert_eq!(n, 60);
    let r = &out[..n];
    assert_eq!(r[6], 6);
    assert_eq!(&r[8..24], &packet[24..40]);
    assert_eq!(&r[24..40], &packet[8..24]);
    let t = &r[40..];
    assert_eq!(be16_at(t, 0), 443);
    assert_eq!(be16_at(t, 2), 80);
    assert_eq!(t[13], 0b0001_0100);
    assert_eq!(be32_at(t, 8), 1001);
    let cs = ipv6_pseudoheader_checksum(
        r[8..24].try_into().unwrap(),
        r[24..40].try_into().unwrap(),
        6,
        20,
    );
    assert_eq!(tcpip_checksum(t, cs), 0);

    let packet = v6_packet("fd00::1", "fd00::2", 6, &tcp_payload(1000, 2000, 0b1_0000));
    let n = create_reject_packet(&packet, &mut out).unwrap();
    let t = &out[40..n];
    assert_eq!(t[13], 0b0000_0100);
    assert_eq!(be32_at(t, 4), 2000);
}

#[test]
fn create_reject_packet_ipv6_no_icmp_error() {
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    for t in 1u8..=4 {
        let mut payload = [0u8; 8];
        payload[0] = t;
        let p = v6_packet("fd00::1", "fd00::2", 58, &payload);
        assert_eq!(create_reject_packet(&p, &mut out), None);
    }
    for t in [128u8, 129, 133, 134] {
        let mut payload = [0u8; 8];
        payload[0] = t;
        let p = v6_packet("fd00::1", "fd00::2", 58, &payload);
        assert!(create_reject_packet(&p, &mut out).is_some());
    }
}

#[test]
fn create_reject_packet_ipv6_too_short() {
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    assert_eq!(create_reject_packet(&[0x60], &mut out), None);
    assert_eq!(create_reject_packet(&[0u8; 39], &mut out), None);
    assert_eq!(create_reject_packet(&[], &mut out), None);
}

#[test]
fn create_reject_packet_ipv6_extension_headers() {
    let mut payload = vec![6u8, 0, 0, 0, 0, 0, 0, 0];
    payload.extend_from_slice(&tcp_payload(1000, 2000, 0b1_0000));
    let p = v6_packet("fd00::1", "fd00::2", 0, &payload);
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    let n = create_reject_packet(&p, &mut out).unwrap();
    assert_eq!(n, 60);
    assert_eq!(out[6], 6);
    assert_eq!(out[40 + 13], 0b0000_0100);
}

#[test]
fn create_icmp_echo_response_v4() {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet[20] = 8;
    let mut out = vec![0u8; packet.len()];
    let n = create_icmp_echo_response(&packet, &mut out).unwrap();
    assert_eq!(n, 28);
    assert_eq!(out[0], 0x45);
    assert_eq!(&out[12..16], &[10, 0, 0, 2]);
    assert_eq!(&out[16..20], &[10, 0, 0, 1]);
    assert_eq!(out[20], 0);
    assert_eq!(tcpip_checksum(&out[..20], 0), 0);
    assert_eq!(tcpip_checksum(&out[20..], 0), 0);
    // Too small an output buffer is refused rather than panicking.
    assert_eq!(create_icmp_echo_response(&packet, &mut out[..27]), None);
}

#[test]
fn create_icmp_echo_response_v6() {
    let mut payload = [0u8; 8];
    payload[0] = 128;
    payload[4..6].copy_from_slice(&1u16.to_be_bytes());
    payload[6..8].copy_from_slice(&1u16.to_be_bytes());
    let mut packet = v6_packet("fd00::1", "fd00::2", 58, &payload);
    let cs = ipv6_pseudoheader_checksum(
        packet[8..24].try_into().unwrap(),
        packet[24..40].try_into().unwrap(),
        58,
        8,
    );
    let c = tcpip_checksum(&packet[40..], cs);
    packet[42..44].copy_from_slice(&c.to_be_bytes());

    let mut out = vec![0u8; packet.len()];
    let n = create_icmp_echo_response(&packet, &mut out).unwrap();
    let r = &out[..n];
    assert_eq!(r[0] >> 4, 6);
    assert_eq!(&r[8..24], &packet[24..40]);
    assert_eq!(&r[24..40], &packet[8..24]);
    assert_eq!(r[40], 129);
    let cs = ipv6_pseudoheader_checksum(
        r[8..24].try_into().unwrap(),
        r[24..40].try_into().unwrap(),
        58,
        8,
    );
    assert_eq!(tcpip_checksum(&r[40..], cs), 0);

    let mut p2 = packet.clone();
    p2[40] = 1;
    assert_eq!(create_icmp_echo_response(&p2, &mut out), None);
    let mut p3 = packet.clone();
    p3[6] = 6;
    assert_eq!(create_icmp_echo_response(&p3, &mut out), None);
}

#[test]
fn ipv6_find_upper_protocol_cases() {
    let ext_to_tcp = [6u8, 0, 0, 0, 0, 0, 0, 0];
    let ext_to_udp = [17u8, 0, 0, 0, 0, 0, 0, 0];
    let ext_to_routing = [43u8, 0, 0, 0, 0, 0, 0, 0];
    let ah_to_udp = [17u8, 0, 0, 0, 0, 0, 0, 0];
    let first_frag = [17u8, 0, 0, 1, 0, 0, 0, 1];
    let non_first_frag = [17u8, 0, 0, 9, 0, 0, 0, 1];
    let transport = [0u8, 80, 1, 187, 0, 0, 0, 0];
    let ext_to_hbh = [0u8; 8];

    let mut budget = Vec::new();
    for _ in 0..7 {
        budget.extend_from_slice(&ext_to_hbh);
    }
    budget.extend_from_slice(&ext_to_tcp);
    budget.extend_from_slice(&transport);

    let cat = |parts: &[&[u8]]| parts.concat();
    type Case = (&'static str, u8, Vec<u8>, Option<(u8, usize, bool, bool)>);
    let cases: Vec<Case> = vec![
        (
            "plain udp",
            17,
            transport.to_vec(),
            Some((17, 40, false, false)),
        ),
        (
            "hbh tcp",
            0,
            cat(&[&ext_to_tcp, &transport]),
            Some((6, 48, false, false)),
        ),
        (
            "routing tcp",
            43,
            cat(&[&ext_to_tcp, &transport]),
            Some((6, 48, false, false)),
        ),
        (
            "dest udp",
            60,
            cat(&[&ext_to_udp, &transport]),
            Some((17, 48, false, false)),
        ),
        (
            "hbh routing tcp",
            0,
            cat(&[&ext_to_routing, &ext_to_tcp, &transport]),
            Some((6, 56, false, false)),
        ),
        (
            "ah udp",
            51,
            cat(&[&ah_to_udp, &transport]),
            Some((17, 48, false, false)),
        ),
        (
            "first frag",
            44,
            cat(&[&first_frag, &transport]),
            Some((17, 48, false, true)),
        ),
        (
            "non-first frag",
            44,
            cat(&[&non_first_frag, &transport]),
            Some((17, 40, true, true)),
        ),
        (
            "sctp terminal",
            132,
            transport.to_vec(),
            Some((132, 40, false, false)),
        ),
        ("truncated", 0, vec![], None),
        ("past buffer", 0, vec![132, 255, 0, 0, 0, 0, 0, 0], None),
        ("budget", 0, budget, None),
    ];
    for (name, nh, payload, want) in cases {
        let p = v6_packet("fd00::1", "fd00::2", nh, &payload);
        let got = ipv6_find_upper_protocol(&p)
            .ok()
            .map(|u| (u.next_header, u.offset, u.is_fragment, u.any_fragment));
        assert_eq!(got, want, "{name}");
    }
    assert_eq!(
        ipv6_find_upper_protocol(&[0u8; 6]),
        Err(PacketError::Ipv6CouldNotFindPayload)
    );
}

#[test]
fn fold_cases() {
    for (i, w) in [
        (0u32, 0u16),
        (0xffff, 0xffff),
        (0x10000, 1),
        (0x1fffe, 0xffff),
        (0xffff_ffff, 0xffff),
    ] {
        assert_eq!(fold(i), w);
    }
}

#[test]
fn checksum_matches_reference() {
    // Plain 16-bit one's complement sum as the reference.
    fn reference(buf: &[u8], initial: u16) -> u16 {
        let mut acc = initial as u64;
        for c in buf.chunks(2) {
            acc += ((c[0] as u64) << 8) | c.get(1).copied().unwrap_or(0) as u64;
        }
        while acc > 0xffff {
            acc = (acc >> 16) + (acc & 0xffff);
        }
        acc as u16
    }
    let mut rng = StdRng::seed_from_u64(7);
    for len in (0..300).chain([511, 1023, 1500, 9001, 65535]) {
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf[..]);
        let init: u16 = rng.random();
        assert_eq!(checksum(&buf, init), reference(&buf, init), "len {len}");
        buf.fill(0xff);
        assert_eq!(
            checksum(&buf, 0xffff),
            reference(&buf, 0xffff),
            "len {len} all ones"
        );
    }
}

/// `cargo test --release -p clawbula-core checksum_speed -- --ignored --nocapture`
#[test]
#[ignore]
fn checksum_speed() {
    let buf: Vec<u8> = (0..1300u32).map(|i| i as u8).collect();
    let n = 2_000_000;
    let t = crate::time::Instant::now();
    let mut x = 0u16;
    for _ in 0..n {
        x ^= checksum(std::hint::black_box(&buf), 0);
    }
    let dispatch = t.elapsed();
    let t = crate::time::Instant::now();
    let mut y = 0u64;
    for _ in 0..n {
        y ^= super::checksum::sum_native(std::hint::black_box(&buf));
    }
    let generic = t.elapsed();
    let gbs = |d: std::time::Duration| (n * buf.len()) as f64 / d.as_secs_f64() / 1e9;
    println!(
        "checksum 1300B: dispatch {:.1} GB/s, baseline {:.1} GB/s ({x} {y})",
        gbs(dispatch),
        gbs(generic)
    );
}

// Known-answer vectors in testdata/packet_vectors.txt: frozen outputs of an
// earlier reference implementation that cannot be regenerated here.

fn hex_decode(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn fmt_parse(r: Result<ParsedPacket, PacketError>) -> String {
    fn ah(a: IpAddr) -> String {
        match a {
            IpAddr::V4(v) => hex::encode(v.octets()),
            IpAddr::V6(v) => hex::encode(v.octets()),
        }
    }
    match r {
        Err(e) => format!("err:{e}"),
        Ok(p) => format!(
            "ok:{},{},{},{},{},{},{},{}",
            ah(p.local_addr),
            ah(p.remote_addr),
            p.local_port,
            p.remote_port,
            p.protocol,
            p.fragment as u8,
            p.frag_any as u8,
            p.ip_hdr_len
        ),
    }
}

fn fmt_bytes(b: Option<&[u8]>, expected: &str) -> String {
    match b {
        None => "nil".into(),
        Some(b) if expected.starts_with("h:") => format!("h:{}", hex::encode(b)),
        Some(b) => format!("d:{}", hex::encode(&Sha256::digest(b)[..8])),
    }
}

#[test]
fn packet_vectors() {
    let data = include_str!("../../testdata/packet_vectors.txt");
    let mut n = 0;
    for line in data
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 9, "bad vector line {line}");
        let name = f[0];
        let pkt = hex_decode(f[1]);

        assert_eq!(
            fmt_parse(ParsedPacket::parse(&pkt, true)),
            f[2],
            "{name}: parse incoming"
        );
        assert_eq!(
            fmt_parse(ParsedPacket::parse(&pkt, false)),
            f[3],
            "{name}: parse outgoing"
        );

        let up = match ipv6_find_upper_protocol(&pkt) {
            Err(_) => "err".to_string(),
            Ok(u) => format!(
                "ok:{},{},{},{}",
                u.next_header, u.offset, u.is_fragment as u8, u.any_fragment as u8
            ),
        };
        assert_eq!(up, f[4], "{name}: ipv6 upper protocol");

        let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
        let r = create_reject_packet(&pkt, &mut out).map(|n| &out[..n]);
        assert_eq!(fmt_bytes(r, f[5]), f[5], "{name}: reject");

        let mut small = [0u8; 64];
        let r = create_reject_packet(&pkt, &mut small).map(|n| &small[..n]);
        assert_eq!(fmt_bytes(r, f[6]), f[6], "{name}: reject cap 64");

        let mut echo = vec![0u8; 10000];
        let r = create_icmp_echo_response(&pkt, &mut echo).map(|n| &echo[..n]);
        assert_eq!(fmt_bytes(r, f[7]), f[7], "{name}: echo");

        let mut cs = pkt.clone();
        set_transport_checksum(&mut cs);
        // The vectors record an empty packet as "nil".
        let cs = if cs.is_empty() { None } else { Some(&cs[..]) };
        assert_eq!(fmt_bytes(cs, f[8]), f[8], "{name}: set_transport_checksum");
        n += 1;
    }
    assert!(n > 900, "only {n} vectors");
}

#[test]
fn fuzz_never_panics() {
    let mut rng = StdRng::seed_from_u64(0x6e65_6275_6c61);
    let mut out = vec![0u8; MAX_REJECT_PACKET_SIZE];
    let mut small = [0u8; 48];
    let mut echo = vec![0u8; 256];
    let seeds: Vec<Vec<u8>> = {
        let mut s = vec![];
        let mut t = v4_header(40, 6, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        t.extend_from_slice(&tcp_payload(1, 2, 0b10));
        s.push(t);
        let mut u = v4_header(28, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        u.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        s.push(u);
        s.push(v6_packet(
            "fd00::1",
            "fd00::2",
            0,
            &[44, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4],
        ));
        s.push(v6_packet(
            "fd00::1",
            "fd00::2",
            51,
            &[17, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 8, 0, 0],
        ));
        s.push(v6_packet(
            "fd00::1",
            "fd00::2",
            58,
            &[128, 0, 0, 0, 1, 2, 3, 4],
        ));
        s
    };
    for i in 0..200_000 {
        let mut pkt = if i % 2 == 0 {
            let n = rng.random_range(0..160);
            let mut p = vec![0u8; n];
            rng.fill(&mut p[..]);
            if n > 0 && rng.random_bool(0.8) {
                p[0] = if rng.random_bool(0.5) { 0x40 } else { 0x60 } | (p[0] & 0x0f);
            }
            p
        } else {
            let mut p = seeds[rng.random_range(0..seeds.len())].clone();
            for _ in 0..rng.random_range(1..5) {
                let at = rng.random_range(0..p.len());
                p[at] = rng.random();
            }
            let cut = rng.random_range(0..=p.len());
            p.truncate(cut);
            p
        };
        let _ = ParsedPacket::parse(&pkt, true);
        let _ = ParsedPacket::parse(&pkt, false);
        let _ = ipv6_find_upper_protocol(&pkt);
        let _ = destination_addr(&pkt);
        let _ = source_addr(&pkt);
        if let Some(n) = create_reject_packet(&pkt, &mut out) {
            assert!(n <= MAX_REJECT_PACKET_SIZE);
            // A reject must itself parse.
            assert!(ParsedPacket::parse(&out[..n], true).is_ok());
        }
        let _ = create_reject_packet(&pkt, &mut small);
        let _ = create_icmp_echo_response(&pkt, &mut echo);
        set_transport_checksum(&mut pkt);
    }
}

#[test]
fn property_well_formed_ports() {
    let mut rng = StdRng::seed_from_u64(99);
    for _ in 0..10_000 {
        let sport: u16 = rng.random();
        let dport: u16 = rng.random();
        let proto = if rng.random_bool(0.5) {
            IP_PROTOCOL_TCP
        } else {
            IP_PROTOCOL_UDP
        };
        let mut l4 = vec![0u8; 20];
        l4[0..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        let pkt = if rng.random_bool(0.5) {
            let opts = vec![0u8; 4 * rng.random_range(0..=10)];
            let mut p = v4_header(0, proto, [10, 1, 2, 3], [10, 4, 5, 6], &opts);
            p.extend_from_slice(&l4);
            p
        } else {
            v6_packet("fd00::1", "fd00::2", proto, &l4)
        };
        let i = ParsedPacket::parse(&pkt, true).unwrap();
        assert_eq!(
            (i.remote_port, i.local_port, i.protocol),
            (sport, dport, proto)
        );
        let o = ParsedPacket::parse(&pkt, false).unwrap();
        assert_eq!((o.local_port, o.remote_port), (sport, dport));
        assert_eq!(i.local_addr, o.remote_addr);
        assert_eq!(Some(o.remote_addr), destination_addr(&pkt));
    }
}
