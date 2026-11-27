//! Superpacket segmentation and partial checksum completion tests.

use super::*;
use crate::packet::set_transport_checksum;

/// One's complement sum of `b` seeded with `pseudo` is all ones.
fn verify(b: &[u8], pseudo: u16) -> bool {
    checksum(b, pseudo) == 0xffff
}

fn pseudo4(seg: &[u8], proto: u8, l4: usize) -> u16 {
    fold(ipv4_pseudoheader_checksum(
        arr4(seg, 12),
        arr4(seg, 16),
        proto as u32,
        l4 as u32,
    ))
}

fn pseudo6(seg: &[u8], proto: u8, l4: usize) -> u16 {
    fold(ipv6_pseudoheader_checksum(
        arr16(seg, 8),
        arr16(seg, 24),
        proto as u32,
        l4 as u32,
    ))
}

/// IPv4/TCP superpacket with `pay` bytes of payload, ACK|PSH.
fn tso4(pay: usize, mss: usize) -> (Vec<u8>, Superpacket) {
    let mut p = vec![0u8; 40 + pay];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((40 + pay) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
    p[8] = 64;
    p[9] = IP_PROTOCOL_TCP;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    p[20..22].copy_from_slice(&12345u16.to_be_bytes());
    p[22..24].copy_from_slice(&80u16.to_be_bytes());
    p[24..28].copy_from_slice(&10000u32.to_be_bytes());
    p[28..32].copy_from_slice(&20000u32.to_be_bytes());
    p[32] = 0x50;
    p[33] = 0x18;
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    for i in 0..pay {
        p[40 + i] = i as u8;
    }
    let sp = Superpacket {
        proto: GsoProto::Tcp,
        csum_start: 20,
        hdr_len: 40,
        gso_size: mss,
    };
    (p, sp)
}

fn tso6(pay: usize, mss: usize, flags: u8) -> (Vec<u8>, Superpacket) {
    let mut p = vec![0u8; 60 + pay];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((20 + pay) as u16).to_be_bytes());
    p[6] = IP_PROTOCOL_TCP;
    p[7] = 64;
    p[8] = 0xfe;
    p[9] = 0x80;
    p[23] = 1;
    p[24] = 0xfe;
    p[25] = 0x80;
    p[39] = 2;
    p[40..42].copy_from_slice(&12345u16.to_be_bytes());
    p[42..44].copy_from_slice(&80u16.to_be_bytes());
    p[44..48].copy_from_slice(&7u32.to_be_bytes());
    p[48..52].copy_from_slice(&99u32.to_be_bytes());
    p[52] = 0x50;
    p[53] = flags;
    p[54..56].copy_from_slice(&65535u16.to_be_bytes());
    for i in 0..pay {
        p[60 + i] = i as u8;
    }
    let sp = Superpacket {
        proto: GsoProto::Tcp,
        csum_start: 40,
        hdr_len: 60,
        gso_size: mss,
    };
    (p, sp)
}

fn uso(v6: bool, pay: usize, size: usize) -> (Vec<u8>, Superpacket) {
    let ip = if v6 { 40 } else { 20 };
    let mut p = vec![0u8; ip + 8 + pay];
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + pay) as u16).to_be_bytes());
        p[6] = IP_PROTOCOL_UDP;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 1;
        p[24] = 0xfd;
        p[39] = 2;
    } else {
        p[0] = 0x45;
        p[1] = 0x02; // ECT(0), must survive on every segment
        p[2..4].copy_from_slice(&((ip + 8 + pay) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0x1000u16.to_be_bytes());
        p[8] = 64;
        p[9] = IP_PROTOCOL_UDP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    }
    p[ip..ip + 2].copy_from_slice(&5000u16.to_be_bytes());
    p[ip + 2..ip + 4].copy_from_slice(&443u16.to_be_bytes());
    p[ip + 4..ip + 6].copy_from_slice(&((8 + pay) as u16).to_be_bytes());
    for i in 0..pay {
        p[ip + 8 + i] = (i * 7) as u8;
    }
    let sp = Superpacket {
        proto: GsoProto::Udp,
        csum_start: ip,
        hdr_len: ip + 8,
        gso_size: size,
    };
    (p, sp)
}

fn segments(p: &[u8], sp: Superpacket) -> Vec<Vec<u8>> {
    let s = Segmenter::new(p, sp).unwrap();
    (0..s.count())
        .map(|i| {
            let mut out = vec![0xeeu8; s.max_segment_len() + 7];
            let n = s.write(i, &mut out).unwrap();
            assert_eq!(n, s.segment_len(i));
            out.truncate(n);
            out
        })
        .collect()
}

#[test]
fn tcp_v4() {
    let (p, sp) = tso4(300, 100);
    let segs = segments(&p, sp);
    assert_eq!(segs.len(), 3);
    for (i, s) in segs.iter().enumerate() {
        assert_eq!(s.len(), 140);
        assert_eq!(be16(s, 2), 140);
        assert_eq!(be16(s, 4), 0x4242 + i as u16);
        assert_eq!(
            u32::from_be_bytes(s[24..28].try_into().unwrap()),
            10000 + 100 * i as u32
        );
        assert_eq!(s[33], if i == 2 { 0x18 } else { 0x10 }, "seg {i} flags");
        assert!(verify(&s[..20], 0), "seg {i} ip csum");
        assert!(
            verify(&s[20..], pseudo4(s, IP_PROTOCOL_TCP, 120)),
            "seg {i} tcp csum"
        );
        assert_eq!(&s[40..], &p[40 + 100 * i..140 + 100 * i]);
    }
    // The source is left untouched.
    assert_eq!(p, tso4(300, 100).0);
}

#[test]
fn tcp_v4_odd_tail() {
    let (p, sp) = tso4(251, 100);
    let segs = segments(&p, sp);
    let lens: Vec<usize> = segs.iter().map(|s| s.len() - 40).collect();
    assert_eq!(lens, [100, 100, 51]);
    for s in &segs {
        assert!(verify(&s[..20], 0));
        assert!(verify(&s[20..], pseudo4(s, IP_PROTOCOL_TCP, s.len() - 20)));
    }
}

#[test]
fn tcp_v6_fin_psh() {
    let (p, sp) = tso6(240, 120, 0x19);
    let segs = segments(&p, sp);
    assert_eq!(segs.len(), 2);
    for (i, s) in segs.iter().enumerate() {
        assert_eq!(s.len(), 180);
        assert_eq!(be16(s, 4), 140);
        assert_eq!(
            u32::from_be_bytes(s[44..48].try_into().unwrap()),
            7 + 120 * i as u32
        );
        assert_eq!(s[53], if i == 1 { 0x19 } else { 0x10 });
        assert!(verify(&s[40..], pseudo6(s, IP_PROTOCOL_TCP, 140)));
    }
}

#[test]
fn tcp_cwr_first_only() {
    let (mut p, sp) = tso4(300, 100);
    p[33] = 0x80 | 0x40 | 0x10 | 0x08;
    for (i, s) in segments(&p, sp).iter().enumerate() {
        assert_eq!(s[33] & 0x80 != 0, i == 0);
        assert_ne!(s[33] & 0x40, 0);
        assert_eq!(s[33] & 0x08 != 0, i == 2);
        assert!(verify(&s[..20], 0));
        assert!(verify(&s[20..], pseudo4(s, IP_PROTOCOL_TCP, 120)));
    }
}

#[test]
fn tcp_options_and_seq_wrap() {
    let (base, _) = tso4(0, 1);
    let mut p = base[..40].to_vec();
    p[32] = 0x80; // data offset 8: 12 bytes of options
    p.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
    p.extend((0..1000).map(|i| (i * 3) as u8));
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[24..28].copy_from_slice(&(u32::MAX - 150).to_be_bytes());
    let sp = Superpacket {
        proto: GsoProto::Tcp,
        csum_start: 20,
        hdr_len: 1052, // the whole first packet, as on the forwarding path
        gso_size: 300,
    }
    .correct(&p)
    .unwrap();
    assert_eq!(sp.hdr_len, 52);
    let segs = segments(&p, sp);
    assert_eq!(segs.len(), 4);
    for (i, s) in segs.iter().enumerate() {
        assert_eq!(&s[40..52], &p[40..52], "options copied");
        let seq = u32::from_be_bytes(s[24..28].try_into().unwrap());
        assert_eq!(seq, (u32::MAX - 150).wrapping_add(300 * i as u32));
        assert!(verify(&s[20..], pseudo4(s, IP_PROTOCOL_TCP, s.len() - 20)));
    }
    let udp = Superpacket {
        proto: GsoProto::Udp,
        csum_start: 20,
        hdr_len: 999,
        gso_size: 1,
    };
    assert_eq!(udp.correct(&p).unwrap().hdr_len, 28);
    assert_eq!(sp.correct(&p[..30]), Err(GsoError::TooShort));
}

#[test]
fn udp_v4() {
    let (p, sp) = uso(false, 250, 100);
    let segs = segments(&p, sp);
    assert_eq!(segs.len(), 3);
    for (i, s) in segs.iter().enumerate() {
        let pay = if i == 2 { 50 } else { 100 };
        assert_eq!(s.len(), 28 + pay);
        assert_eq!(s[1], 0x02, "tos kept");
        assert_eq!(be16(s, 2) as usize, 28 + pay);
        assert_eq!(be16(s, 4), 0x1000 + i as u16);
        assert_eq!(be16(s, 24) as usize, 8 + pay);
        assert!(verify(&s[..20], 0));
        assert!(verify(&s[20..], pseudo4(s, IP_PROTOCOL_UDP, 8 + pay)));
    }
}

#[test]
fn udp_v6() {
    let (p, sp) = uso(true, 300, 150);
    let segs = segments(&p, sp);
    assert_eq!(segs.len(), 2);
    for s in &segs {
        assert_eq!(be16(s, 4), 158);
        assert_eq!(be16(s, 44), 158);
        assert!(verify(&s[40..], pseudo6(s, IP_PROTOCOL_UDP, 158)));
    }
}

#[test]
fn matches_naive_segmentation() {
    for (p, sp) in [
        tso4(9000, 1448),
        tso4(65495, 1260),
        tso6(9001, 1220, 0x18),
        uso(false, 7000, 1200),
        uso(true, 1, 1200),
    ] {
        let s = Segmenter::new(&p, sp).unwrap();
        for (i, seg) in segments(&p, sp).into_iter().enumerate() {
            let mut naive = seg.clone();
            let at = if sp.proto == GsoProto::Tcp {
                sp.csum_start + 16
            } else {
                sp.csum_start + 6
            };
            naive[at] = 0x55;
            set_transport_checksum(&mut naive);
            assert_eq!(seg, naive, "segment {i} of {}", s.count());
        }
    }
}

#[test]
fn header_only_is_one_segment() {
    let (p, sp) = tso4(0, 100);
    let segs = segments(&p, sp);
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].len(), 40);
    assert!(verify(
        &segs[0][20..],
        pseudo4(&segs[0], IP_PROTOCOL_TCP, 20)
    ));
}

#[test]
fn rejects_bad_geometry() {
    let (p, sp) = tso4(300, 100);
    let bad = |sp: Superpacket, p: &[u8]| Segmenter::new(p, sp).unwrap_err();
    assert_eq!(
        bad(Superpacket { gso_size: 0, ..sp }, &p),
        GsoError::ZeroGsoSize
    );
    assert_eq!(
        bad(Superpacket { hdr_len: 44, ..sp }, &p),
        GsoError::BadL4Header
    );
    assert_eq!(
        bad(
            Superpacket {
                csum_start: 24,
                ..sp
            },
            &p
        ),
        GsoError::BadL3Header
    );
    assert_eq!(
        bad(
            Superpacket {
                proto: GsoProto::Udp,
                ..sp
            },
            &p
        ),
        GsoError::Protocol
    );
    assert_eq!(
        bad(Superpacket { hdr_len: 121, ..sp }, &p),
        GsoError::HeaderTooLong
    );
    let mut v = p.clone();
    v[0] = 0x55;
    assert_eq!(bad(sp, &v), GsoError::IpVersion);
    assert_eq!(bad(sp, &p[..30]), GsoError::TooShort);
    let mut d = p.clone();
    d[32] = 0x40;
    assert_eq!(bad(sp, &d), GsoError::BadL4Header);
    assert_eq!(sp.correct(&d), Err(GsoError::BadL4Header));
    let (u, usp) = uso(false, 10, 5);
    assert_eq!(
        bad(Superpacket { hdr_len: 30, ..usp }, &u),
        GsoError::BadL4Header
    );
    // A too-small output buffer is refused, not a panic.
    let s = Segmenter::new(&p, sp).unwrap();
    assert_eq!(s.write(0, &mut [0u8; 139]), None);
}

fn udp_single(payload: &[u8]) -> Vec<u8> {
    let (mut p, _) = uso(false, payload.len(), 1);
    p[28..].copy_from_slice(payload);
    // The kernel leaves the folded pseudo-header sum there, not inverted.
    let ps = pseudo4(&p, IP_PROTOCOL_UDP, 8 + payload.len());
    p[26..28].copy_from_slice(&ps.to_be_bytes());
    p
}

#[test]
fn finish_checksum_udp() {
    let mut p = udp_single(b"the definitive tun offloads branch");
    finish_checksum(&mut p, 20, 6).unwrap();
    assert!(verify(&p[20..], pseudo4(&p, IP_PROTOCOL_UDP, p.len() - 20)));
    assert_eq!(finish_checksum(&mut p, 20, 60), Err(GsoError::TooShort));
}

#[test]
fn finish_checksum_udp_zero_is_all_ones() {
    let payload = (0..=0xffffu32)
        .map(|i| [(i >> 8) as u8, i as u8])
        .find(|pl| {
            let mut p = udp_single(pl);
            let partial = be16(&p, 26);
            p[26] = 0;
            p[27] = 0;
            !checksum(&p[20..], partial) == 0
        })
        .expect("a payload with a zero checksum");
    let mut p = udp_single(&payload);
    finish_checksum(&mut p, 20, 6).unwrap();
    assert_eq!(be16(&p, 26), 0xffff);
}

#[test]
fn finish_checksum_tcp_zero_kept() {
    let mut seg = vec![0u8; 38];
    for (i, b) in seg[20..].iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    let partial = (0..=0xffffu16)
        .find(|&v| {
            let mut probe = seg.clone();
            probe[36] = 0;
            probe[37] = 0;
            !checksum(&probe[20..], v) == 0
        })
        .unwrap();
    seg[36..38].copy_from_slice(&partial.to_be_bytes());
    finish_checksum(&mut seg, 20, 16).unwrap();
    assert_eq!(be16(&seg, 36), 0);
}
