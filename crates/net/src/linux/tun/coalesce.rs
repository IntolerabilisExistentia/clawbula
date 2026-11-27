//! GRO-style coalescing of decrypted packets into TSO/USO superpackets on the
//! TUN write path.
//!
//! Packets from a UDP receive batch are staged as offsets into the caller's
//! receive buffer and sorted by [`SortKey`] on [`Coalescer::flush`] to repair
//! wire reordering before chaining. Adjacent in-flow TCP segments (and
//! equal-sized UDP datagrams when USO is enabled) are emitted via `writev` as
//! one superpacket: a `virtio_net_hdr`, a patched copy of the first packet's
//! headers, and payload slices straight from the receive buffer.
//!
//! Chains are emitted at the position of their first packet. Pure TCP ACKs do
//! not seal an open chain, matching kernel GRO so bidirectional flows keep
//! coalescing.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::io;

use tracing::warn;

use clawbula_core::node::SortKey;

use super::vnet::{self, VnetHdr};

#[derive(Clone, Copy)]
struct Staged {
    key: SortKey,
    off: usize,
    len: usize,
}

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Max segments per superpacket (bounded by the kernel's `UDP_MAX_SEGMENTS`).
pub const MAX_SEGMENTS: usize = 64;
const MAX_BYTES: usize = 65535;
/// IPv6 header (no extension headers) plus max TCP header with options.
const MAX_HDR: usize = 40 + 60;

const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_ECE: u8 = 0x40;

/// Output sink receiving one `writev` per packet or superpacket, with the
/// `virtio_net_hdr` in `iovs[0]`. Implemented by [`super::TunQueue`].
pub trait GsoSink {
    fn writev(&self, iovs: &[libc::iovec]) -> io::Result<usize>;
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
struct FlowKey {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    v6: bool,
    proto: u8,
}

/// Multiplicative hasher for the flow table.
#[derive(Default)]
struct FlowHasher(u64);

impl Hasher for FlowHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut b = [0u8; 8];
            b[..c.len()].copy_from_slice(c);
            self.0 =
                (self.0.rotate_left(5) ^ u64::from_ne_bytes(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    fn write_u8(&mut self, i: u8) {
        self.write(&[i]);
    }
    fn write_u16(&mut self, i: u16) {
        self.write(&i.to_ne_bytes());
    }
}

/// Staged output entry: either a single verbatim packet or a coalesced chain.
struct Event {
    chain: bool,
    off: usize,
    len: usize,
    key: FlowKey,
    hdr: [u8; MAX_HDR],
    hdr_len: usize,
    ip_hdr_len: usize,
    gso_size: usize,
    total_pay: usize,
    next_seq: u32,
    pays: Vec<(usize, usize)>,
}

impl Event {
    fn new() -> Event {
        Event {
            chain: false,
            off: 0,
            len: 0,
            key: FlowKey::default(),
            hdr: [0; MAX_HDR],
            hdr_len: 0,
            ip_hdr_len: 0,
            gso_size: 0,
            total_pay: 0,
            next_seq: 0,
            pays: Vec::with_capacity(MAX_SEGMENTS),
        }
    }

    fn segments(&self) -> usize {
        self.pays.len()
    }
}

struct Parsed {
    key: FlowKey,
    ip_hdr_len: usize,
    hdr_len: usize,
    pay_len: usize,
    seq: u32,
    flags: u8,
}

enum Shape {
    /// Non-TCP/UDP or offload disabled; written verbatim without sealing chains.
    Other,
    /// Unparseable TCP/UDP (fragments, IPv4 options, IPv6 extension headers,
    /// truncated); flow is unknown so all open chains are sealed first.
    Opaque,
    Tcp(Parsed),
    Udp(Parsed),
}

/// Per-queue TUN write coalescer (one per UDP reader thread).
pub struct Coalescer {
    tso: bool,
    uso: bool,
    staged: Vec<Staged>,
    last_key: SortKey,
    events: Vec<Event>,
    used: usize,
    open: HashMap<FlowKey, usize, BuildHasherDefault<FlowHasher>>,
    /// Most recently extended chain; fast path for same-flow bursts.
    last: Option<usize>,
    iovs: Vec<libc::iovec>,
    gso_hdr: [u8; vnet::LEN],
}

// `iovs` holds raw pointers only transiently during `flush`.
unsafe impl Send for Coalescer {}

impl Coalescer {
    pub fn new(tso: bool, uso: bool) -> Coalescer {
        Coalescer {
            tso,
            uso,
            staged: Vec::new(),
            last_key: SortKey::default(),
            events: Vec::new(),
            used: 0,
            open: HashMap::default(),
            last: None,
            iovs: Vec::with_capacity(MAX_SEGMENTS + 2),
            gso_hdr: [0; vnet::LEN],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    pub fn len(&self) -> usize {
        self.staged.len()
    }

    /// Stages the `len`-byte packet at `off` in the buffer passed to
    /// [`Coalescer::flush`]. A `None` key keeps the packet immediately after
    /// the preceding staged packet.
    pub fn commit(&mut self, off: usize, len: usize, key: Option<SortKey>) {
        let key = key.unwrap_or(self.last_key);
        self.last_key = key;
        self.staged.push(Staged { key, off, len });
    }

    fn dispatch(&mut self, off: usize, pkt: &[u8]) {
        match self.parse(pkt) {
            Shape::Other => self.push_verbatim(off, pkt.len()),
            Shape::Opaque => {
                self.seal_all();
                self.push_verbatim(off, pkt.len());
            }
            Shape::Tcp(p) => self.commit_tcp(off, pkt, p),
            Shape::Udp(p) => self.commit_udp(off, pkt, p),
        }
    }

    fn parse(&self, pkt: &[u8]) -> Shape {
        if pkt.len() < 20 {
            return Shape::Other;
        }
        let mut key = FlowKey::default();
        let (proto, ip_hdr_len, ip_end) = match pkt[0] >> 4 {
            4 => {
                let proto = pkt[9];
                if !self.lane(proto) {
                    return Shape::Other;
                }
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff;
                let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                if ihl != 20 || frag != 0 || total > pkt.len() || total < ihl {
                    return Shape::Opaque;
                }
                key.src[..4].copy_from_slice(&pkt[12..16]);
                key.dst[..4].copy_from_slice(&pkt[16..20]);
                (proto, 20, total)
            }
            6 => {
                if pkt.len() < 40 {
                    return Shape::Other;
                }
                let next = pkt[6];
                if !self.lane(next) {
                    return if is_ipv6_ext(next) {
                        Shape::Opaque
                    } else {
                        Shape::Other
                    };
                }
                let end = 40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
                if end > pkt.len() {
                    return Shape::Opaque;
                }
                key.v6 = true;
                key.src.copy_from_slice(&pkt[8..24]);
                key.dst.copy_from_slice(&pkt[24..40]);
                (next, 40, end)
            }
            _ => return Shape::Other,
        };
        key.proto = proto;
        let pkt = &pkt[..ip_end];
        let l4 = ip_hdr_len;
        if proto == PROTO_TCP {
            if pkt.len() < l4 + 20 {
                return Shape::Opaque;
            }
            let th = ((pkt[l4 + 12] >> 4) as usize) * 4;
            if th < 20 || pkt.len() < l4 + th {
                return Shape::Opaque;
            }
            key.sport = u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]);
            key.dport = u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]);
            Shape::Tcp(Parsed {
                key,
                ip_hdr_len,
                hdr_len: l4 + th,
                pay_len: pkt.len() - l4 - th,
                seq: u32::from_be_bytes([pkt[l4 + 4], pkt[l4 + 5], pkt[l4 + 6], pkt[l4 + 7]]),
                flags: pkt[l4 + 13],
            })
        } else {
            if pkt.len() < l4 + 8 {
                return Shape::Opaque;
            }
            let ulen = u16::from_be_bytes([pkt[l4 + 4], pkt[l4 + 5]]) as usize;
            if ulen < 8 || ulen > pkt.len() - l4 {
                return Shape::Opaque;
            }
            key.sport = u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]);
            key.dport = u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]);
            Shape::Udp(Parsed {
                key,
                ip_hdr_len,
                hdr_len: l4 + 8,
                pay_len: ulen - 8,
                seq: 0,
                flags: 0,
            })
        }
    }

    fn lane(&self, proto: u8) -> bool {
        (proto == PROTO_TCP && self.tso) || (proto == PROTO_UDP && self.uso)
    }

    fn commit_tcp(&mut self, off: usize, pkt: &[u8], p: Parsed) {
        // Only ACK, ACK|PSH, ACK|ECE, ACK|PSH|ECE may ride a chain; SYN,
        // FIN, RST, URG and CWR must be seen at a segment boundary.
        if p.flags & TCP_ACK == 0 || p.flags & !(TCP_ACK | TCP_PSH | TCP_ECE) != 0 {
            self.seal(&p.key);
            self.push_verbatim(off, pkt.len());
            return;
        }
        if p.pay_len == 0 {
            // A pure ACK has no ordering duty toward the flow's data. Not
            // sealing keeps a bidirectional flow coalescing, as kernel GRO does.
            self.push_verbatim(off, pkt.len());
            return;
        }
        if let Some(i) = self.find(&p.key) {
            if self.can_append(i, pkt, &p) {
                let e = &mut self.events[i];
                e.pays.push((off + p.hdr_len, p.pay_len));
                e.total_pay += p.pay_len;
                e.next_seq = p.seq.wrapping_add(p.pay_len as u32);
                let psh = p.flags & TCP_PSH != 0;
                if psh {
                    // Kernel TSO puts PSH on the last segment.
                    e.hdr[e.ip_hdr_len + 13] |= TCP_PSH;
                }
                if psh || p.pay_len < e.gso_size {
                    self.seal(&p.key);
                } else {
                    self.last = Some(i);
                }
                return;
            }
            self.seal(&p.key);
        }
        let psh = p.flags & TCP_PSH != 0;
        self.seed(off, pkt, &p, !psh);
    }

    fn commit_udp(&mut self, off: usize, pkt: &[u8], p: Parsed) {
        if p.pay_len == 0 {
            self.seal(&p.key);
            self.push_verbatim(off, pkt.len());
            return;
        }
        if let Some(i) = self.find(&p.key) {
            if self.can_append(i, pkt, &p) {
                let e = &mut self.events[i];
                e.pays.push((off + p.hdr_len, p.pay_len));
                e.total_pay += p.pay_len;
                if p.pay_len < e.gso_size {
                    self.seal(&p.key);
                } else {
                    self.last = Some(i);
                }
                return;
            }
            self.seal(&p.key);
        }
        self.seed(off, pkt, &p, true);
    }

    fn find(&self, key: &FlowKey) -> Option<usize> {
        if let Some(i) = self.last
            && self.events[i].key == *key
        {
            return Some(i);
        }
        if self.open.is_empty() {
            return None;
        }
        self.open.get(key).copied()
    }

    fn can_append(&self, i: usize, pkt: &[u8], p: &Parsed) -> bool {
        let e = &self.events[i];
        if p.hdr_len != e.hdr_len
            || e.segments() >= MAX_SEGMENTS
            || p.pay_len > e.gso_size
            || e.hdr_len + e.total_pay + p.pay_len > MAX_BYTES
        {
            return false;
        }
        let a = &e.hdr[..e.hdr_len];
        let b = &pkt[..p.hdr_len];
        if !ip_headers_match(a, b, p.key.v6) {
            return false;
        }
        if !p.key.v6 && !ipv4_can_coalesce_id(a, b, e.segments()) {
            return false;
        }
        let t = e.ip_hdr_len;
        if p.key.proto == PROTO_TCP {
            if p.seq != e.next_seq {
                return false;
            }
            // ECE must be the same on every segment of a burst.
            if (a[t + 13] ^ p.flags) & TCP_ECE != 0 {
                return false;
            }
            // Ports, ack + data offset, window, urgent pointer and options.
            a[t..t + 4] == b[t..t + 4]
                && a[t + 8..t + 13] == b[t + 8..t + 13]
                && a[t + 14..t + 16] == b[t + 14..t + 16]
                && a[t + 18..] == b[t + 18..]
        } else {
            a[t..t + 4] == b[t..t + 4]
        }
    }

    fn next_event(&mut self) -> &mut Event {
        if self.used == self.events.len() {
            self.events.push(Event::new());
        }
        self.used += 1;
        &mut self.events[self.used - 1]
    }

    fn push_verbatim(&mut self, off: usize, len: usize) {
        let e = self.next_event();
        e.chain = false;
        e.off = off;
        e.len = len;
        e.pays.clear();
    }

    fn seed(&mut self, off: usize, pkt: &[u8], p: &Parsed, open: bool) {
        if p.hdr_len > MAX_HDR || p.hdr_len + p.pay_len > MAX_BYTES {
            self.push_verbatim(off, pkt.len());
            return;
        }
        let e = self.next_event();
        e.chain = true;
        e.off = off;
        e.len = pkt.len();
        e.key = p.key;
        e.hdr[..p.hdr_len].copy_from_slice(&pkt[..p.hdr_len]);
        e.hdr_len = p.hdr_len;
        e.ip_hdr_len = p.ip_hdr_len;
        e.gso_size = p.pay_len;
        e.total_pay = p.pay_len;
        e.next_seq = p.seq.wrapping_add(p.pay_len as u32);
        e.pays.clear();
        e.pays.push((off + p.hdr_len, p.pay_len));
        let i = self.used - 1;
        if open {
            self.open.insert(p.key, i);
            self.last = Some(i);
        }
    }

    fn seal(&mut self, key: &FlowKey) {
        if self.last.is_some_and(|i| self.events[i].key == *key) {
            self.last = None;
        }
        if !self.open.is_empty() {
            self.open.remove(key);
        }
    }

    fn seal_all(&mut self) {
        self.open.clear();
        self.last = None;
    }

    /// Sorts staged packets by [`SortKey`], coalesces, writes all outputs via
    /// `out`, and resets the coalescer. Returns the number of writes issued, or
    /// the first write error (remaining writes are still attempted).
    pub fn flush(&mut self, buf: &[u8], out: &impl GsoSink) -> io::Result<usize> {
        let mut staged = std::mem::take(&mut self.staged);
        // Stable sort preserves insertion order for keyless packets.
        if !staged.is_sorted_by_key(|s| s.key) {
            staged.sort_by_key(|s| s.key);
        }
        for s in &staged {
            match buf.get(s.off..s.off + s.len) {
                Some(pkt) => self.dispatch(s.off, pkt),
                None => debug_assert!(false, "staged packet outside the buffer"),
            }
        }
        staged.clear();
        self.staged = staged;

        let mut first = Ok(self.used);
        for i in 0..self.used {
            let r = if self.events[i].chain && self.events[i].segments() > 1 {
                self.write_chain(i, buf, out)
            } else {
                // Single-segment chain: write the original packet unmodified.
                let e = &self.events[i];
                let iovs = [iov(&vnet::VALID), iov(&buf[e.off..e.off + e.len])];
                out.writev(&iovs).map(|_| ())
            };
            if let Err(e) = r
                && first.is_ok()
            {
                first = Err(e);
            }
        }
        self.used = 0;
        self.open.clear();
        self.last = None;
        first
    }

    fn write_chain(&mut self, i: usize, buf: &[u8], out: &impl GsoSink) -> io::Result<()> {
        let e = &mut self.events[i];
        let ip = e.ip_hdr_len;
        let total = e.hdr_len + e.total_pay;
        let l4 = total - ip;
        let hdr = &mut e.hdr[..e.hdr_len];
        let pseudo = if e.key.v6 {
            hdr[4..6].copy_from_slice(&(l4 as u16).to_be_bytes());
            clawbula_core::packet::ipv6_pseudoheader_checksum(
                hdr[8..24].try_into().unwrap(),
                hdr[24..40].try_into().unwrap(),
                e.key.proto as u32,
                l4 as u32,
            )
        } else {
            hdr[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            hdr[10] = 0;
            hdr[11] = 0;
            let c = !clawbula_core::packet::checksum(&hdr[..ip], 0);
            hdr[10..12].copy_from_slice(&c.to_be_bytes());
            clawbula_core::packet::ipv4_pseudoheader_checksum(
                hdr[12..16].try_into().unwrap(),
                hdr[16..20].try_into().unwrap(),
                e.key.proto as u32,
                l4 as u32,
            )
        };
        let (gso_type, csum_off) = if e.key.proto == PROTO_TCP {
            (
                if e.key.v6 {
                    vnet::GSO_TCPV6
                } else {
                    vnet::GSO_TCPV4
                },
                16,
            )
        } else {
            hdr[ip + 4..ip + 6].copy_from_slice(&(l4 as u16).to_be_bytes());
            (vnet::GSO_UDP_L4, 6)
        };
        // NEEDS_CSUM wants the folded pseudo-header sum, not inverted.
        let folded = fold(pseudo);
        hdr[ip + csum_off..ip + csum_off + 2].copy_from_slice(&folded.to_be_bytes());
        self.gso_hdr = VnetHdr {
            flags: vnet::F_NEEDS_CSUM,
            gso_type,
            hdr_len: e.hdr_len as u16,
            gso_size: e.gso_size as u16,
            csum_start: ip as u16,
            csum_offset: csum_off as u16,
        }
        .encode();
        self.iovs.clear();
        self.iovs.push(iov(&self.gso_hdr));
        self.iovs.push(iov(&e.hdr[..e.hdr_len]));
        for &(o, l) in &e.pays {
            self.iovs.push(iov(&buf[o..o + l]));
        }
        let r = out.writev(&self.iovs).map(|_| ());
        if let Err(err) = &r {
            if err.raw_os_error() == Some(libc::EINVAL) {
                // The kernel refused the superpacket geometry: stop
                // coalescing on this queue rather than drop every burst.
                warn!(error = %err, "tun write coalescing off: the kernel rejected a GSO write");
                self.tso = false;
                self.uso = false;
            } else {
                clawbula_core::rate_limited!(DEBUG, clawbula_core::time::Instant::now(), "", "tun GSO write failed", error = %err);
            }
        }
        self.iovs.clear();
        r
    }
}

fn fold(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s >> 16) + (s & 0xffff);
    }
    s as u16
}

fn iov(b: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: b.as_ptr().cast_mut().cast(),
        iov_len: b.len(),
    }
}

fn is_ipv6_ext(next: u8) -> bool {
    matches!(
        next,
        0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140 | 253 | 254
    )
}

/// Checks IP header fields that must match across a chain. Lengths, IPv4 ID,
/// and header checksum may differ; the entire TOS/traffic-class byte must match
/// so ECN codepoints are never mixed.
fn ip_headers_match(a: &[u8], b: &[u8], v6: bool) -> bool {
    if v6 {
        a[..4] == b[..4] && a[6..40] == b[6..40]
    } else {
        a[..2] == b[..2] && a[6..10] == b[6..10] && a[12..20] == b[12..20]
    }
}

/// Checks whether an IPv4 segment's ID matches kernel GSO's `seed + seg`
/// numbering (ignored when DF is set).
fn ipv4_can_coalesce_id(seed: &[u8], next: &[u8], seg: usize) -> bool {
    if seed[6] & 0x40 != 0 {
        return true;
    }
    let want = u16::from_be_bytes([seed[4], seed[5]]).wrapping_add(seg as u16);
    u16::from_be_bytes([next[4], next[5]]) == want
}

#[cfg(test)]
#[path = "coalesce_tests.rs"]
mod tests;
