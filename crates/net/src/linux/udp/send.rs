//! Batched UDP send using `sendmmsg(2)` with UDP GSO coalescing.
//!
//! Terminology:
//! - packet: one datagram in the caller's batch (the unit of the returned count).
//! - run: contiguous same-destination packets grouped by [`plan_run`] with
//!   equal sizes (an optional shorter packet may appear last), bounded by
//!   [`MAX_GSO_BYTES`] and the kernel segment cap. Without GSO a run is one
//!   packet. Runs with an unaddressable destination family are skipped.
//! - entry: one `mmsghdr`. Multi-packet entries attach a `UDP_SEGMENT` cmsg so
//!   the kernel segments them into `gso_size`-byte datagrams.
//! - chunk: up to [`MAX_WRITE_BATCH`] entries submitted in one `sendmmsg` call.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::warn;

use super::sockaddr::{RawSockaddr, to_raw};
use crate::linux::sys::{SOL_UDP, UDP_SEGMENT, cmsg_len, cmsg_space};

/// Maximum entries (and iovecs) per `sendmmsg` call.
pub const MAX_WRITE_BATCH: usize = 128;

/// Maximum total payload for one `UDP_SEGMENT` send (must fit the 16-bit UDP
/// length and `sk_gso_max_size` with header headroom).
pub const MAX_GSO_BYTES: usize = 65000;

/// Per-socket UDP GSO state. Probed at creation and permanently disabled if the
/// kernel rejects a GSO send with `EIO` (e.g. routes without TX checksum
/// offload or xfrm), which the `setsockopt` probe cannot detect.
#[derive(Debug)]
pub(crate) struct GsoState {
    supported: AtomicBool,
    max_segments: usize,
}

impl GsoState {
    pub fn new(supported: bool, max_segments: usize) -> GsoState {
        GsoState {
            supported: AtomicBool::new(supported),
            max_segments,
        }
    }

    pub fn supported(&self) -> bool {
        self.supported.load(Ordering::Relaxed)
    }

    fn disable(&self) {
        self.supported.store(false, Ordering::Relaxed);
    }
}

/// Maximum segments per `UDP_SEGMENT` send for `release`: `UDP_MAX_SEGMENTS`
/// (64 before Linux 6.9, 128 from 6.9 onward) minus one, since the kernel
/// counts the UDP header against the limit.
pub(crate) fn gso_max_segments(release: &str) -> usize {
    let (major, minor) = parse_release(release);
    if major > 6 || (major == 6 && minor >= 9) {
        127
    } else {
        63
    }
}

/// Enable UDP GRO only from Linux 5.12 onward. The socket option exists since
/// 5.0, but earlier kernels have known UDP GRO bugs (matches wireguard-go).
pub(crate) fn gro_allowed(release: &str) -> bool {
    parse_release(release) >= (5, 12)
}

fn parse_release(r: &str) -> (u32, u32) {
    let mut parts = r.splitn(3, '.');
    let (Some(major), Some(minor)) = (parts.next(), parts.next()) else {
        return (0, 0);
    };
    let digits = |s: &str| {
        let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        s[..end].parse().unwrap_or(0)
    };
    (digits(major), digits(minor))
}

/// Reusable `sendmmsg` scratch buffers owned by a [`SendBatch`].
pub(crate) struct BatchWriter {
    msgs: Box<[libc::mmsghdr]>,
    iovs: Box<[libc::iovec]>,
    names: Box<[RawSockaddr]>,
    /// Pre-filled `UDP_SEGMENT` cmsg per entry; `u64` backing guarantees alignment.
    cmsg: Box<[u64]>,
    cmsg_space: usize,
    entry_end: Box<[usize]>,
    entry_pkts: Box<[usize]>,
}

// Raw pointers in `msgs`/`iovs` are only valid transiently during `write`.
unsafe impl Send for BatchWriter {}

impl BatchWriter {
    pub fn new() -> BatchWriter {
        let n = MAX_WRITE_BATCH;
        let space = cmsg_space(2);
        let mut w = BatchWriter {
            msgs: (0..n)
                .map(|_| unsafe { std::mem::zeroed::<libc::mmsghdr>() })
                .collect(),
            iovs: vec![
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0
                };
                n
            ]
            .into_boxed_slice(),
            names: vec![RawSockaddr::default(); n].into_boxed_slice(),
            cmsg: vec![0u64; (n * space).div_ceil(8)].into_boxed_slice(),
            cmsg_space: space,
            entry_end: vec![0; n].into_boxed_slice(),
            entry_pkts: vec![0; n].into_boxed_slice(),
        };
        let base = w.cmsg.as_mut_ptr().cast::<u8>();
        for k in 0..n {
            // Zeroed first: musl's cmsghdr has private padding fields.
            let mut h: libc::cmsghdr = unsafe { std::mem::zeroed() };
            h.cmsg_len = cmsg_len(2) as _;
            h.cmsg_level = SOL_UDP;
            h.cmsg_type = UDP_SEGMENT;
            unsafe { std::ptr::write_unaligned(base.add(k * space).cast::<libc::cmsghdr>(), h) };
        }
        w
    }

    fn set_entry_cmsg(&mut self, entry: usize, run_len: usize, seg_size: usize) {
        let base = unsafe {
            self.cmsg
                .as_mut_ptr()
                .cast::<u8>()
                .add(entry * self.cmsg_space)
        };
        let h = &mut self.msgs[entry].msg_hdr;
        if run_len >= 2 {
            let seg = (seg_size as u16).to_ne_bytes();
            unsafe {
                std::ptr::copy_nonoverlapping(seg.as_ptr(), base.add(cmsg_len(0)), 2);
            }
            h.msg_control = base.cast();
            h.msg_controllen = self.cmsg_space as _;
        } else {
            h.msg_control = std::ptr::null_mut();
            h.msg_controllen = 0;
        }
    }

    /// Sends `n` packets via `send`, packing contiguous same-destination packets
    /// into GSO runs. Partial sends resume at the first unsent entry; a failed
    /// entry drops only its own packets. `EIO` on a multi-packet GSO entry
    /// disables GSO and replays that run as individual datagrams.
    pub(crate) fn write<'a>(
        &mut self,
        n: usize,
        pkt: impl Fn(usize) -> (&'a [u8], SocketAddr),
        v4_socket: bool,
        gso: &GsoState,
        send: &mut dyn FnMut(&mut [libc::mmsghdr]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let mut written = 0;
        let mut i = 0;
        while i < n {
            let gso_on = gso.supported();
            let mut entry = 0;
            let mut iov_idx = 0;
            while entry < self.msgs.len() && i < n {
                let budget = self.iovs.len() - iov_idx;
                if budget < 1 {
                    break;
                }
                let (run_len, seg_size) = plan_run(n, &pkt, i, budget, gso_on, gso.max_segments);
                if run_len == 0 {
                    break;
                }
                for k in 0..run_len {
                    let b = pkt(i + k).0;
                    self.iovs[iov_idx + k] = libc::iovec {
                        iov_base: if b.is_empty() {
                            std::ptr::null_mut()
                        } else {
                            b.as_ptr().cast_mut().cast()
                        },
                        iov_len: b.len(),
                    };
                }
                let dst = pkt(i).1;
                let nlen = match to_raw(dst, v4_socket, &mut self.names[entry]) {
                    Ok(l) => l,
                    Err(e) => {
                        clawbula_core::rate_limited!(DEBUG, clawbula_core::time::Instant::now(), dst.ip(), "udp send: skipping an unroutable destination", to = %dst, packets = run_len, error = %e);
                        i += run_len;
                        continue;
                    }
                };
                {
                    let h = &mut self.msgs[entry].msg_hdr;
                    h.msg_name = (&mut self.names[entry] as *mut RawSockaddr).cast();
                    h.msg_namelen = nlen;
                    h.msg_iov = &mut self.iovs[iov_idx];
                    h.msg_iovlen = run_len as _;
                    h.msg_flags = 0;
                }
                self.set_entry_cmsg(entry, run_len, seg_size);
                i += run_len;
                iov_idx += run_len;
                self.entry_end[entry] = i;
                self.entry_pkts[entry] = run_len;
                entry += 1;
            }
            if entry == 0 {
                break;
            }

            let mut done = 0;
            while done < entry {
                match send(&mut self.msgs[done..entry]) {
                    Ok(sent) if sent > 0 => {
                        let sent = sent.min(entry - done);
                        written += self.entry_pkts[done..done + sent].iter().sum::<usize>();
                        done += sent;
                    }
                    Ok(_) => return Err(io::Error::other("sendmmsg made no progress")),
                    Err(e) => {
                        let pkts = self.entry_pkts[done];
                        let start = self.entry_end[done] - pkts;
                        if gso.supported() && pkts >= 2 && e.raw_os_error() == Some(libc::EIO) {
                            gso.disable();
                            warn!(error = %e, "udp GSO off: the kernel rejected a GSO send");
                            i = start;
                            break;
                        }
                        clawbula_core::rate_limited!(DEBUG, clawbula_core::time::Instant::now(), pkt(start).1.ip(), "udp send failed", to = %pkt(start).1, packets = pkts, gso = gso.supported(), error = %e);
                        done += 1;
                    }
                }
            }
        }
        Ok(written)
    }
}

/// Returns `(run_len, segment_size)` starting at `start`. Without GSO, or for
/// empty/oversized packets, returns a single-packet run.
fn plan_run<'a>(
    n: usize,
    pkt: &impl Fn(usize) -> (&'a [u8], SocketAddr),
    start: usize,
    iov_budget: usize,
    gso: bool,
    max_segments: usize,
) -> (usize, usize) {
    if start >= n || iov_budget < 1 {
        return (0, 0);
    }
    let (first, dst) = pkt(start);
    let seg_size = first.len();
    if !gso || seg_size == 0 || seg_size > MAX_GSO_BYTES {
        return (1, seg_size);
    }
    let max_len = iov_budget.min(max_segments);
    let mut run_len = 1;
    let mut total = seg_size;
    while run_len < max_len && start + run_len < n {
        let (next, next_dst) = pkt(start + run_len);
        let next_len = next.len();
        if next_len == 0
            || next_len > seg_size
            || next_dst != dst
            || total + next_len > MAX_GSO_BYTES
        {
            break;
        }
        total += next_len;
        run_len += 1;
        if next_len < seg_size {
            break;
        }
    }
    (run_len, seg_size)
}

/// `sendmmsg` over `msgs`, retrying `EINTR` and up to three `ENOBUFS`.
pub(crate) fn sendmmsg(fd: std::os::fd::RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize> {
    let mut enobufs = 0;
    loop {
        let r = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), msgs.len() as _, 0) };
        if r >= 0 {
            return Ok(r as usize);
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::ENOBUFS) if enobufs < 3 => enobufs += 1,
            _ => return Err(e),
        }
    }
}

/// Fixed-slot outgoing batch allocated once for in-place packet encryption.
/// Flush with [`super::UdpSocket::send_batch`].
pub struct SendBatch {
    slot_size: usize,
    data: Box<[u8]>,
    /// `(destination, offset_in_slot, len)` per committed slot.
    entries: Vec<(SocketAddr, usize, usize)>,
    pub(crate) writer: BatchWriter,
}

impl SendBatch {
    pub fn new(slots: usize, slot_size: usize) -> SendBatch {
        let slots = slots.max(1);
        SendBatch {
            slot_size,
            data: vec![0u8; slots * slot_size].into_boxed_slice(),
            entries: Vec::with_capacity(slots),
            writer: BatchWriter::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.entries.len() == self.entries.capacity()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Returns the next free `slot_size`-byte slot, or `None` if full. Call
    /// [`SendBatch::commit`] after writing the packet range.
    pub fn next_slot(&mut self) -> Option<&mut [u8]> {
        if self.is_full() {
            return None;
        }
        let start = self.entries.len() * self.slot_size;
        Some(&mut self.data[start..start + self.slot_size])
    }

    /// Commits `len` bytes at `offset` of the slot returned by
    /// [`SendBatch::next_slot`] as a packet to `dst`.
    ///
    /// # Panics
    /// If the batch is full or the range exceeds the slot.
    pub fn commit(&mut self, dst: SocketAddr, offset: usize, len: usize) {
        assert!(!self.is_full(), "SendBatch is full");
        assert!(offset + len <= self.slot_size, "packet exceeds slot");
        self.entries.push((dst, offset, len));
    }

    /// Copies `data` into the next slot. Returns false if the batch is full
    /// or `data` is larger than a slot.
    pub fn push(&mut self, dst: SocketAddr, data: &[u8]) -> bool {
        if data.len() > self.slot_size {
            return false;
        }
        let Some(slot) = self.next_slot() else {
            return false;
        };
        slot[..data.len()].copy_from_slice(data);
        self.commit(dst, 0, data.len());
        true
    }

    pub fn get(&self, i: usize) -> Option<(SocketAddr, &[u8])> {
        let &(dst, off, len) = self.entries.get(i)?;
        let start = i * self.slot_size + off;
        Some((dst, &self.data[start..start + len]))
    }

    pub(crate) fn flush(
        &mut self,
        v4_socket: bool,
        gso: &GsoState,
        send: &mut dyn FnMut(&mut [libc::mmsghdr]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let (data, entries, slot) = (&self.data, &self.entries, self.slot_size);
        let pkt = |i: usize| {
            let (dst, off, len) = entries[i];
            let start = i * slot + off;
            (&data[start..start + len], dst)
        };
        let r = self.writer.write(entries.len(), pkt, v4_socket, gso, send);
        self.entries.clear();
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::udp::sockaddr::from_raw;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn capture(msgs: &[libc::mmsghdr]) -> Vec<(SocketAddr, usize, Vec<Vec<u8>>)> {
        msgs.iter()
            .map(|m| {
                let h = &m.msg_hdr;
                let name = unsafe { &*(h.msg_name as *const RawSockaddr) };
                let dst = from_raw(name, h.msg_namelen).unwrap();
                #[allow(clippy::unnecessary_cast)] // c_int on musl
                let iovs = unsafe { std::slice::from_raw_parts(h.msg_iov, h.msg_iovlen as usize) };
                let pkts = iovs
                    .iter()
                    .map(|v| {
                        if v.iov_len == 0 {
                            vec![]
                        } else {
                            unsafe {
                                std::slice::from_raw_parts(v.iov_base as *const u8, v.iov_len)
                            }
                            .to_vec()
                        }
                    })
                    .collect();
                let seg = if h.msg_control.is_null() {
                    0
                } else {
                    let d = unsafe { (h.msg_control as *const u8).add(cmsg_len(0)) };
                    u16::from_ne_bytes(unsafe { [*d, *d.add(1)] }) as usize
                };
                (dst, seg, pkts)
            })
            .collect()
    }

    fn mk(tag: u8, len: usize) -> Vec<u8> {
        let mut v = vec![0xaa; len];
        if len > 0 {
            v[0] = tag;
        }
        v
    }

    #[test]
    fn release_parse() {
        for (r, want) in [
            ("4.18.0", 63),
            ("5.5.0-generic", 63),
            ("6.8.12", 63),
            ("6.9.0", 127),
            ("6.10.1-arch1", 127),
            ("7.2.6-arch2-1", 127),
            ("garbage", 63),
            ("", 63),
        ] {
            assert_eq!(gso_max_segments(r), want, "{r}");
        }
        for (r, want) in [
            ("5.0.0", false),
            ("5.11.22", false),
            ("5.12.0", true),
            ("5.15.0-91-generic", true),
            ("6.1.0", true),
            ("garbage", false),
        ] {
            assert_eq!(gro_allowed(r), want, "{r}");
        }
    }

    #[test]
    fn plan_runs() {
        let a = sa("10.0.0.1:1");
        let b = sa("10.0.0.2:1");
        let pkts: Vec<(Vec<u8>, SocketAddr)> = vec![
            (mk(1, 1200), a),
            (mk(2, 1200), a),
            (mk(3, 600), a),
            (mk(4, 600), a),
            (mk(5, 900), b),
            (mk(6, 1000), b),
            (mk(7, 0), b),
        ];
        let f = |i: usize| (pkts[i].0.as_slice(), pkts[i].1);
        let n = pkts.len();
        assert_eq!(plan_run(n, &f, 0, 128, true, 63), (3, 1200)); // short packet ends the run
        assert_eq!(plan_run(n, &f, 3, 128, true, 63), (1, 600)); // destination change
        assert_eq!(plan_run(n, &f, 4, 128, true, 63), (1, 900)); // larger packet can't join
        assert_eq!(plan_run(n, &f, 5, 128, true, 63), (1, 1000)); // empty can't join
        assert_eq!(plan_run(n, &f, 6, 128, true, 63), (1, 0));
        assert_eq!(plan_run(n, &f, 0, 128, false, 63), (1, 1200));
        assert_eq!(plan_run(n, &f, 0, 2, true, 63), (2, 1200)); // iov budget
        assert_eq!(plan_run(n, &f, 0, 128, true, 1), (1, 1200)); // segment cap
        assert_eq!(plan_run(n, &f, 7, 128, true, 63), (0, 0));

        let big: Vec<(Vec<u8>, SocketAddr)> = (0..10).map(|i| (mk(i, 30000), a)).collect();
        let f = |i: usize| (big[i].0.as_slice(), big[i].1);
        assert_eq!(plan_run(10, &f, 0, 128, true, 63), (2, 30000));
    }

    fn batch(pkts: &[(Vec<u8>, SocketAddr)]) -> SendBatch {
        let mut b = SendBatch::new(pkts.len().max(1), 2000);
        for (p, d) in pkts {
            assert!(b.push(*d, p));
        }
        b
    }

    #[test]
    fn gso_packing() {
        let a = sa("10.0.0.1:1");
        let b = sa("10.0.0.2:2");
        let pkts = vec![
            (mk(1, 1200), a),
            (mk(2, 1200), a),
            (mk(3, 1200), a),
            (mk(4, 600), a),
            (mk(5, 900), b),
            (mk(6, 900), b),
        ];
        let mut sb = batch(&pkts);
        let gso = GsoState::new(true, 63);
        let mut calls = vec![];
        let n = sb
            .flush(true, &gso, &mut |m| {
                calls.push(capture(m));
                Ok(m.len())
            })
            .unwrap();
        assert_eq!(n, 6);
        assert!(sb.is_empty());
        assert_eq!(calls.len(), 1);
        let c = &calls[0];
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].0, c[0].1, c[0].2.len()), (a, 1200, 4));
        assert_eq!(c[0].2[3], pkts[3].0);
        assert_eq!((c[1].0, c[1].1, c[1].2.len()), (b, 900, 2));

        let mut sb = batch(&pkts);
        let gso = GsoState::new(false, 63);
        let mut calls = vec![];
        sb.flush(true, &gso, &mut |m| {
            calls.push(capture(m));
            Ok(m.len())
        })
        .unwrap();
        assert_eq!(calls[0].len(), 6);
        assert!(calls[0].iter().all(|e| e.1 == 0 && e.2.len() == 1));
    }

    #[test]
    fn partial_send_resume() {
        let a = sa("10.0.0.1:1");
        let b = sa("10.0.0.2:1");
        let pkts = vec![
            (mk(1, 1200), a),
            (mk(2, 1200), a),
            (mk(3, 1200), a),
            (mk(4, 600), a),
            (mk(5, 900), b),
            (mk(6, 900), b),
            (mk(7, 100), a),
        ];
        for gso_on in [true, false] {
            for script in [
                vec![99],
                vec![1, 99],
                vec![1, 1, 1, 1, 1, 1, 1, 99],
                vec![2, 99],
            ] {
                let mut sb = batch(&pkts);
                let gso = GsoState::new(gso_on, 63);
                let mut wire: Vec<u8> = vec![];
                let mut call = 0;
                let n = sb
                    .flush(true, &gso, &mut |m| {
                        let k = script[call.min(script.len() - 1)].min(m.len());
                        call += 1;
                        for e in capture(&m[..k]) {
                            wire.extend(e.2.iter().map(|p| p[0]));
                        }
                        Ok(k)
                    })
                    .unwrap();
                assert_eq!(n, pkts.len(), "gso {gso_on} script {script:?}");
                assert_eq!(
                    wire,
                    vec![1, 2, 3, 4, 5, 6, 7],
                    "gso {gso_on} script {script:?}"
                );
            }
        }
    }

    #[test]
    fn unroutable_and_rejected() {
        let a = sa("10.0.0.1:1");
        let bad6 = sa("[2001:db8::1]:9999");
        let rejected = sa("240.0.0.1:9999");
        let pkts = vec![
            (mk(1, 100), a),
            (mk(2, 100), bad6),
            (mk(3, 100), bad6),
            (mk(4, 100), rejected),
            (mk(5, 100), a),
        ];
        let mut sb = batch(&pkts);
        let gso = GsoState::new(true, 63);
        let mut wire = vec![];
        let n = sb
            .flush(true, &gso, &mut |m| {
                let c = capture(m);
                if c[0].0 == rejected {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                wire.extend(c[0].2.iter().map(|p| p[0]));
                Ok(1)
            })
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(wire, vec![1, 5]);
        assert!(gso.supported());
    }

    #[test]
    fn eio_disables_gso_and_replays() {
        let a = sa("10.0.0.1:1");
        let b = sa("10.0.0.2:1");
        let pkts = vec![
            (mk(1, 50), b),
            (mk(2, 100), a),
            (mk(3, 100), a),
            (mk(4, 100), a),
        ];
        let mut sb = batch(&pkts);
        let gso = GsoState::new(true, 63);
        let mut wire = vec![];
        let mut calls = vec![];
        let n = sb
            .flush(true, &gso, &mut |m| {
                let c = capture(m);
                calls.push(c.len());
                if c[0].2.len() >= 2 {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                wire.push(c[0].2[0][0]);
                Ok(1)
            })
            .unwrap();
        assert_eq!(n, 4);
        assert_eq!(wire, vec![1, 2, 3, 4]);
        assert!(!gso.supported());
        // [lone + run] -> lone sent, run fails with EIO, replay 3 singles.
        assert_eq!(calls, vec![2, 1, 3, 2, 1]);
    }

    #[test]
    fn large_batches_chunk() {
        let a = sa("[2001:db8::1]:1");
        let pkts: Vec<(Vec<u8>, SocketAddr)> = (0..300).map(|i| (mk(i as u8, 10), a)).collect();
        let mut sb = batch(&pkts);
        let gso = GsoState::new(false, 63);
        let mut sizes = vec![];
        let n = sb
            .flush(false, &gso, &mut |m| {
                sizes.push(m.len());
                Ok(m.len())
            })
            .unwrap();
        assert_eq!(n, 300);
        assert_eq!(sizes, vec![128, 128, 44]);
        let mut sb = batch(&[(mk(1, 10), sa("10.0.0.1:1"))]);
        let mut seen = None;
        sb.flush(false, &gso, &mut |m| {
            seen = Some(capture(m)[0].0);
            Ok(1)
        })
        .unwrap();
        assert_eq!(seen, Some(sa("10.0.0.1:1")));
    }

    #[test]
    fn no_progress_is_an_error() {
        let mut sb = batch(&[(mk(1, 10), sa("10.0.0.1:1"))]);
        let gso = GsoState::new(false, 63);
        assert!(sb.flush(true, &gso, &mut |_| Ok(0)).is_err());
    }

    #[test]
    fn send_batch_slots() {
        let mut sb = SendBatch::new(2, 100);
        assert_eq!(sb.capacity(), 2);
        let slot = sb.next_slot().unwrap();
        assert_eq!(slot.len(), 100);
        slot[10..13].copy_from_slice(b"abc");
        sb.commit(sa("1.1.1.1:1"), 10, 3);
        assert!(!sb.push(sa("1.1.1.1:1"), &[0; 101]));
        assert!(sb.push(sa("2.2.2.2:2"), b"xy"));
        assert!(sb.is_full());
        assert!(sb.next_slot().is_none());
        assert!(!sb.push(sa("2.2.2.2:2"), b"z"));
        assert_eq!(sb.get(0), Some((sa("1.1.1.1:1"), &b"abc"[..])));
        assert_eq!(sb.get(1), Some((sa("2.2.2.2:2"), &b"xy"[..])));
        assert_eq!(sb.get(2), None);
        sb.clear();
        assert!(sb.is_empty());
    }
}
