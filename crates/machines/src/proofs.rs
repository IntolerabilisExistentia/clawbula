//! Kani proofs for local state-machine rules (`cargo xtask spec`).
//! Path machine step proofs live in `path::proofs`.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::Instant;
use crate::isolation::{Level, shares_candidates, takes};
use crate::path::{Clock, Gates, Remote};
use crate::tunnel::{Message1, message1};

/// Verifies message 1 classification: duplicates resend message 2 only while
/// waiting, and a new session is created only for non-duplicates not beaten by
/// our own open round.
#[kani::proof]
fn message1_verdict() {
    let (copy, waiting, ours_wins) = (kani::any(), kani::any(), kani::any());
    let v = message1(copy, waiting, ours_wins);
    assert_eq!(v == Message1::Again, copy && waiting);
    assert_eq!(v == Message1::Answer, !copy && !ours_wins);
    assert!(v != Message1::Crossed || ours_wins);
}

/// Verifies isolation policy invariants across all levels.
#[kani::proof]
fn isolation_levels() {
    let (level, relayed): (Level, bool) = (kani::any(), kani::any());
    if takes(level, relayed) {
        assert!(level != Level::None);
        assert!(relayed || level == Level::Direct);
    }
    assert_eq!(shares_candidates(level), level == Level::Direct);
    // Candidates are only shared when direct packets are accepted.
    assert!(!shares_candidates(level) || takes(level, false));
}

fn any_addr() -> SocketAddr {
    let last: u8 = kani::any();
    kani::assume(last < 4);
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), 4242)
}

fn any_remote() -> Remote {
    match kani::any::<u8>() % 3 {
        0 => Remote::None,
        1 => Remote::Relay,
        _ => Remote::Direct(any_addr()),
    }
}

/// Verifies that `Gates::rx_needed` passes every roaming packet that could
/// change path state (missing remote, new peer moves, or changed clock/source)
/// and rejects non-roaming packets.
#[kani::proof]
fn the_gates_pass_news() {
    let remote = any_remote();
    let g = Gates {
        remote,
        clock: kani::any(),
        followed: kani::any::<bool>().then(|| (kani::any(), any_remote())),
        next_check: Instant::from_nanos(0),
    };
    let from = kani::any::<bool>().then(any_addr);
    let (roams, peer): (bool, Clock) = (kani::any(), kani::any());
    let needed = g.rx_needed(from, roams, peer);
    if !roams {
        assert!(!needed);
        return;
    }
    let at = from.map_or(Remote::Relay, Remote::Direct);
    assert!(needed || remote != Remote::None);
    assert!(needed || peer.moves == g.clock.echo);
    assert!(needed || g.followed == Some((peer, at)));
    kani::cover!(true, "a packet that roams");
}

/// Verifies that [`Now`](crate::types::Now) satisfies the [`Clock`](crate::types::Clock)
/// contract: `now` expires immediately iff the timer window is zero, `after`
/// and `until` have not expired yet, and `sooner` preserves expiry status.
/// Bounds: timestamps within 1 day of `1 << 62`, durations within 1 hour.
mod clock {
    use core::time::Duration;

    use crate::Instant;
    use crate::tunnel::{self, Timer};
    use crate::types::{Clock, Name, Now, Test};

    type N = Timer<u32>;

    fn instant() -> Instant {
        let n: u64 = kani::any();
        kani::assume(n >= 1 << 62 && n <= (1 << 62) + 86_400_000_000_000);
        Instant::from_nanos(n)
    }

    fn duration() -> Duration {
        let n: u64 = kani::any();
        kani::assume(n <= 3_600_000_000_000);
        Duration::from_nanos(n)
    }

    fn name() -> N {
        match kani::any::<u8>() {
            0 => Timer::Attempt,
            1 => Timer::Confirm,
            2 => Timer::Check,
            3 => Timer::Looked,
            4 => Timer::Expired(kani::any()),
            5 => Timer::Young(kani::any()),
            6 => Timer::HeardLate(kani::any(), kani::any()),
            7 => Timer::Silent(kani::any()),
            8 => Timer::Keepalive(duration()),
            9 => Timer::Dead,
            _ => Timer::Traffic,
        }
    }

    fn passed(c: &Now, t: N, at: Instant) -> bool {
        <Now as Clock<Test, N>>::passed(c, t, at)
    }

    #[kani::proof]
    fn clock_now() {
        let mut c = Now(instant());
        let t = name();
        let s = <Now as Clock<Test, N>>::now(&mut c, t);
        assert_eq!(passed(&c, t, s), t.window().is_zero());
        // Timers stored via `now` must have a zero window.
        let stored = matches!(t, Timer::Attempt | Timer::Confirm | Timer::Looked);
        assert!(!stored || t.window().is_zero());
        kani::cover!(true, "a time");
    }

    #[kani::proof]
    fn clock_after_until() {
        let mut c = Now(instant());
        let t = name();
        let d = duration();
        kani::assume(!d.is_zero());
        let s = <Now as Clock<Test, N>>::after(&mut c, t, d);
        assert!(!passed(&c, t, s));
        let at = instant();
        kani::assume(at > c.0);
        let s = <Now as Clock<Test, N>>::until(&mut c, t, at);
        assert!(!passed(&c, t, s));
        kani::cover!(true, "a time");
    }

    #[kani::proof]
    fn clock_sooner() {
        let mut c = Now(instant());
        let t = name();
        let d = duration();
        kani::assume(!d.is_zero());
        let at: Option<Instant> = if kani::any() { Some(instant()) } else { None };
        let before = at.is_some_and(|a| passed(&c, t, a));
        let s = <Now as Clock<Test, N>>::sooner(&mut c, t, at, d);
        assert_eq!(passed(&c, t, s), before);
        kani::cover!(true, "a time");
    }

    type P = crate::path::Timer<u8>;

    fn path_name() -> P {
        use crate::path::Timer as T;
        match kani::any::<u8>() {
            0 => T::Proof(kani::any()),
            1 => T::Retry(kani::any()),
            2 => T::Probe(kani::any()),
            3 => T::Challenge,
            4 => T::Deadline,
            5 => T::Round,
            6 => T::Check,
            7 => T::Suspect(duration()),
            8 => T::Quiet,
            9 => T::Idle,
            10 => T::Look,
            11 => T::Sent(kani::any()),
            12 => T::Tried,
            13 => T::Started,
            _ => T::Reflected(kani::any()),
        }
    }

    fn path_passed(c: &Now, t: P, at: Instant) -> bool {
        <Now as Clock<Test, P>>::passed(c, t, at)
    }

    #[kani::proof]
    fn path_clock_now() {
        let mut c = Now(instant());
        let t = path_name();
        let s = <Now as Clock<Test, P>>::now(&mut c, t);
        assert_eq!(path_passed(&c, t, s), t.window().is_zero());
        kani::cover!(true, "a time");
    }

    #[kani::proof]
    fn path_clock_after_until() {
        let mut c = Now(instant());
        let t = path_name();
        let d = duration();
        kani::assume(!d.is_zero());
        let s = <Now as Clock<Test, P>>::after(&mut c, t, d);
        assert!(!path_passed(&c, t, s));
        let at = instant();
        kani::assume(at > c.0);
        let s = <Now as Clock<Test, P>>::until(&mut c, t, at);
        assert!(!path_passed(&c, t, s));
        kani::cover!(true, "a time");
    }

    /// Verifies `Clock::recent` matches checking whether the later of two
    /// timestamps is still within the timer window.
    #[kani::proof]
    fn clock_recent() {
        let c = Now(instant());
        let t = path_name();
        kani::assume(!matches!(t, crate::path::Timer::Suspect(_)));
        let maybe = || if kani::any() { Some(instant()) } else { None };
        let of = [maybe(), maybe()];
        let later = of[0].max(of[1]);
        let recent = <Now as Clock<Test, P>>::recent(&c, t, of);
        assert_eq!(recent, later.is_some_and(|a| !path_passed(&c, t, a)));
        kani::cover!(true, "a time");
    }

    /// Verifies all fixed path timer windows fit within the 1-hour bound assumed above.
    #[kani::proof]
    fn path_windows() {
        let t = path_name();
        kani::assume(!matches!(t, crate::path::Timer::Suspect(_)));
        assert!(t.window() <= Duration::from_secs(3600));
        kani::cover!(true, "a name");
    }

    /// Verifies all fixed tunnel timer windows fit within the 1-hour bound assumed above.
    #[kani::proof]
    fn tunnel_windows() {
        let t = name();
        kani::assume(!matches!(t, Timer::Keepalive(_)));
        assert!(t.window() <= Duration::from_secs(3600));
        assert!(tunnel::DEAD_PEER_TIMEOUT <= Duration::from_secs(3600));
        kani::cover!(true, "a name");
    }
}
