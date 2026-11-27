//! Randomized search harnesses for no-permanent-outage properties (`outage_search`,
//! `reset_search`) and single-member outage lemmas (`lemma_search`).
//!
//! Samples random states satisfying `recovery::inconsistent` and single-member
//! invariants, then probes recovery under calm scheduling (`outage`) and
//! isolated handshake reset chains (`reset`).
//!
//! Environment variables: `N` (starts per world, default 20000), `SEED`,
//! `STAMP`, `FLIGHTMAX`, `WILD`, `ONLY` (`relay` or `direct`), `TRACES`
//! (default 8), and `AGE` (enable session aging during reset chains).

use super::describe;
use super::recovery_search::{Gen, base, brief, mix64, sample};
use crate::net::Reach;
use crate::recovery;
use crate::tunnel::Held;
use crate::{A, B, Datagram, FLIGHT, Inner, Input, Msg, Remote, State, Step, Wake, Who, other};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const AB: [&str; 2] = ["A", "B"];
/// Maximum steps per calm stretch before reporting non-quiescence.
const CAP: usize = 4000;
const PROBES: usize = 8;

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

struct Rng(u64);

impl Rng {
    fn r(&mut self, k: u64) -> u64 {
        mix64(&mut self.0) % k
    }
}

struct Start {
    s: State,
    crossed: bool,
    seed: u64,
}

/// Generates `n` valid random start states along with rejection counts by reason.
fn starts(direct: bool, n: usize, seed: u64) -> (Vec<Start>, BTreeMap<&'static str, usize>) {
    let g = Gen {
        stamp_max: env("STAMP", 8) as u8,
        flight_max: env("FLIGHTMAX", 3),
        direct,
        wild: std::env::var("WILD").is_ok(),
    };
    let b = base(direct);
    let mut z = seed;
    let mut z2 = !seed;
    let mut out = vec![];
    let mut rejected = BTreeMap::new();
    let mut k = 0u64;
    while out.len() < n && k < 5000 * n as u64 {
        k += 1;
        let mut rr = |x: u64| mix64(&mut z) % x;
        let Some(mut s) = sample(&g, &b, &mut rr, &mut z2) else {
            *rejected.entry("member").or_default() += 1;
            continue;
        };
        (s.finale, s.started) = ([false; 2], [0; 2]);
        if rr(2) == 0 {
            s = s.mirror();
        }
        if recovery::best(&s).is_none() {
            *rejected.entry("no best").or_default() += 1;
            continue;
        }
        if let Some(c) = recovery::inconsistent(&s) {
            *rejected.entry(c).or_default() += 1;
            continue;
        }
        let crossed = crossed(&s);
        out.push(Start {
            s,
            crossed,
            seed: mix64(&mut z2),
        });
    }
    (out, rejected)
}

/// Returns whether the two members hold crossed sessions (each sends on the
/// other's `previous`).
fn crossed(s: &State) -> bool {
    let (a, b) = (&s.members[A].tunnel, &s.members[B].tunnel);
    match (a.current(), b.current()) {
        (Some(p), Some(q)) => p != q && a.previous() == Some(q) && b.previous() == Some(p),
        _ => false,
    }
}

fn step(s: &mut State, st: Step, trace: &mut Option<Vec<String>>) {
    s.step(st);
    if let Some(t) = trace {
        t.push(format!("  {st:?}\n      => {}", brief(s)));
    }
}

/// Sends one data packet from each member (random order), then runs calm steps
/// to quiescence. Succeeds if both members hold primary sessions, neither has
/// unanswered data, and neither started a new handshake attempt.
fn probe(s: &mut State, rng: &mut Rng, trace: &mut Option<Vec<String>>) -> Result<(), String> {
    let before = s.started;
    if let Some(t) = trace {
        t.push("  -- probe".into());
    }
    let order = if rng.r(2) == 0 { [A, B] } else { [B, A] };
    for m in order {
        s.finale[m] = false;
        step(s, Step::Finale(m), trace);
    }
    let mut k = 0;
    loop {
        if let Some(v) = s.violation {
            return Err(format!("violation: {v}"));
        }
        let v: Vec<Step> = s
            .steps()
            .into_iter()
            .filter(|st| !matches!(st, Step::Finale(_)))
            .collect();
        if v.is_empty() {
            break;
        }
        if k >= CAP {
            return Err("no quiescence".into());
        }
        step(s, v[rng.r(v.len() as u64) as usize], trace);
        k += 1;
    }
    let mut why = vec![];
    for m in [A, B] {
        let x = &s.members[m];
        if s.started[m] != before[m] {
            why.push(format!("{} started", AB[m]));
        }
        if x.primary().is_none() {
            why.push(format!("{} no session", AB[m]));
        } else if x.unanswered {
            let r = x.remote();
            let reach = if s.reaches(m, r) {
                ""
            } else {
                " (remote reaches nobody)"
            };
            why.push(format!("{} unanswered{reach}", AB[m]));
        }
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why.join(", "))
    }
}

fn remote_kind(s: &State, m: usize) -> String {
    match s.members[m].remote() {
        Remote::None => "none".into(),
        Remote::Relay => "relay".into(),
        r @ Remote::Direct(_) => {
            if s.reaches(m, r) {
                "direct".into()
            } else {
                "direct-nobody".into()
            }
        }
    }
}

/// Canonicalized per-member shape string for grouping failure signatures.
fn shape(s: &State, m: usize) -> String {
    let mut ids: Vec<u8> = vec![];
    for y in &s.members {
        let t = &y.tunnel;
        ids.extend([t.current(), t.previous(), t.next()].into_iter().flatten());
    }
    ids.sort_unstable();
    ids.dedup();
    let x = &s.members[m];
    let t = &x.tunnel;
    let slot = |i: Option<u8>| {
        i.map_or("-".to_string(), |i| {
            ids.iter().position(|&j| j == i).unwrap().to_string()
        })
    };
    let att = t.attempt().map_or("-".to_string(), |a| {
        let round = match a.round {
            None => "",
            Some(r) if r.order.is_some() => "r",
            Some(_) => "c",
        };
        format!("{}{}{round}", if a.rekey { "k" } else { "a" }, a.tries)
    });
    format!(
        "{} {}/{}/{} att={att}{}{}",
        remote_kind(s, m),
        slot(t.current()),
        slot(t.previous()),
        slot(t.next()),
        if x.unanswered { " un" } else { "" },
        if x.key { "" } else { " nokey" },
    )
}

fn signature(world: &str, s: &State, what: &str) -> String {
    format!("{world} | A {} | B {} | {what}", shape(s, A), shape(s, B))
}

/// Runs probes from `start` until two consecutive probes pass (up to `PROBES`).
fn outage(
    start: &Start,
    empty: bool,
    trace: &mut Option<Vec<String>>,
) -> (Option<usize>, [u8; 2], Vec<String>) {
    let mut s = start.s.clone();
    if empty {
        s.flight = [None; FLIGHT];
    }
    let mut rng = Rng(start.seed);
    let mut fails = vec![];
    let mut passed = vec![];
    for i in 0..PROBES {
        let r = probe(&mut s, &mut rng, trace);
        passed.push(r.is_ok());
        if let Err(e) = r {
            let stop = e.starts_with("violation") || e == "no quiescence";
            fails.push(format!("{i}: {e}"));
            if stop {
                break;
            }
        }
        if i >= 1 && passed[i - 1] && passed[i] {
            return (Some(i - 1), s.started, fails);
        }
    }
    (None, s.started, fails)
}

/// Strips epoch/ack fields rewritten by `State::settle` so datagrams can be
/// tracked across steps.
fn norm(mut d: Datagram) -> Datagram {
    if let Msg::Forward(_, i) | Msg::Direct(i) = &mut d.msg {
        match i {
            Inner::Data { ack, epoch, .. } => (*ack, *epoch) = (0, 0),
            Inner::Probe { ack, .. } | Inner::Reply { ack, .. } | Inner::Punch { ack, .. } => {
                *ack = 0
            }
            _ => {}
        }
    }
    d
}

fn flight_of(s: &State) -> Vec<Datagram> {
    s.flight.iter().flatten().copied().map(norm).collect()
}

fn slot(s: &State, d: &Datagram) -> Option<usize> {
    s.flight
        .iter()
        .position(|x| x.is_some_and(|x| norm(x) == *d))
}

fn take(v: &mut Vec<Datagram>, d: &Datagram) -> bool {
    if let Some(i) = v.iter().position(|x| x == d) {
        v.swap_remove(i);
        true
    } else {
        false
    }
}

fn inner_of(d: &Datagram) -> Option<Inner> {
    match d.msg {
        Msg::Forward(_, i) | Msg::Direct(i) => Some(i),
        _ => None,
    }
}

fn sender_of(d: &Datagram) -> Option<usize> {
    match (d.from, d.msg) {
        (Who::Member(m), _) => Some(usize::from(m)),
        (Who::Hub, Msg::Forward(m, _)) => Some(usize::from(m)),
        _ => None,
    }
}

/// Progress tracker for member `m`'s handshake reset chain.
#[derive(Default)]
struct Chain {
    rounds: Vec<u8>,
    cert_sent: bool,
    cert_arrived: bool,
    cert_replied: bool,
    msg1_sent: bool,
    msg1_arrived: bool,
    msg1_why: Option<&'static str>,
    msg2_sent: bool,
    msg2_arrived: bool,
    msg2_taken: bool,
}

/// Triggers a handshake reset on member `m`, delivers its causal chain
/// (optionally interleaved with `stale` initial flight), and probes the result.
/// Returns `"GOOD"` or a diagnostic naming the broken link.
fn reset(start: &Start, m: usize, stale_on: bool, trace: &mut Option<Vec<String>>) -> String {
    let age = std::env::var("AGE").is_ok();
    let o = other(m);
    let mut s = start.s.clone();
    let mut rng = Rng(start.seed ^ 0x5eed);
    let mut stale: Vec<Datagram> = if stale_on { flight_of(&s) } else { vec![] };
    if !stale_on {
        s.flight = [None; FLIGHT];
    }
    let mut ch = Chain::default();
    let sent = |s: &State, before: &[Datagram], ch: &mut Chain| -> Vec<Datagram> {
        let mut rest = flight_of(s);
        for d in before {
            take(&mut rest, d);
        }
        for d in &rest {
            let Some(i) = inner_of(d) else { continue };
            let by = sender_of(d);
            match i {
                Inner::Msg1 { stamp, .. } if by == Some(m) && d.from != Who::Hub => {
                    ch.msg1_sent = true;
                    if !ch.rounds.contains(&stamp) {
                        ch.rounds.push(stamp);
                    }
                }
                Inner::CertRequest { .. } if by == Some(m) && d.from != Who::Hub => {
                    ch.cert_sent = true
                }
                Inner::CertReply { .. } if by == Some(o) && d.from != Who::Hub => {
                    ch.cert_replied = true
                }
                Inner::Msg2 { stamp, .. }
                    if by == Some(o) && d.from != Who::Hub && ch.rounds.contains(&stamp) =>
                {
                    ch.msg2_sent = true
                }
                _ => {}
            }
        }
        rest
    };
    let trigger;
    {
        let x = &s.members[m];
        if x.tunnel.attempt().is_some() {
            trigger = "retry";
            let before = flight_of(&s);
            step(&mut s, Step::Timer(m, Wake::Retry), trace);
            sent(&s, &before, &mut ch);
        } else if x.primary().is_some() {
            trigger = "dead";
            // Send data and drop it to arm the dead-peer timer.
            let before = flight_of(&s);
            s.feed(m, Input::Send, None);
            s.settle();
            let lost = sent(&s, &before, &mut ch);
            for d in &lost {
                if let Some(k) = slot(&s, d) {
                    s.flight[k] = None;
                }
            }
            s.flight.sort();
            if !s.members[m].unanswered {
                return format!("{trigger}: data armed nothing");
            }
            if let Some(t) = trace {
                t.push(format!(
                    "  (data of {} lost)\n      => {}",
                    AB[m],
                    brief(&s)
                ));
            }
            let before = flight_of(&s);
            step(&mut s, Step::Timer(m, Wake::Dead), trace);
            sent(&s, &before, &mut ch);
        } else {
            trigger = "send";
            let before = flight_of(&s);
            s.feed(m, Input::Send, None);
            s.settle();
            if let Some(t) = trace {
                t.push(format!("  (Send at {})\n      => {}", AB[m], brief(&s)));
            }
            sent(&s, &before, &mut ch);
        }
    }
    if s.members[m].tunnel.attempt().is_none() {
        return format!("{trigger}: no attempt started");
    }
    let finished = |s: &State| {
        s.members[m].tunnel.attempt().is_none()
            && s.members.iter().all(|x| x.tunnel.confirm().is_none())
    };
    let mut k = 0;
    loop {
        if let Some(v) = s.violation {
            return format!("{trigger}: violation: {v}");
        }
        if k >= CAP {
            return format!("{trigger}: chain without end");
        }
        k += 1;
        let all = flight_of(&s);
        let mut causal = all.clone();
        for d in &stale {
            take(&mut causal, d);
        }
        let stale_now = !stale.is_empty() && rng.r(2) == 0;
        let pick = if stale_now {
            Some((stale[rng.r(stale.len() as u64) as usize], true))
        } else if !causal.is_empty() {
            Some((causal[rng.r(causal.len() as u64) as usize], false))
        } else {
            None
        };
        if let Some((d, is_stale)) = pick {
            let i = slot(&s, &d).expect("in flight");
            let at = match s.net.ingress(d.src, d.dst) {
                Some(Reach::Member(y)) => Some(y),
                _ => None,
            };
            let msg1 = match inner_of(&d) {
                Some(Inner::Msg1 { stamp, .. })
                    if at == Some(o) && sender_of(&d) == Some(m) && ch.rounds.contains(&stamp) =>
                {
                    Some((stamp, s.members[o].accepted))
                }
                _ => None,
            };
            if !is_stale && at.is_some() {
                match inner_of(&d) {
                    Some(Inner::CertRequest { .. }) if at == Some(o) => ch.cert_arrived = true,
                    Some(Inner::Msg1 { .. }) if msg1.is_some() => ch.msg1_arrived = true,
                    Some(Inner::Msg2 { stamp, .. })
                        if at == Some(m) && ch.rounds.contains(&stamp) =>
                    {
                        ch.msg2_arrived = true
                    }
                    _ => {}
                }
            }
            let before = flight_of(&s);
            let had = s.members[m].tunnel.attempt().is_some();
            step(&mut s, Step::Deliver(i), trace);
            let mut before_rest = before.clone();
            take(&mut before_rest, &d);
            if is_stale {
                take(&mut stale, &d);
            }
            let new = sent(&s, &before_rest, &mut ch);
            if let Some((stamp, acc)) = msg1 {
                let answered = new.iter().any(
                    |x| matches!(inner_of(x), Some(Inner::Msg2 { stamp: t, .. }) if t == stamp),
                );
                if !answered {
                    let y = &s.members[o];
                    ch.msg1_why = Some(if acc != 0 && stamp < acc {
                        "replayed: older than the peer accepted"
                    } else if y.accepted == stamp && acc != stamp {
                        "crossed: the peer's own round wins"
                    } else if acc == stamp {
                        "a copy, no message 2"
                    } else {
                        "not taken (level, via)"
                    });
                }
            }
            if let Some(Inner::Msg2 { stamp, .. }) = inner_of(&d)
                && at == Some(m)
                && ch.rounds.contains(&stamp)
                && had
                && s.members[m].tunnel.has(stamp)
            {
                ch.msg2_taken = true;
            }
            continue;
        }
        if finished(&s) {
            break;
        }
        // Fire chain timers once no causal packets are in flight.
        let mut wakes = vec![];
        for y in [A, B] {
            for w in s.timers(y) {
                if matches!(w, Wake::Retry | Wake::Confirm | Wake::Path) || age && w == Wake::Age {
                    wakes.push(Step::Timer(y, w));
                }
            }
        }
        if wakes.is_empty() {
            break;
        }
        let before = flight_of(&s);
        step(&mut s, wakes[rng.r(wakes.len() as u64) as usize], trace);
        sent(&s, &before, &mut ch);
    }
    // Drop any undelivered stale packets before probing.
    for d in &stale {
        if let Some(k) = slot(&s, d) {
            s.flight[k] = None;
        }
    }
    s.flight.sort();
    // Check whether the attempt stalled waiting on a young unproven session (`Tunnel::waits`).
    let deferred = {
        let x = &s.members[m];
        let young = x
            .tunnel
            .any_held(|i| x.facts.proven & crate::bit(i) == 0 && x.young & crate::bit(i) != 0);
        x.tunnel.attempt().is_some() && young && !ch.msg1_sent && !ch.cert_sent
    };
    let after = {
        let sess = ch.rounds.last().copied().unwrap_or(0);
        let (x, y) = (&s.members[m], &s.members[o]);
        if x.primary() == Some(sess) && y.primary() != Some(sess) {
            if s.reaches(m, x.remote()) {
                "the peer did not take the session up"
            } else {
                "first packet to a remote that reaches nobody"
            }
        } else {
            ""
        }
    };
    let attempt_gone = s.members[m].tunnel.attempt().is_none();
    let p = probe(&mut s, &mut rng, trace);
    let link = || -> String {
        let sess = ch.rounds.last().copied();
        if !ch.msg1_sent {
            return if ch.cert_sent {
                format!(
                    "no message 1: cert request {}",
                    if !ch.cert_arrived {
                        "never arrived"
                    } else if !ch.cert_replied {
                        "unanswered"
                    } else if attempt_gone {
                        "answered, then the attempt gave up (tries spent)"
                    } else {
                        "answered, still no message 1"
                    }
                )
            } else if deferred {
                "no message 1: the attempt waits for a young unproven session".into()
            } else {
                "no message 1 nor cert request sent".into()
            };
        }
        if !ch.msg1_arrived {
            return "message 1 never arrived".into();
        }
        if !ch.msg2_sent {
            return format!("message 1 unanswered: {}", ch.msg1_why.unwrap_or("?"));
        }
        if !ch.msg2_arrived {
            return "message 2 never arrived".into();
        }
        if !ch.msg2_taken {
            return "message 2 not taken".into();
        }
        let _ = sess;
        String::new()
    };
    match p {
        Ok(()) => "GOOD".into(),
        Err(e) => {
            let l = link();
            if !l.is_empty() {
                return format!("{trigger}: {l} (probe: {e})");
            }
            let what = if after.is_empty() {
                format!("data: {e}")
            } else {
                after.to_string()
            };
            format!("{trigger}: {what}")
        }
    }
}

/// Counts outcomes overall and partitioned by `Start::crossed`.
#[derive(Default)]
struct Tally {
    total: BTreeMap<String, usize>,
    by: BTreeMap<bool, BTreeMap<String, usize>>,
}

impl Tally {
    fn add(&mut self, c: &str, st: &Start) {
        *self.total.entry(c.to_string()).or_default() += 1;
        *self
            .by
            .entry(st.crossed)
            .or_default()
            .entry(c.to_string())
            .or_default() += 1;
    }

    fn print(&self, out: &mut String) {
        for (c, n) in &self.total {
            let _ = writeln!(out, "    {c}: {n}");
        }
        for (x, t) in &self.by {
            let _ = writeln!(
                out,
                "    [crossed {x}] {}",
                t.iter()
                    .map(|(c, n)| format!("{c}: {n}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
    }
}

/// Failure groups keyed by signature: `(count, start_index, extra)`.
type Groups = BTreeMap<String, (usize, usize, usize)>;

fn group(g: &mut Groups, sig: String, k: usize, extra: usize) {
    g.entry(sig).or_insert((0, k, extra)).0 += 1;
}

fn print_groups(
    out: &mut String,
    g: &Groups,
    traces: usize,
    rerun: &dyn Fn(usize, usize) -> (String, Vec<String>),
) {
    let mut v: Vec<_> = g.iter().collect();
    v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(b.0)));
    for (sig, (n, ..)) in &v {
        let _ = writeln!(out, "    {n:6} {sig}");
    }
    let kind = |sig: &str| {
        let w = sig.rsplit(" | ").next().unwrap_or(sig);
        w.split(" (probe").next().unwrap_or(w).to_string()
    };
    let mut kinds = BTreeMap::<String, usize>::new();
    for (sig, (n, ..)) in &v {
        *kinds.entry(kind(sig)).or_default() += n;
    }
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let _ = writeln!(out, "  by kind:");
    for (k, n) in &kinds {
        let _ = writeln!(out, "    {n:6} {k}");
    }
    for (k, total) in kinds.iter().take(traces) {
        let (sig, (n, i, extra)) = v.iter().find(|(sig, _)| kind(sig) == *k).unwrap();
        let (start, lines) = rerun(*i, *extra);
        let _ = writeln!(
            out,
            "\n  TRACE kind {k} ({total}), group ({n}) {sig}\n{start}{}",
            lines.join("\n")
        );
    }
}

fn world_name(direct: bool) -> &'static str {
    if direct { "direct" } else { "relay" }
}

fn worlds() -> Vec<bool> {
    match std::env::var("ONLY").as_deref() {
        Ok("relay") => vec![false],
        Ok("direct") => vec![true],
        _ => vec![false, true],
    }
}

fn run_outage(direct: bool, empty: bool) -> String {
    let n = env("N", 20000) as usize;
    let (st, rejected) = starts(direct, n, env("SEED", 1));
    let world = world_name(direct);
    let variant = if empty {
        "flight emptied"
    } else {
        "flight kept"
    };
    let mut out = format!(
        "== outage, {world}, {variant}: {} starts (rejected {rejected:?})\n",
        st.len()
    );
    let mut first = Tally::default();
    let mut att = Tally::default();
    let mut g = Groups::new();
    for (k, x) in st.iter().enumerate() {
        let (p, started, fails) = outage(x, empty, &mut None);
        let c = p.map_or("NEVER".to_string(), |i| format!("probe {i}"));
        first.add(&c, x);
        let total = u32::from(started[A]) + u32::from(started[B]);
        att.add(&format!("attempts {total:2}"), x);
        if p.is_none_or(|i| i >= 2) {
            let what = format!("{c}: {}", fails.join("; "));
            group(&mut g, signature(world, &x.s, &what), k, 0);
        }
    }
    out += "  passing (first of two in a row):\n";
    first.print(&mut out);
    out += "  attempts started (both members):\n";
    att.print(&mut out);
    out += "  NEVER and 3 probes or more, by signature:\n";
    let traces = env("TRACES", 8) as usize;
    print_groups(&mut out, &g, traces, &|k, _| {
        let mut t = Some(vec![]);
        let (p, started, fails) = outage(&st[k], empty, &mut t);
        let x = &st[k];
        (
            format!(
                "  crossed {} -> {p:?} started {started:?} fails {fails:?}\n{}\n",
                x.crossed,
                describe(&x.s)
            ),
            t.unwrap(),
        )
    });
    out
}

fn run_reset(direct: bool, stale: bool) -> String {
    let n = env("N", 20000) as usize;
    let (st, rejected) = starts(direct, n, env("SEED", 1));
    let world = world_name(direct);
    let mut variant = if stale { "STALE" } else { "clean" }.to_string();
    if std::env::var("AGE").is_ok() {
        variant += ", AGE";
    }
    let mut out = format!(
        "== reset, {world}, {variant}: {} starts (rejected {rejected:?})\n",
        st.len()
    );
    let mut t = Tally::default();
    let mut g = Groups::new();
    for (k, x) in st.iter().enumerate() {
        let m = (x.seed >> 7) as usize & 1;
        let c = reset(x, m, stale, &mut None);
        let kind = c.split(" (probe").next().unwrap_or(&c).to_string();
        t.add(&kind, x);
        if c != "GOOD" {
            let sig = signature(world, &x.s, &format!("reset {} | {c}", AB[m]));
            group(&mut g, sig, k, m);
        }
    }
    t.print(&mut out);
    out += "  broken resets, by signature:\n";
    let traces = env("TRACES", 8) as usize;
    print_groups(&mut out, &g, traces, &|k, m| {
        let mut tr = Some(vec![]);
        let c = reset(&st[k], m, stale, &mut tr);
        let x = &st[k];
        (
            format!(
                "  reset {} crossed {} -> {c}\n{}\n",
                AB[m],
                x.crossed,
                describe(&x.s)
            ),
            tr.unwrap(),
        )
    });
    out
}

fn both(f: fn(bool, bool) -> String) {
    let jobs: Vec<(bool, bool)> = worlds()
        .into_iter()
        .flat_map(|d| [(d, false), (d, true)])
        .collect();
    let outs: Vec<String> = std::thread::scope(|sc| {
        let hs: Vec<_> = jobs
            .iter()
            .map(|&(d, v)| sc.spawn(move || f(d, v)))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for o in outs {
        println!("{o}");
    }
}

/// Probes random starts until two consecutive probes pass (with and without
/// initial in-flight packets).
#[test]
#[ignore]
fn outage_search() {
    both(run_outage);
}

/// Runs isolated handshake reset chains from random starts (clean and with
/// stale in-flight packets) and reports any broken links.
#[test]
#[ignore]
fn reset_search() {
    both(run_reset);
}

// ---- single-member outage lemmas (`crate::outage`) -------------------------

use crate::member::{Clock as MClock, Ctx, Member, Timer};
use crate::outage::{Before, LEMMAS, STRICTER};
use crate::path::Token;
use crate::{Outbox, Via, bit, received};
use clawbula_machines::node::Packet;

/// Owned single-member step input for testing [`crate::outage`] lemmas
/// (`src` is `"world"` for scheduled steps or `"any"` for fuzzed inputs).
struct Case {
    x: Member,
    ctx: Ctx,
    clock: MClock,
    stamp: u8,
    input: Input,
    src: &'static str,
}

fn case(s: &State, m: usize, input: Input, wake: Option<Wake>, src: &'static str) -> Case {
    Case {
        x: s.members[m],
        ctx: s.ctx(m),
        clock: s.clock(m, wake),
        stamp: s.stamp,
        input,
        src,
    }
}

/// Collects every step the world can currently deliver to member `m`.
fn world_cases(s: &State, m: usize) -> Vec<Case> {
    let mut v = vec![];
    for d in s.flight.iter().flatten() {
        if s.net.ingress(d.src, d.dst) == Some(Reach::Member(m))
            && let Some(i) = received(m, d)
        {
            v.push(case(s, m, i, None, "world"));
        }
    }
    v.push(case(s, m, Input::Send, None, "world"));
    for w in s.timers(m) {
        v.extend(wake_cases(s, m, w, "world"));
    }
    v
}

fn wake_cases(s: &State, m: usize, w: Wake, src: &'static str) -> Vec<Case> {
    match w {
        Wake::Start => vec![case(s, m, Input::Send, None, src)],
        Wake::Path => vec![case(s, m, Input::Timer(Timer::Path), Some(w), src)],
        Wake::Lighthouse => vec![],
        Wake::Age => {
            let first = case(s, m, Input::Age, None, src);
            let mut t = s.clone();
            t.feed(m, Input::Age, None);
            vec![
                first,
                case(&t, m, Input::Timer(Timer::Session), Some(w), src),
            ]
        }
        Wake::Promote => {
            let first = case(s, m, Input::Traffic, Some(w), src);
            let mut t = s.clone();
            t.feed(m, Input::Traffic, Some(w));
            vec![first, case(&t, m, Input::Timer(Timer::Path), Some(w), src)]
        }
        _ => vec![case(s, m, Input::Timer(Timer::Session), Some(w), src)],
    }
}

/// Generates a randomized member input biased toward active IDs and addresses.
fn any_case(s: &State, m: usize, rng: &mut Rng) -> Vec<Case> {
    let x = &s.members[m];
    let t = &x.tunnel;
    let mut addrs: Vec<u8> = (2..20).collect();
    if let Remote::Direct(a) = x.remote() {
        addrs.extend([a; 6]);
    }
    addrs.extend(crate::bits(x.heard).filter(|&a| a < 32));
    let addr = |rng: &mut Rng| addrs[rng.r(addrs.len() as u64) as usize];
    let ids: Vec<u8> = [t.current(), t.previous(), t.next(), t.open_round()]
        .into_iter()
        .flatten()
        .collect();
    let pick = |rng: &mut Rng, extra: &[u8]| -> u8 {
        let mut v = ids.clone();
        v.extend_from_slice(extra);
        if v.is_empty() || rng.r(4) == 0 {
            1 + rng.r(u64::from(s.stamp) + 2) as u8
        } else {
            v[rng.r(v.len() as u64) as usize]
        }
    };
    let ep = |rng: &mut Rng| [0, x.epoch, crate::member::next_epoch(x.epoch)][rng.r(3) as usize];
    let cands = |rng: &mut Rng| {
        let mut c = 0;
        for _ in 0..rng.r(3) {
            c |= bit(addr(rng));
        }
        c
    };
    let (moves, echo) = x.path.map_or((0, 0), |p| (p.clock().moves, p.clock().echo));
    let clk = |rng: &mut Rng, v: u16| if rng.r(2) == 0 { v } else { rng.r(4) as u16 };
    let k = rng.r(20);
    if k >= 14 {
        let wakes = [
            Wake::Path,
            Wake::Retry,
            Wake::Confirm,
            Wake::Keepalive,
            Wake::Dead,
            Wake::Age,
            Wake::Promote,
        ];
        return match rng.r(10) {
            0 => vec![case(s, m, Input::Send, None, "any")],
            1 => vec![case(s, m, Input::Seen(addr(rng)), None, "any")],
            // Pair `Resume` with the subsequent path tick to exercise `resume_challenges`.
            2 => {
                let mut t = s.clone();
                t.feed(m, Input::Resume, None);
                vec![
                    case(s, m, Input::Resume, None, "any"),
                    case(&t, m, Input::Timer(Timer::Path), Some(Wake::Path), "any"),
                ]
            }
            3 => vec![case(s, m, Input::Rekey, None, "any")],
            4 => vec![case(s, m, Input::Moved, None, "any")],
            _ => wake_cases(s, m, wakes[rng.r(wakes.len() as u64) as usize], "any"),
        };
    }
    let via = if rng.r(3) == 0 {
        Via::Hub
    } else {
        Via::Direct(addr(rng))
    };
    let accepted = [
        x.accepted,
        x.accepted.wrapping_add(1),
        s.stamp.wrapping_add(1),
    ];
    let inner = match k {
        0 => Inner::CertRequest {
            round: pick(rng, &[]),
        },
        1 => Inner::CertReply {
            round: pick(rng, &t.open_round().map_or(vec![], |r| vec![r; 4])),
        },
        2 | 3 => Inner::Msg1 {
            stamp: pick(rng, &accepted),
            cands: cands(rng),
        },
        4 | 5 => Inner::Msg2 {
            stamp: pick(rng, &[]),
            cands: cands(rng),
        },
        6 => Inner::Probe {
            sess: pick(rng, &[]),
            token: Token {
                to: addr(rng),
                challenge: rng.r(2) == 0,
            },
            echo: clk(rng, moves),
            ack: ep(rng),
        },
        7 => {
            let to = match via {
                Via::Direct(a) if rng.r(2) == 0 => a,
                _ => addr(rng),
            };
            Inner::Reply {
                sess: pick(rng, &[]),
                token: Token {
                    to,
                    challenge: rng.r(2) == 0,
                },
                echo: clk(rng, moves),
                ack: ep(rng),
            }
        }
        8 => Inner::Punch {
            sess: pick(rng, &[]),
            cands: cands(rng),
            echo: clk(rng, moves),
            ack: ep(rng),
        },
        _ => {
            let sess = pick(rng, &[]);
            let last = x.newest.iter().find(|e| e.0 == sess).map_or(0, |e| e.1);
            Inner::Data {
                sess,
                n: [last.saturating_add(1), last, 1 + rng.r(12) as u8][rng.r(3) as usize],
                kind: [Packet::Data, Packet::TestRequest, Packet::TestReply][rng.r(3) as usize],
                moves: clk(rng, echo),
                echo: clk(rng, moves),
                follows: rng.r(2) == 0,
                ack: ep(rng),
                epoch: 1 + rng.r(2) as u8,
            }
        }
    };
    vec![case(s, m, Input::Peer(via, inner), None, "any")]
}

fn member_shape(x: &Member, input: Input) -> String {
    let t = &x.tunnel;
    let sess = match input {
        Input::Peer(_, i) => match i {
            Inner::Data { sess, .. }
            | Inner::Probe { sess, .. }
            | Inner::Reply { sess, .. }
            | Inner::Punch { sess, .. } => Some(sess),
            Inner::Msg1 { stamp, .. } | Inner::Msg2 { stamp, .. } => Some(stamp),
            _ => None,
        },
        _ => None,
    };
    let slot = |i: Option<u8>| match i {
        None => "-",
        Some(i) if Some(i) == sess => "S",
        Some(i) if x.facts.proven & bit(i) != 0 => "p",
        Some(_) => "u",
    };
    let att = t.attempt().map_or("-".to_string(), |a| {
        format!(
            "{}{}",
            a.tries,
            match a.round {
                None => "",
                Some(r) if r.order.is_some() => "r",
                Some(_) => "c",
            }
        )
    });
    let rem = match x.remote() {
        Remote::None => "none",
        Remote::Relay => "relay",
        Remote::Direct(_) => "direct",
    };
    format!(
        "{:?} {rem} {}/{}/{} att={att}{}{}{}{}{}",
        x.level,
        slot(t.current()),
        slot(t.previous()),
        slot(t.next()),
        if x.unanswered { " un" } else { "" },
        if x.dead { " dead" } else { "" },
        if x.owe { " owe" } else { "" },
        if x.key { "" } else { " nokey" },
        if x.path.is_some_and(|p| p.challenge().is_some()) {
            " chal"
        } else {
            ""
        },
    )
}

fn input_kind(i: Input) -> String {
    match i {
        Input::Peer(via, inner) => {
            let v = if via == Via::Hub { "hub" } else { "direct" };
            let k = match inner {
                Inner::Data { kind, .. } => format!("{kind:?}"),
                Inner::Msg1 { .. } => "Msg1".into(),
                Inner::Msg2 { .. } => "Msg2".into(),
                Inner::Probe { .. } => "Probe".into(),
                Inner::Reply { .. } => "Reply".into(),
                Inner::Punch { .. } => "Punch".into(),
                Inner::CertRequest { .. } => "CertRequest".into(),
                Inner::CertReply { .. } => "CertReply".into(),
            };
            format!("{k}/{v}")
        }
        i => format!("{i:?}"),
    }
}

#[derive(Default)]
struct LemmaTally {
    /// `(pre_held_count, post_failed_count)` per `(lemma, source)`.
    pre: BTreeMap<(&'static str, &'static str), (usize, usize)>,
    fails: BTreeMap<String, (usize, String)>,
    cases: usize,
}

impl LemmaTally {
    fn merge(&mut self, o: LemmaTally) {
        for (k, (a, b)) in o.pre {
            let e = self.pre.entry(k).or_default();
            e.0 += a;
            e.1 += b;
        }
        for (k, (n, ex)) in o.fails {
            self.fails.entry(k).or_insert((0, ex)).0 += n;
        }
        self.cases += o.cases;
    }
}

fn try_case(c: &Case, t: &mut LemmaTally) {
    t.cases += 1;
    let b = Before {
        x: &c.x,
        ctx: &c.ctx,
        clock: &c.clock,
        stamp: c.stamp,
        input: c.input,
    };
    let held: Vec<_> = LEMMAS
        .iter()
        .chain(STRICTER)
        .filter(|l| (l.pre)(&b))
        .collect();
    if held.is_empty() {
        return;
    }
    let mut y = c.x;
    let mut stamp = c.stamp;
    let mut out = Outbox::default();
    y.handle(&c.ctx, &c.clock, &mut stamp, c.input, &mut out);
    for l in held {
        let e = t.pre.entry((l.name, c.src)).or_default();
        e.0 += 1;
        if let Err(why) = (l.post)(&b, &y, &out) {
            e.1 += 1;
            let key = format!(
                "{} | {} | {why} | {} | {}",
                l.name,
                c.src,
                input_kind(c.input),
                member_shape(&c.x, c.input)
            );
            t.fails.entry(key).or_insert_with(|| {
                (
                    0,
                    format!(
                        "    input {:?}\n    stamp {} ctx {:?}\n    clock {:?}\n    before {:?}\n    after  {:?}\n    out {:?}\n",
                        c.input,
                        c.stamp,
                        c.ctx,
                        c.clock,
                        c.x,
                        y,
                        out.iter().collect::<Vec<_>>()
                    ),
                )
            }).0 += 1;
        }
    }
}

fn lemma_walk(start: &Start, t: &mut LemmaTally) {
    let walk = env("WALK", 30) as usize;
    let any = env("ANY", 12) as usize;
    let mut s = start.s.clone();
    let mut rng = Rng(start.seed ^ 0x1e44a);
    for _ in 0..walk {
        if s.violation.is_some() {
            break;
        }
        for m in [A, B] {
            for c in world_cases(&s, m) {
                try_case(&c, t);
            }
            for _ in 0..any {
                for c in any_case(&s, m, &mut rng) {
                    try_case(&c, t);
                }
            }
        }
        let v: Vec<Step> = s
            .steps()
            .into_iter()
            .filter(|st| !matches!(st, Step::Finale(_)))
            .collect();
        if v.is_empty() || rng.r(8) == 0 {
            let m = rng.r(2) as usize;
            s.feed(m, Input::Send, None);
            s.settle();
        } else {
            s.step(v[rng.r(v.len() as u64) as usize]);
        }
    }
}

/// Runs lemma walks for one world and returns `(report, lemma_failure_count)`
/// (excluding `STRICTER` failures, which are expected).
fn run_lemmas(direct: bool) -> (String, usize) {
    let n = env("N", 2000) as usize;
    let (st, rejected) = starts(direct, n, env("SEED", 1));
    let world = world_name(direct);
    let threads = env("THREADS", 8) as usize;
    let chunk = st.len().div_ceil(threads).max(1);
    let tally = std::thread::scope(|sc| {
        let hs: Vec<_> = st
            .chunks(chunk)
            .map(|part| {
                sc.spawn(move || {
                    let mut t = LemmaTally::default();
                    for x in part {
                        lemma_walk(x, &mut t);
                    }
                    t
                })
            })
            .collect();
        let mut all = LemmaTally::default();
        for h in hs {
            all.merge(h.join().unwrap());
        }
        all
    });
    let mut out = format!(
        "== lemmas, {world}: {} starts (rejected {rejected:?}), {} steps tried\n  pre held / post failed:\n",
        st.len(),
        tally.cases
    );
    for l in LEMMAS.iter().chain(STRICTER) {
        if std::ptr::eq(l, &STRICTER[0]) {
            out += "  stricter rules than the code's (failures: where the code's is broader):\n";
        }
        let get = |src| tally.pre.get(&(l.name, src)).copied().unwrap_or_default();
        let (w, a) = (get("world"), get("any"));
        let _ = writeln!(
            out,
            "    {:18} world {:8} / {:6}   any {:8} / {:6}",
            l.name, w.0, w.1, a.0, a.1
        );
    }
    let mut v: Vec<_> = tally.fails.iter().collect();
    v.sort_by(|a, b| a.0.cmp(b.0));
    let _ = writeln!(out, "  failures, grouped ({}):", v.len());
    for (k, (n, ex)) in v {
        let _ = writeln!(out, "  {n:7} {world} | {k}\n{ex}");
    }
    let failed = LEMMAS
        .iter()
        .flat_map(|l| ["world", "any"].map(|src| (l.name, src)))
        .map(|k| tally.pre.get(&k).map_or(0, |c| c.1))
        .sum();
    (out, failed)
}

/// Checks all [`crate::outage::LEMMAS`] across random walks and fuzzed
/// single-member steps. Env: `N` (default 2000), `WALK` (30), `ANY` (12),
/// `THREADS`, `SEED`, `ONLY`.
#[test]
#[ignore]
fn lemma_search() {
    let outs: Vec<(String, usize)> = std::thread::scope(|sc| {
        let hs: Vec<_> = worlds()
            .into_iter()
            .map(|d| sc.spawn(move || run_lemmas(d)))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut failed = 0;
    for (o, n) in outs {
        println!("{o}");
        failed += n;
    }
    assert_eq!(failed, 0, "a lemma's post failed where its pre held");
}
