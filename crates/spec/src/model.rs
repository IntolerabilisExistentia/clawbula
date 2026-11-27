//! Instantiates `clawbula_machines` with compact specification types ([`Model`]):
//! unit timestamps, `u8` IDs/addresses (`0..32`), `u32` bitsets, boolean
//! payloads, and predicate clocks (`tunnel::Clock`, `path::Now`). The state
//! machine logic is identical to the production node; only the type parameters
//! differ.

use core::time::Duration;

use clawbula_machines::path;
use clawbula_machines::tunnel::{MIN_ROUND, Tries};
use clawbula_machines::types::Types;

use crate::net::Addr;
use crate::path::Token;
use crate::{Set, bit};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Model;

impl Types for Model {
    type Stamp = ();
    type Elapsed = ();
    type Session = u8;
    type Index = u8;
    type Order = Order;
    type Round = ();
    type Payload = bool;
    type Timing = Retries;
    type Cert = ();
    type Addr = Addr;
    type Set = Set;
    type Cands = Set;
    type Token = Token;
    type Tag = ();
    type Table = Table;
    type Probes = Probes;
    type Limits = ();
    type Rtt = ();
}

/// Crossing handshake tie-breaker (`tunnel::Order`): message 1 stamp, then
/// initiator index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Order {
    pub time: u8,
    pub initiator: u8,
}

/// Handshake retry limit (`Tries`); wait durations are ignored in the abstract clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Retries(pub u8);

impl Tries for Retries {
    fn retries(&self) -> u8 {
        self.0
    }
    fn wait(&self, _n: u8) -> Duration {
        MIN_ROUND
    }
}

/// Bitset-backed path table tracking proven, reflexive, failing, and backed-off
/// addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Table {
    pub proofs: Set,
    pub reflexive: Set,
    pub failing: Set,
    pub retry: Set,
}

/// Bitset iterator yielding proven addresses in ascending order (avoids adapter
/// overhead in Kani).
struct Proofs(Set);

impl Iterator for Proofs {
    type Item = (Addr, ());
    fn next(&mut self) -> Option<(Addr, ())> {
        if self.0 == 0 {
            return None;
        }
        let a = self.0.trailing_zeros() as Addr;
        self.0 &= self.0 - 1;
        Some((a, ()))
    }
}

fn has(s: Set, a: Addr) -> Option<()> {
    (s & bit(a) != 0).then_some(())
}

impl path::Table<Model> for Table {
    fn proof(&self, a: Addr) -> Option<()> {
        has(self.proofs, a)
    }
    fn prove(&mut self, a: Addr, _at: ()) {
        self.proofs |= bit(a);
    }
    fn forget_proofs(&mut self, keep: Option<Addr>) {
        self.proofs &= keep.map_or(0, bit);
    }
    fn proofs(&self) -> impl Iterator<Item = (Addr, ())> + '_ {
        Proofs(self.proofs)
    }
    #[cfg(kani)]
    fn for_each_proof(&self, mut f: impl FnMut(Addr, ())) {
        let mut a = 0u8;
        while a < 32 {
            if self.proofs & (1u32 << a) != 0 {
                f(a, ());
            }
            a += 1;
        }
    }
    fn reflexive(&self, a: Addr) -> Option<()> {
        has(self.reflexive, a)
    }
    fn reflect(&mut self, a: Addr, _at: ()) {
        self.reflexive |= bit(a);
    }
    fn unreflect(&mut self, a: Addr) {
        self.reflexive &= !bit(a);
    }
    fn reflexives(&self) -> Set {
        self.reflexive
    }
    fn failing(&self, a: Addr) -> bool {
        self.failing & bit(a) != 0
    }
    fn any_failing(&self) -> bool {
        self.failing != 0
    }
    fn fail(&mut self, a: Addr) -> u32 {
        self.failing |= bit(a);
        1
    }
    fn fail_once(&mut self, a: Addr) {
        self.failing |= bit(a);
    }
    fn retry(&self, a: Addr) -> Option<()> {
        has(self.retry, a)
    }
    fn back_off(&mut self, a: Addr, _at: ()) {
        self.retry |= bit(a);
    }
    fn clear_failures(&mut self, a: Option<Addr>) {
        let keep = a.map_or(0, |a| !bit(a));
        self.failing &= keep;
        self.retry &= keep;
    }
    fn crowded(&self) -> bool {
        false
    }
    fn addrs(&self) -> Set {
        self.proofs | self.reflexive | self.failing | self.retry
    }
    fn remove(&mut self, a: Addr) {
        let b = !bit(a);
        self.proofs &= b;
        self.reflexive &= b;
        self.failing &= b;
        self.retry &= b;
    }
}

/// Bitset-backed active probe table (excluding challenges): active targets,
/// try counts (1, 2 if `second`, 3 if `third`), whether the last try followed a
/// network change (`after`), and whether a peer probe renewed tries (`renewed`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Probes {
    pub probing: Set,
    pub second: Set,
    pub third: Set,
    pub after: Set,
    pub renewed: Set,
}

impl Probes {
    fn set_tries(&mut self, a: Addr, n: u8) {
        let b = bit(a);
        self.probing |= b;
        self.second &= !b;
        self.third &= !b;
        if n >= 2 {
            self.second |= b;
        }
        if n >= 3 {
            self.third |= b;
        }
    }

    fn set_after(&mut self, a: Addr, after: bool) {
        if after {
            self.after |= bit(a);
        } else {
            self.after &= !bit(a);
        }
    }
}

impl path::Probes<Model> for Probes {
    fn out(&self) -> Set {
        self.probing
    }
    fn has(&self, a: Addr) -> bool {
        self.probing & bit(a) != 0
    }
    fn is_empty(&self) -> bool {
        self.probing == 0
    }
    fn tries(&self, a: Addr) -> u8 {
        let has = |s: Set| u8::from(s & bit(a) != 0);
        has(self.probing) + has(self.second) + has(self.third)
    }
    fn after_move(&self, a: Addr) -> bool {
        self.after & bit(a) != 0
    }
    fn renewed(&self, a: Addr) -> bool {
        self.renewed & bit(a) != 0
    }
    fn sent_at(&self, a: Addr) -> Option<()> {
        has(self.probing, a)
    }
    fn next_at(&self, a: Addr) -> Option<()> {
        has(self.probing, a)
    }
    fn start(&mut self, a: Addr, _tag: (), _sent: (), _next: (), after: bool) {
        path::Probes::<Model>::drop(self, a);
        self.set_tries(a, 1);
        self.set_after(a, after);
    }
    fn again(&mut self, a: Addr, _tag: (), _sent: (), _next: (), after: bool) {
        let n = path::Probes::<Model>::tries(self, a);
        self.set_tries(a, n + 1);
        self.set_after(a, after);
    }
    fn renew(&mut self, a: Addr) {
        self.set_tries(a, 1);
        self.renewed |= bit(a);
    }
    fn drop(&mut self, a: Addr) {
        let b = !bit(a);
        self.probing &= b;
        self.second &= b;
        self.third &= b;
        self.after &= b;
        self.renewed &= b;
    }
    fn clear_after_move(&mut self) {
        self.after = 0;
    }
    // Model tokens identify `(to, challenge)`, so replies to earlier tries also match.
    fn find(&self, token: &Token) -> Option<Addr> {
        (!token.challenge && self.probing & bit(token.to) != 0).then_some(token.to)
    }
    fn twice(&self) -> Option<Addr> {
        None
    }
    fn find_bad(&self, bad: impl Fn(u8, (), ()) -> bool) -> Option<Addr> {
        let mut s = self.probing;
        while s != 0 {
            let a = s.trailing_zeros() as Addr;
            s &= s - 1;
            if bad(path::Probes::<Model>::tries(self, a), (), ()) {
                return Some(a);
            }
        }
        None
    }
}

impl path::Tag<Addr, Token> for () {
    fn matches(&self, token: &Token, to: Addr, challenge: bool) -> bool {
        token.to == to && token.challenge == challenge
    }
}

/// Kani refinement proofs showing that the production path collections
/// (`code::Addrs`, `code::Paths`, `code::ProbeList`) match the spec's bitset
/// implementations (`Set`, [`Table`], [`Probes`]) operation by operation under
/// an order-preserving address abstraction. Excludes pruning (`crowded`,
/// `addrs`, `remove`) and raw failure counts/timestamps, which do not affect
/// transitions in the model.
#[cfg(kani)]
mod proofs {
    use clawbula_machines::Instant;
    use clawbula_machines::path::arbitrary::{Addr as NodeAddr, Proof as Node};
    use clawbula_machines::path::{
        self as code, PathInfo, Probe, Probes as _, Set as _, Table as _,
    };

    use super::*;

    type Addrs = code::Addrs<NodeAddr>;
    type Paths = code::Paths<NodeAddr>;
    type ProbeList = code::ProbeList<NodeAddr>;

    /// Order-preserving injection from node proof addresses to model addresses.
    const NODE: [NodeAddr; 3] = [1, 2, 3];
    const MODEL: [Addr; 3] = [20, 21, 22];

    fn alpha(a: NodeAddr) -> Addr {
        let mut k = 0;
        while k < 3 {
            if NODE[k] == a {
                return MODEL[k];
            }
            k += 1;
        }
        panic!("one of the proofs' addresses")
    }

    fn any_addr(n: usize) -> NodeAddr {
        let k: usize = kani::any();
        kani::assume(k < n);
        NODE[k]
    }

    fn time() -> Instant {
        Instant::from_nanos((1 << 40) + kani::any::<u64>() % (1 << 39))
    }

    fn maybe<X>(f: impl FnOnce() -> X) -> Option<X> {
        if kani::any() { Some(f()) } else { None }
    }

    fn alpha_set(s: &Addrs) -> Set {
        let mut m = 0;
        for a in s.iter() {
            m |= bit(alpha(a));
        }
        m
    }

    fn any_set(n: usize) -> Addrs {
        let mut l = code::List::<NodeAddr>::new();
        let mut k = 0;
        while k < n {
            if kani::any() {
                l.push(NODE[k]);
            }
            k += 1;
        }
        Addrs::of(l)
    }

    macro_rules! node_proof {
        ($(#[$m:meta])* fn $name:ident() $body:block) => {
            $(#[$m])*
            #[kani::proof]
            #[kani::unwind(6)]
            fn $name() $body
        };
    }

    node_proof! {
        /// Proves `Addrs` refines `Set` (membership, insertion, union, ordering,
        /// and `MAX_CANDIDATES` cap within bounds).
        fn set_is_bits() {
            let (s, o, a) = (any_set(3), any_set(3), any_addr(3));
            let m = alpha_set(&s);
            assert!(s.contains(a) == m.contains(alpha(a)), "contains");
            assert!(s.is_empty() == m.is_empty(), "is_empty");
            let mut last = None;
            for b in s.iter() {
                assert!(last.is_none_or(|l| l < alpha(b)), "in the model's order");
                last = Some(alpha(b));
            }
            let mut i = s.clone();
            i.insert(a);
            let mut mi = m;
            mi.insert(alpha(a));
            assert!(alpha_set(&i) == mi, "insert");
            assert!(i.len() == mi.count_ones() as usize, "insert: each once");
            let mut u = s.clone();
            u.union(&o);
            assert!(alpha_set(&u) == m | alpha_set(&o), "union");
            assert!(u.len() == (m | alpha_set(&o)).count_ones() as usize, "union: each once");
            let capped = s.clone().best(code::MAX_CANDIDATES, |b| alpha(b));
            assert!(capped == s, "the cap");
            kani::cover!(true, "a set");
        }
    }

    fn any_paths() -> Paths {
        let mut p = Paths::default();
        for a in [NODE[0], NODE[1]] {
            if kani::any() {
                *p.entry(a) = PathInfo {
                    proven_at: maybe(time),
                    reflexive_at: maybe(time),
                    failures: kani::any::<u32>() % 4,
                    retry_at: maybe(time),
                };
            }
        }
        p
    }

    fn alpha_table(p: &Paths) -> Table {
        let mut t = Table::default();
        for (a, i) in p.iter() {
            let b = bit(alpha(*a));
            let of = |x: bool| if x { b } else { 0 };
            t.proofs |= of(i.proven_at.is_some());
            t.reflexive |= of(i.reflexive_at.is_some());
            t.failing |= of(i.failures > 0);
            t.retry |= of(i.retry_at.is_some());
        }
        t
    }

    node_proof! {
        /// Proves `Paths` refines [`Table`] across all reads and mutations and
        /// preserves written timestamps.
        fn table_is_sets() {
            let mut p = any_paths();
            let mut t = alpha_table(&p);
            let (a, at) = (any_addr(2), time());
            let m = alpha(a);
            let n: &Paths = &p;
            assert_eq!(<Paths as code::Table<Node>>::proof(n, a).is_some(), t.proof(m).is_some());
            assert_eq!(<Paths as code::Table<Node>>::reflexive(n, a).is_some(), t.reflexive(m).is_some());
            assert_eq!(<Paths as code::Table<Node>>::retry(n, a).is_some(), t.retry(m).is_some());
            assert_eq!(<Paths as code::Table<Node>>::failing(n, a), t.failing(m));
            assert_eq!(<Paths as code::Table<Node>>::any_failing(n), t.any_failing());
            let mut proven = 0;
            for (b, _) in <Paths as code::Table<Node>>::proofs(n) {
                proven |= bit(alpha(b));
            }
            let mut model = 0;
            for (b, ()) in t.proofs() {
                model |= bit(b);
            }
            assert_eq!(proven, model);
            assert_eq!(alpha_set(&<Paths as code::Table<Node>>::reflexives(n)), t.reflexives());
            match kani::any::<u8>() % 8 {
                0 => {
                    <Paths as code::Table<Node>>::prove(&mut p, a, at);
                    t.prove(m, ());
                    assert!(<Paths as code::Table<Node>>::proof(&p, a) == Some(at));
                }
                1 => {
                    let keep = maybe(|| any_addr(2));
                    <Paths as code::Table<Node>>::forget_proofs(&mut p, keep);
                    t.forget_proofs(keep.map(alpha));
                }
                2 => {
                    <Paths as code::Table<Node>>::reflect(&mut p, a, at);
                    t.reflect(m, ());
                    assert!(<Paths as code::Table<Node>>::reflexive(&p, a) == Some(at));
                }
                3 => {
                    <Paths as code::Table<Node>>::unreflect(&mut p, a);
                    t.unreflect(m);
                }
                4 => {
                    assert!(<Paths as code::Table<Node>>::fail(&mut p, a) >= 1);
                    t.fail(m);
                }
                5 => {
                    <Paths as code::Table<Node>>::fail_once(&mut p, a);
                    t.fail_once(m);
                }
                6 => {
                    <Paths as code::Table<Node>>::back_off(&mut p, a, at);
                    t.back_off(m, ());
                    assert!(<Paths as code::Table<Node>>::retry(&p, a) == Some(at));
                }
                _ => {
                    let one = maybe(|| any_addr(2));
                    <Paths as code::Table<Node>>::clear_failures(&mut p, one);
                    t.clear_failures(one.map(alpha));
                }
            }
            assert!(alpha_table(&p) == t);
            assert!(!<Paths as code::Table<Node>>::crowded(&p) && !t.crowded());
            kani::cover!(true, "a table");
        }
    }

    fn any_probes() -> ProbeList {
        let mut l = ProbeList::default();
        for a in [NODE[0], NODE[1]] {
            if kani::any() {
                let tries: u8 = kani::any();
                kani::assume((1..=code::PROBE_TRIES).contains(&tries));
                l.put(Probe {
                    token: kani::any(),
                    to: a,
                    tries,
                    sent_at: time(),
                    next_at: time(),
                    after_move: kani::any(),
                    renewed: kani::any(),
                });
            }
        }
        l
    }

    fn alpha_probes(l: &ProbeList) -> Probes {
        let mut q = Probes::default();
        for p in l.iter() {
            let b = bit(alpha(p.to));
            let of = |x: bool| if x { b } else { 0 };
            q.probing |= b;
            q.second |= of(p.tries >= 2);
            q.third |= of(p.tries >= 3);
            q.after |= of(p.after_move);
            q.renewed |= of(p.renewed);
        }
        q
    }

    node_proof! {
        /// Proves `ProbeList` refines [`Probes`] across all reads, mutations,
        /// timestamps, and token lookups.
        fn probes_are_sets() {
            let mut l = any_probes();
            let mut q = alpha_probes(&l);
            let (a, at, next) = (any_addr(2), time(), time());
            let m = alpha(a);
            let r: &ProbeList = &l;
            assert_eq!(alpha_set(&<ProbeList as code::Probes<Node>>::out(r)), q.out());
            assert_eq!(<ProbeList as code::Probes<Node>>::has(r, a), q.has(m));
            assert_eq!(<ProbeList as code::Probes<Node>>::is_empty(r), q.is_empty());
            assert_eq!(<ProbeList as code::Probes<Node>>::tries(r, a), q.tries(m));
            assert_eq!(<ProbeList as code::Probes<Node>>::after_move(r, a), q.after_move(m));
            assert_eq!(<ProbeList as code::Probes<Node>>::renewed(r, a), q.renewed(m));
            assert_eq!(<ProbeList as code::Probes<Node>>::sent_at(r, a).is_some(), q.has(m));
            assert_eq!(<ProbeList as code::Probes<Node>>::next_at(r, a).is_some(), q.has(m));
            assert!(<ProbeList as code::Probes<Node>>::twice(r).is_none() && q.twice().is_none());
            let token: code::Token = kani::any();
            if let Some(b) = <ProbeList as code::Probes<Node>>::find(r, &token) {
                let t = crate::path::Token { to: alpha(b), challenge: false };
                assert_eq!(q.find(&t), Some(alpha(b)));
            }
            let t = crate::path::Token { to: m, challenge: kani::any() };
            assert_eq!(q.find(&t).is_some(), !t.challenge && q.has(m));
            // Assume freshly drawn token does not collide with any in-flight probe.
            let tag: code::Token = kani::any();
            kani::assume(<ProbeList as code::Probes<Node>>::find(r, &tag).is_none());
            let after: bool = kani::any();
            match kani::any::<u8>() % 5 {
                0 => {
                    <ProbeList as code::Probes<Node>>::start(&mut l, a, tag, at, next, after);
                    q.start(m, (), (), (), after);
                    let r: &ProbeList = &l;
                    assert!(<ProbeList as code::Probes<Node>>::sent_at(r, a) == Some(at));
                    assert!(<ProbeList as code::Probes<Node>>::next_at(r, a) == Some(next));
                    assert!(<ProbeList as code::Probes<Node>>::find(r, &tag) == Some(a));
                }
                1 => {
                    kani::assume(q.has(m) && q.tries(m) < code::PROBE_TRIES);
                    <ProbeList as code::Probes<Node>>::again(&mut l, a, tag, at, next, after);
                    q.again(m, (), (), (), after);
                    let r: &ProbeList = &l;
                    assert!(<ProbeList as code::Probes<Node>>::next_at(r, a) == Some(next));
                    assert!(<ProbeList as code::Probes<Node>>::find(r, &tag) == Some(a));
                }
                2 => {
                    kani::assume(q.has(m));
                    <ProbeList as code::Probes<Node>>::renew(&mut l, a);
                    q.renew(m);
                }
                3 => {
                    <ProbeList as code::Probes<Node>>::drop(&mut l, a);
                    q.drop(m);
                }
                _ => {
                    <ProbeList as code::Probes<Node>>::clear_after_move(&mut l);
                    q.clear_after_move();
                }
            }
            assert!(alpha_probes(&l) == q);
            kani::cover!(true, "probes");
            core::mem::forget(l);
        }
    }

    node_proof! {
        /// Proves `Candidates` refines `Set`.
        fn cands_are_sets() {
            let s = any_set(3);
            let c = code::Candidates::new(&s.list().to_vec());
            assert_eq!(alpha_set(&code::Cands::<Addrs>::set(&c)), alpha_set(&s));
            kani::cover!(true, "cands");
        }
    }
}
