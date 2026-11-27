//! Symmetry transform that swaps members `A` and `B` across the world state:
//! member states, per-member arrays, addresses, datagrams, router mappings,
//! round ordering, and finale send order. Scenario actions targeting `A` alone
//! (`move_to`, `idle`) are left unchanged, as mirroring is used only on calm
//! states in `check::outage`.

use crate::member::{Inner, Member};
use crate::net::{Addr, Net, private, public, public2};
use crate::path::{Path, Remote};
use crate::{A, B, Datagram, FLIGHT, Msg, Set, State, Who, other};

/// Maps a member's address to the peer's corresponding address (adjacent pairs
/// in `net::public`, `private`, and `public2`).
pub const fn addr(a: Addr) -> Addr {
    if 2 <= a && a <= 9 || a == 28 || a == 29 {
        a ^ 1
    } else {
        a
    }
}

const _: () = {
    let mut m = 0;
    while m < 2 {
        assert!(addr(public(m)) == public(other(m)) && addr(public2(m)) == public2(other(m)));
        let mut lan = 1;
        while lan <= crate::net::LANS as u8 {
            assert!(addr(private(m, lan)) == private(other(m), lan));
            lan += 1;
        }
        m += 1;
    }
};

/// Mirrors every address bit in `s` via [`addr`].
pub const fn set(s: Set) -> Set {
    // Low bit of each adjacent address pair: 2, 4, 6, 8, 28.
    const LOW: Set = 1 << 2 | 1 << 4 | 1 << 6 | 1 << 8 | 1 << 28;
    const HIGH: Set = LOW << 1;
    s & !(LOW | HIGH) | (s & LOW) << 1 | (s & HIGH) >> 1
}

const fn index(m: u8) -> u8 {
    if m < 2 { 1 - m } else { m }
}

fn swap<T: Copy>(a: [T; 2]) -> [T; 2] {
    [a[B], a[A]]
}

fn remote(r: Remote) -> Remote {
    match r {
        Remote::Direct(a) => Remote::Direct(addr(a)),
        r => r,
    }
}

fn path(p: &Path) -> Path {
    let mut q = *p;
    let x = q.parts_mut();
    *x.remote = remote(*x.remote);
    if let Some((c, r)) = *x.followed {
        *x.followed = Some((c, remote(r)));
    }
    for r in x.remembered.iter_mut() {
        if let Some(a) = *r {
            *r = Some(addr(a));
        }
    }
    let t = x.paths;
    (t.proofs, t.reflexive, t.failing, t.retry) = (
        set(t.proofs),
        set(t.reflexive),
        set(t.failing),
        set(t.retry),
    );
    let b = x.probes;
    (b.probing, b.second, b.third, b.after, b.renewed) = (
        set(b.probing),
        set(b.second),
        set(b.third),
        set(b.after),
        set(b.renewed),
    );
    *x.seen = set(*x.seen);
    *x.peer = set(*x.peer);
    q
}

impl Inner {
    pub fn mirror(self) -> Inner {
        match self {
            Inner::Msg1 { stamp, cands } => Inner::Msg1 {
                stamp,
                cands: set(cands),
            },
            Inner::Msg2 { stamp, cands } => Inner::Msg2 {
                stamp,
                cands: set(cands),
            },
            Inner::Probe {
                sess,
                mut token,
                echo,
                ack,
            } => {
                token.to = addr(token.to);
                Inner::Probe {
                    sess,
                    token,
                    echo,
                    ack,
                }
            }
            Inner::Reply {
                sess,
                mut token,
                echo,
                ack,
            } => {
                token.to = addr(token.to);
                Inner::Reply {
                    sess,
                    token,
                    echo,
                    ack,
                }
            }
            Inner::Punch {
                sess,
                cands,
                echo,
                ack,
            } => Inner::Punch {
                sess,
                cands: set(cands),
                echo,
                ack,
            },
            i => i,
        }
    }
}

impl Datagram {
    pub fn mirror(&self) -> Datagram {
        Datagram {
            src: addr(self.src),
            dst: addr(self.dst),
            from: match self.from {
                Who::Member(m) => Who::Member(index(m)),
                Who::Hub => Who::Hub,
            },
            msg: match self.msg {
                Msg::Seen(a) => Msg::Seen(addr(a)),
                Msg::Forward(m, i) => Msg::Forward(index(m), i.mirror()),
                Msg::Direct(i) => Msg::Direct(i.mirror()),
                Msg::Keepalive => Msg::Keepalive,
            },
        }
    }
}

impl Net {
    pub fn mirror(&self) -> Net {
        let mut routers = self.routers;
        for r in routers.iter_mut() {
            for x in r.maps.iter_mut() {
                if let Some(m) = x.inside {
                    x.inside = Some(index(m));
                }
                (x.dst, x.allowed) = (addr(x.dst), set(x.allowed));
            }
        }
        Net {
            lan: swap(self.lan),
            routers,
            multi: swap(self.multi),
            rehomed: swap(self.rehomed),
            crossed: swap(self.crossed),
            deaf: swap(self.deaf),
        }
    }
}

impl Member {
    pub fn mirror(&self) -> Member {
        let x = self;
        let mut tunnel = x.tunnel;
        if let Some(a) = tunnel.parts_mut().attempt
            && let Some(r) = &mut a.round
            && let Some(o) = &mut r.order
        {
            o.initiator = index(o.initiator);
        }
        Member {
            level: x.level,
            leads: x.leads,
            wants: x.wants,
            retransmits: x.retransmits,
            key: x.key,
            doubts_key: x.doubts_key,
            key_confirmed: x.key_confirmed,
            configured: addr(x.configured),
            reflexive: addr(x.reflexive),
            deny: set(x.deny),
            tunnel,
            facts: x.facts,
            young: x.young,
            heard_since: x.heard_since,
            accepted: x.accepted,
            answered_cands: set(x.answered_cands),
            path: x.path.as_ref().map(path),
            held: x.held,
            sent: x.sent,
            newest: x.newest,
            unanswered: x.unanswered,
            owe: x.owe,
            epoch: x.epoch,
            move_heard: x.move_heard,
            doubted: x.doubted,
            dead: x.dead,
            ups: x.ups,
            heard: set(x.heard),
            roams: x.roams,
            handshakes: x.handshakes,
            deleted: x.deleted,
        }
    }
}

impl State {
    pub fn mirror(&self) -> State {
        let s = self;
        let mut flight = [None; FLIGHT];
        let mut k = 0;
        while k < FLIGHT {
            if let Some(d) = &s.flight[k] {
                flight[k] = Some(d.mirror());
            }
            k += 1;
        }
        State {
            mutant: s.mutant,
            net: s.net.mirror(),
            members: [s.members[B].mirror(), s.members[A].mirror()],
            hub: [addr(s.hub[B]), addr(s.hub[A])],
            flight,
            stamp: s.stamp,
            losses: s.losses,
            chaos: s.chaos,
            chaotic: s.chaotic,
            move_to: s.move_to,
            limited: s.limited,
            idle: s.idle,
            rehome: swap(s.rehome),
            cross: swap(s.cross),
            deafen: swap(s.deafen),
            races: s.races,
            sends: swap(s.sends),
            rekeys: swap(s.rekeys),
            finale: swap(s.finale),
            first: other(s.first),
            relay: s.relay,
            hubbed: s.hubbed,
            public: swap(s.public),
            lowest: swap(s.lowest),
            deaths: s.deaths,
            rescues: s.rescues,
            recovery: swap(s.recovery),
            shook: swap(s.shook),
            shaken: s.shaken,
            backoffs: [set(s.backoffs[B]), set(s.backoffs[A])],
            renewed: [set(s.renewed[B]), set(s.renewed[A])],
            lighthouse: s.lighthouse,
            started: swap(s.started),
            late: swap(s.late),
            steps: s.steps,
            violation: s.violation,
        }
    }
}
