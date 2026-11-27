//! Simulator tests for a peer moving onto another peer's local LAN.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use super::sim::{Ca, Datagram, Sim, node_cfg, udp_packet};
use crate::time::Instant;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const LH: &str = "10.0.0.100";
const NAT_TIMEOUT: Duration = Duration::from_secs(30);
const LH_LATENCY: Duration = Duration::from_millis(100);

fn lan(i: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4([172, 16, 0, i].into()), 4242)
}

struct World {
    sim: Sim,
    a: usize,
    b: usize,
    delayed: Rc<RefCell<Vec<(Instant, Datagram)>>>,
    released: Rc<RefCell<HashSet<Vec<u8>>>>,
    clock: Rc<Cell<Instant>>,
    lost: Rc<Cell<Option<(SocketAddr, Instant)>>>,
}

fn world(site: char) -> World {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &[&format!("{LH}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip(LH);
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    sim.add_node_at("lh", &yl, ml, addr_l);
    let y = node_cfg(&[(lh, addr_l)], &[lh], "");
    let a = sim.add_node_at("a", &y, ma, "10.200.1.2:4242".parse().unwrap());
    let b = sim.add_node_at("b", &y, mb, "10.200.2.2:4242".parse().unwrap());
    sim.add_nat(a, NAT_TIMEOUT);
    sim.add_nat(b, NAT_TIMEOUT);
    sim.add_alias(if site == 'a' { a } else { b }, lan(1), 24);
    sim.tick();
    let p = udp_packet(sim.nodes[a].vpn, sim.nodes[b].vpn, 9, 9, b"hello");
    for _ in 0..50 {
        sim.send_tun(a, &p);
        if sim.nodes[b].tun_rx.contains(&p) {
            break;
        }
        sim.advance(ms(100), ms(100));
    }
    assert!(sim.ping_pong(a, b, 3, 4) && sim.ping_pong(b, a, 4, 3));

    let delayed = Rc::new(RefCell::new(Vec::<(Instant, Datagram)>::new()));
    let released = Rc::new(RefCell::new(HashSet::new()));
    let clock = Rc::new(Cell::new(sim.now.mono));
    let lost = Rc::new(Cell::new(None));
    let (dl, rl, now, lo) = (
        delayed.clone(),
        released.clone(),
        clock.clone(),
        lost.clone(),
    );
    sim.drop_fn = Some(Box::new(move |d: &Datagram| {
        if rl.borrow_mut().remove(&d.data) {
            return false;
        }
        if lo.get().is_some_and(|(to, until): (SocketAddr, Instant)| {
            d.src == addr_l && d.dst == to && now.get() < until
        }) {
            return true;
        }
        if d.src == addr_l || d.dst == addr_l {
            dl.borrow_mut().push((now.get() + LH_LATENCY, d.clone()));
            return true;
        }
        false
    }));
    World {
        sim,
        a,
        b,
        delayed,
        released,
        clock,
        lost,
    }
}

impl World {
    fn remote(&self, x: usize, y: usize) -> Option<SocketAddr> {
        self.sim
            .node(x)
            .tunnel(self.sim.nodes[y].vpn)
            .and_then(|h| h.current_remote)
    }

    fn on_lan(&self) -> bool {
        let on = |r: Option<SocketAddr>| r.is_some_and(|r| r == lan(1) || r == lan(2));
        on(self.remote(self.a, self.b)) && on(self.remote(self.b, self.a))
    }

    fn step(&mut self) {
        let now = self.sim.now.mono;
        let due: Vec<Datagram> = {
            let mut dl = self.delayed.borrow_mut();
            let (due, later): (Vec<_>, Vec<_>) = dl.drain(..).partition(|(t, _)| *t <= now);
            *dl = later;
            due.into_iter().map(|(_, d)| d).collect()
        };
        for d in due {
            self.released.borrow_mut().insert(d.data.clone());
            self.sim.queue.push_back(d);
        }
        self.sim.run();
        self.sim.advance(ms(10), ms(10));
        self.clock.set(self.sim.now.mono);
    }

    fn send(&mut self, x: usize, y: usize, d: Duration, until_lan: bool) -> Option<Duration> {
        let p = udp_packet(
            self.sim.nodes[x].vpn,
            self.sim.nodes[y].vpn,
            7,
            7,
            b"one way",
        );
        let start = self.sim.now.mono;
        let mut n = 0u32;
        while self.sim.now.mono - start < d {
            if n.is_multiple_of(10) {
                self.sim.send_tun(x, &p);
            }
            n += 1;
            self.step();
            if until_lan && self.on_lan() {
                return Some(self.sim.now.mono - start);
            }
        }
        None
    }

    fn walk_in(&mut self, x: usize, site: usize, lost: bool) {
        let public = self.sim.join_nat(x, site);
        if lost {
            self.lost
                .set(Some((public, self.sim.now.mono + Duration::from_secs(1))));
        }
        self.sim.add_alias(x, lan(2), 24);
        tracing::info!("---- walk in");
        self.sim.with_node(x, |n, now, out| n.rebind(now, out));
    }
}

fn walk_into_the_senders_lan(mover: char, lost: bool) -> Option<Duration> {
    let mut w = world(if mover == 'a' { 'b' } else { 'a' });
    let (m, s) = if mover == 'a' { (w.a, w.b) } else { (w.b, w.a) };
    w.send(s, m, Duration::from_secs(5), false);
    w.walk_in(m, s, lost);
    let t = w.send(s, m, Duration::from_secs(60), true);
    eprintln!("{mover} walked in, lost {lost}: on the LAN after {t:?}");
    t
}

#[test]
fn the_quiet_side_walks_into_the_lan() {
    for mover in ['a', 'b'] {
        assert!(walk_into_the_senders_lan(mover, false).is_some(), "{mover}");
    }
}

#[test]
fn the_quiet_side_walks_into_the_lan_answer_lost() {
    for mover in ['a', 'b'] {
        assert!(walk_into_the_senders_lan(mover, true).is_some(), "{mover}");
    }
}
