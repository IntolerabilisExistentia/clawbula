//! Data-path session indexes, mutated only by session-machine actions. Every
//! write bumps [`HostMap::generation`] so worker lookup caches know when to refresh.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::session::Session;

#[derive(Default)]
pub struct Tables {
    pub indexes: HashMap<u32, Arc<Session>>,
    /// VPN address -> primary outbound session.
    pub hosts: HashMap<IpAddr, Arc<Session>>,
    /// VPN address -> all sessions holding it, oldest installed first.
    all: HashMap<IpAddr, Vec<Arc<Session>>>,
}

fn same(a: &Arc<Session>, b: &Arc<Session>) -> bool {
    Arc::ptr_eq(a, b)
}

impl Tables {
    /// Returns every session holding `addr`, with the primary session first.
    pub fn host_list(&self, addr: IpAddr) -> Vec<Arc<Session>> {
        let mut l = self.all.get(&addr).cloned().unwrap_or_default();
        if let Some(p) = self.hosts.get(&addr)
            && let Some(i) = l.iter().position(|h| same(h, p))
        {
            let p = l.remove(i);
            l.insert(0, p);
        }
        l
    }

    pub fn contains(&self, hi: &Arc<Session>) -> bool {
        self.indexes
            .get(&hi.local_index)
            .is_some_and(|h| same(h, hi))
    }

    pub fn install(&mut self, hi: Arc<Session>) {
        for addr in &hi.vpn_addrs {
            let l = self.all.entry(*addr).or_default();
            if !l.iter().any(|h| same(h, &hi)) {
                l.push(hi.clone());
            }
        }
        self.indexes.insert(hi.local_index, hi.clone());
        tracing::trace!(peer = %hi.peer(), local_index = hi.local_index, tunnels = self.hosts.len(), "session added");
    }

    /// Removes `hi` from all tables. Returns true if no sessions remain for any
    /// of its VPN addresses.
    pub fn remove(&mut self, hi: &Arc<Session>) -> bool {
        let mut last = true;
        for addr in &hi.vpn_addrs {
            if let Some(l) = self.all.get_mut(addr) {
                l.retain(|h| !same(h, hi));
                if l.is_empty() {
                    self.all.remove(addr);
                } else {
                    last = false;
                }
            }
            if self.hosts.get(addr).is_some_and(|h| same(h, hi)) {
                self.hosts.remove(addr);
            }
        }
        if self.contains(hi) {
            self.indexes.remove(&hi.local_index);
        }
        tracing::trace!(peer = %hi.peer(), local_index = hi.local_index, tunnels = self.hosts.len(), "session removed");
        last
    }

    /// Sets `hi` as the primary outbound session for each of its addresses.
    pub fn set_primary(&mut self, hi: &Arc<Session>) {
        if !self.contains(hi) {
            return;
        }
        for addr in &hi.vpn_addrs {
            self.hosts.insert(*addr, hi.clone());
        }
    }

    /// Clears the primary session for each address in `addrs` matching `of`.
    pub fn clear_primary(&mut self, addrs: &[IpAddr], of: impl Fn(&Session) -> bool) {
        for addr in addrs {
            if self.hosts.get(addr).is_some_and(|h| of(h)) {
                self.hosts.remove(addr);
            }
        }
    }
}

pub struct HostMap {
    tables: RwLock<Tables>,
    generation: AtomicU64,
}

impl Default for HostMap {
    fn default() -> Self {
        HostMap::new()
    }
}

impl HostMap {
    pub fn new() -> HostMap {
        HostMap {
            tables: RwLock::new(Tables::default()),
            generation: AtomicU64::new(1),
        }
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn read(&self) -> RwLockReadGuard<'_, Tables> {
        self.tables.read()
    }

    /// Acquires write access and bumps [`HostMap::generation`] on drop.
    pub fn write(&self) -> WriteGuard<'_> {
        WriteGuard {
            guard: self.tables.write(),
            generation: &self.generation,
        }
    }

    #[inline]
    pub fn by_index(&self, index: u32) -> Option<Arc<Session>> {
        self.tables.read().indexes.get(&index).cloned()
    }

    #[inline]
    pub fn by_vpn_addr(&self, vpn: IpAddr) -> Option<Arc<Session>> {
        self.tables.read().hosts.get(&vpn).cloned()
    }

    pub fn len(&self) -> usize {
        self.tables.read().hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tables.read().indexes.is_empty()
    }

    /// Returns each primary session once, sorted by `(vpn_addrs[0], local_index)`
    /// for deterministic iteration.
    pub fn primaries(&self) -> Vec<Arc<Session>> {
        let mut v: Vec<Arc<Session>> = self.tables.read().hosts.values().cloned().collect();
        v.sort_by_key(|h| (h.vpn_addrs[0], h.local_index));
        v.dedup_by(|a, b| same(a, b));
        v
    }

    /// Returns all sessions sorted by `(vpn_addrs[0], local_index)`.
    pub fn all(&self) -> Vec<Arc<Session>> {
        let mut v: Vec<Arc<Session>> = self.tables.read().indexes.values().cloned().collect();
        v.sort_by_key(|h| (h.vpn_addrs[0], h.local_index));
        v
    }
}

pub struct WriteGuard<'a> {
    guard: RwLockWriteGuard<'a, Tables>,
    generation: &'a AtomicU64,
}

impl std::ops::Deref for WriteGuard<'_> {
    type Target = Tables;
    fn deref(&self) -> &Tables {
        &self.guard
    }
}

impl std::ops::DerefMut for WriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Tables {
        &mut self.guard
    }
}

impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        self.generation.fetch_add(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::session::test_support::session;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn chain_ids(hm: &HostMap, addr: IpAddr) -> Vec<u32> {
        let t = hm.read();
        assert_invariants(&t);
        t.host_list(addr).iter().map(|h| h.local_index).collect()
    }

    fn assert_invariants(t: &Tables) {
        for (addr, list) in &t.all {
            assert!(!list.is_empty());
            for (i, h) in list.iter().enumerate() {
                assert!(!list[..i].iter().any(|o| same(o, h)), "duplicate in list");
                assert!(same(&t.indexes[&h.local_index], h));
                assert!(h.vpn_addrs.contains(addr));
            }
        }
        for (addr, h) in &t.hosts {
            assert!(same(&t.indexes[&h.local_index], h));
            assert!(t.all[addr].iter().any(|o| same(o, h)));
        }
        for (idx, h) in &t.indexes {
            assert_eq!(*idx, h.local_index);
            for va in &h.vpn_addrs {
                assert!(t.host_list(*va).iter().any(|o| same(o, h)));
            }
        }
    }

    #[test]
    fn install_primary_remove() {
        let hm = HostMap::default();
        let a = ip("0.0.0.1");
        let h: Vec<_> = (1..=3).map(|i| session(&[a], i)).collect();
        let g0 = hm.generation();
        for hi in &h {
            hm.write().install(hi.clone());
        }
        assert!(hm.generation() > g0);
        assert!(hm.by_vpn_addr(a).is_none(), "nothing to send on yet");
        hm.write().set_primary(&h[1]);
        assert_eq!(chain_ids(&hm, a), vec![2, 1, 3]);
        assert!(!hm.write().remove(&h[1]));
        assert!(hm.by_vpn_addr(a).is_none(), "the primary went");
        assert_eq!(chain_ids(&hm, a), vec![1, 3]);
        hm.write().set_primary(&h[1]);
        assert!(
            hm.by_vpn_addr(a).is_none(),
            "never re-insert a removed session"
        );
        assert!(!hm.write().remove(&h[0]));
        assert!(hm.write().remove(&h[2]));
        assert!(chain_ids(&hm, a).is_empty());
        assert!(hm.by_index(3).is_none());
    }

    #[test]
    fn several_vpn_addrs() {
        let hm = HostMap::default();
        let (a, b) = (ip("0.0.0.1"), ip("0.0.0.2"));
        let sub = session(&[a], 1);
        let sup = session(&[a, b], 2);
        hm.write().install(sub.clone());
        hm.write().install(sup.clone());
        hm.write().set_primary(&sup);
        assert!(same(&hm.by_vpn_addr(b).unwrap(), &sup));
        assert_eq!(chain_ids(&hm, a), vec![2, 1]);
        hm.write()
            .clear_primary(&[a, b], |h| std::ptr::eq(h, &*sup));
        assert!(hm.by_vpn_addr(a).is_none() && hm.by_vpn_addr(b).is_none());
        assert!(!hm.write().remove(&sup));
        assert!(chain_ids(&hm, b).is_empty());
        assert!(hm.write().remove(&sub));
        assert_invariants(&hm.read());
    }
}
