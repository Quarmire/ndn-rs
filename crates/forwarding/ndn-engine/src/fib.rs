use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use ndn_packet::{Name, NameComponent};
use ndn_transport::FaceId;

#[derive(Clone, Debug)]
pub struct FibNexthop {
    pub face_id: FaceId,
    pub cost: u32,
}

#[derive(Clone, Debug)]
pub struct FibEntry {
    pub nexthops: Vec<FibNexthop>,
    /// Local-only fan-out hint set via `route_flags::FANOUT` or [`Fib::set_fanout`].
    pub fanout: bool,
}

impl FibEntry {
    pub fn new(nexthops: Vec<FibNexthop>) -> Self {
        Self {
            nexthops,
            fanout: false,
        }
    }

    pub fn nexthops_excluding(&self, exclude: FaceId) -> Vec<FibNexthop> {
        self.nexthops
            .iter()
            .filter(|n| n.face_id != exclude)
            .cloned()
            .collect()
    }
}

/// Immutable, lock-free name trie holding the FIB. Reads (LPM on every
/// Interest) traverse a frozen snapshot with no locks; writes copy-on-write a
/// fresh trie and atomically swap it in. Mirrors NDN-DPDK's lock-free FIB-read
/// design (liburcu there; `arc-swap` here).
#[derive(Clone, Default)]
struct FibTrie {
    entry: Option<Arc<FibEntry>>,
    children: HashMap<NameComponent, FibTrie>,
}

impl FibTrie {
    fn lpm(&self, name: &Name) -> Option<Arc<FibEntry>> {
        self.lpm_with_depth(name).map(|(_, e)| e)
    }

    fn lpm_with_depth(&self, name: &Name) -> Option<(usize, Arc<FibEntry>)> {
        let mut best = self.entry.clone().map(|e| (0, e));
        let mut node = self;
        for (i, comp) in name.components().iter().enumerate() {
            match node.children.get(comp) {
                Some(child) => {
                    if let Some(e) = &child.entry {
                        best = Some((i + 1, Arc::clone(e)));
                    }
                    node = child;
                }
                None => break,
            }
        }
        best
    }

    fn get(&self, name: &Name) -> Option<Arc<FibEntry>> {
        let mut node = self;
        for comp in name.components() {
            match node.children.get(comp) {
                Some(child) => node = child,
                None => return None,
            }
        }
        node.entry.clone()
    }

    fn insert(&mut self, name: &Name, value: Arc<FibEntry>) {
        let mut node = self;
        for comp in name.components() {
            node = node.children.entry(comp.clone()).or_default();
        }
        node.entry = Some(value);
    }

    /// Clear the entry at `name` (intermediate nodes are left in place, like
    /// the prior `NameTrie`; `dump`/`lpm` ignore `None` entries).
    fn remove(&mut self, name: &Name) {
        let mut node = self;
        for comp in name.components() {
            match node.children.get_mut(comp) {
                Some(child) => node = child,
                None => return,
            }
        }
        node.entry = None;
    }

    fn dump(&self, path: &mut Vec<NameComponent>, out: &mut Vec<(Name, Arc<FibEntry>)>) {
        if let Some(e) = &self.entry {
            out.push((Name::from_components(path.iter().cloned()), Arc::clone(e)));
        }
        for (comp, child) in &self.children {
            path.push(comp.clone());
            child.dump(path, out);
            path.pop();
        }
    }

    fn routes_to(&self, face_id: FaceId) -> bool {
        self.entry
            .as_ref()
            .is_some_and(|e| e.nexthops.iter().any(|n| n.face_id == face_id))
            || self.children.values().any(|c| c.routes_to(face_id))
    }
}

pub struct Fib {
    trie: ArcSwap<FibTrie>,
    /// Bumped after every write, so a holder of a route that depends on the
    /// others ([`Fib::changes`]) re-evaluates it from the FIB as it is.
    changed: tokio::sync::watch::Sender<u64>,
}

impl Fib {
    pub fn new() -> Self {
        Self {
            trie: ArcSwap::from_pointee(FibTrie::default()),
            changed: tokio::sync::watch::channel(0).0,
        }
    }

    /// A receiver told after every change of the FIB (a write counter; a
    /// removal that finds nothing to remove is none, as when a face closes
    /// that no route points at): a
    /// route whose presence depends on the other routes is re-evaluated on
    /// each change, never on a timer.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn bump(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn lpm(&self, name: &Name) -> Option<Arc<FibEntry>> {
        self.trie.load().lpm(name)
    }

    /// LPM returning the matched entry AND the matched prefix depth (component count of
    /// the winning trie node). The diagnostic seam for the silent-shadow bug class: LPM
    /// returns exactly ONE entry, so a route and a registration at different prefix
    /// lengths never merge — whichever is longer silently wins, and cost cannot save
    /// the loser because it is discarded before the strategy ever runs. Making the
    /// MATCHED prefix visible (not just the queried name) is what turns "zero packets,
    /// no error" into a one-line diagnosis. Depth-only — the hot path pays no
    /// allocation; render the prefix only when a trace subscriber is enabled.
    pub fn lpm_with_depth(&self, name: &Name) -> Option<(usize, Arc<FibEntry>)> {
        self.trie.load().lpm_with_depth(name)
    }

    /// [`lpm_with_depth`](Self::lpm_with_depth) as if `past` had no route: an entry that leads
    /// to it alone gives way to a shorter one.
    pub(crate) fn lpm_past(
        &self,
        name: &Name,
        past: Option<FaceId>,
    ) -> Option<(usize, Arc<FibEntry>)> {
        let trie = self.trie.load();
        let mut found = trie.lpm_with_depth(name)?;
        while past.is_some() && found.1.nexthops.iter().all(|n| Some(n.face_id) == past) {
            let shorter = found.0.checked_sub(1)?;
            let shorter = name.components()[..shorter].iter().cloned();
            found = trie.lpm_with_depth(&Name::from_components(shorter))?;
        }
        Some(found)
    }

    /// The entry at exactly `prefix` (no longest-prefix match), if any.
    pub fn get(&self, prefix: &Name) -> Option<Arc<FibEntry>> {
        self.trie.load().get(prefix)
    }

    /// Nothing is ever held at or under `/rfx` (W-RF-8, `crate::reflexive`):
    /// a reverse route there would shadow it by longest match, whichever
    /// came first. Every writer that can add an entry asks this first and
    /// leaves the FIB untouched (no copy, no change notice).
    fn refuses(prefix: &Name) -> bool {
        let refused = crate::reflexive::in_reflexive_namespace(prefix);
        if refused {
            tracing::debug!(%prefix, "FIB refuses an entry in the reflexive namespace /rfx");
        }
        refused
    }

    pub fn add_nexthop(&self, prefix: &Name, face_id: FaceId, cost: u32) {
        if Self::refuses(prefix) {
            return;
        }
        // `rcu` retries the closure on a concurrent swap, so the
        // read-modify-write is atomic (the prior trie did this per-leaf; the
        // engine-side get-then-insert here used to race).
        self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            let current = t.get(prefix);
            let fanout = current.as_ref().is_some_and(|e| e.fanout);
            let mut nexthops = current.map(|e| e.nexthops.clone()).unwrap_or_default();
            nexthops.retain(|n| n.face_id != face_id);
            nexthops.push(FibNexthop { face_id, cost });
            // FIB invariant: nexthops are kept sorted by ascending cost, so
            // `BestRouteStrategy` (which forwards on `nexthops.first()`) takes the
            // cheapest face regardless of insertion order. Without this, adding a
            // lower-cost nexthop after a higher-cost one (e.g. a NAN NDP face at
            // cost 10 after the NAN-coordination face at cost 20) would be ignored.
            nexthops.sort_by_key(|n| n.cost);
            t.insert(prefix, Arc::new(FibEntry { nexthops, fanout }));
            t
        });
        self.bump();
    }

    pub fn dump(&self) -> Vec<(Name, Arc<FibEntry>)> {
        let mut out = Vec::new();
        self.trie.load().dump(&mut Vec::new(), &mut out);
        out
    }

    /// Whether any entry has a nexthop on `face_id`: a route points at it.
    pub fn routes_to(&self, face_id: FaceId) -> bool {
        self.trie.load().routes_to(face_id)
    }

    pub fn remove_prefix(&self, prefix: &Name) {
        if self.get(prefix).is_none() {
            return;
        }
        self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            t.remove(prefix);
            t
        });
        self.bump();
    }

    /// Set or clear the local-only fan-out hint on an existing FIB entry at
    /// `prefix` (no-op if no entry exists or `prefix` is root `/`).
    pub fn set_fanout(&self, prefix: &Name, fanout: bool) {
        if Self::refuses(prefix) || prefix.is_empty() {
            return;
        }
        if self.get(prefix).is_none_or(|e| e.fanout == fanout) {
            return;
        }
        self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            if let Some(existing) = t.get(prefix) {
                t.insert(
                    prefix,
                    Arc::new(FibEntry {
                        nexthops: existing.nexthops.clone(),
                        fanout,
                    }),
                );
            }
            t
        });
        self.bump();
    }

    pub fn set_nexthops(&self, prefix: &Name, nexthops: Vec<FibNexthop>) {
        if Self::refuses(prefix) {
            return;
        }
        self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            if nexthops.is_empty() {
                t.remove(prefix);
            } else {
                let fanout = t.get(prefix).is_some_and(|e| e.fanout);
                let mut nexthops = nexthops.clone();
                nexthops.sort_by_key(|n| n.cost); // FIB invariant: cost-sorted (see add_nexthop)
                t.insert(prefix, Arc::new(FibEntry { nexthops, fanout }));
            }
            t
        });
        self.bump();
    }

    /// Replace the nexthops at exactly `prefix` with what `update` makes of
    /// the current ones, atomically (`update` may run again on a concurrent
    /// swap, so it must be pure); an empty result removes the entry.
    /// Returns the entry that was there.
    pub fn update_nexthops(
        &self,
        prefix: &Name,
        update: impl Fn(&[FibNexthop]) -> Vec<FibNexthop>,
    ) -> Option<Arc<FibEntry>> {
        self.update_nexthops_and_fanout(prefix, None, update)
    }

    /// Like [`Self::update_nexthops`], optionally updating the local `fanout`
    /// hint atomically (`None` preserves any existing `fanout` bit; catch-all
    /// root `/` is always kept `false`).
    pub fn update_nexthops_and_fanout(
        &self,
        prefix: &Name,
        fanout: Option<bool>,
        update: impl Fn(&[FibNexthop]) -> Vec<FibNexthop>,
    ) -> Option<Arc<FibEntry>> {
        if Self::refuses(prefix) {
            return None;
        }
        let before = self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            let current = t.get(prefix);
            let mut nexthops = update(current.as_ref().map_or(&[][..], |e| e.nexthops.as_slice()));
            if nexthops.is_empty() {
                t.remove(prefix);
            } else {
                nexthops.sort_by_key(|n| n.cost); // FIB invariant: cost-sorted (see add_nexthop)
                let next_fanout = if prefix.is_empty() {
                    false
                } else {
                    fanout.unwrap_or_else(|| current.as_ref().is_some_and(|e| e.fanout))
                };
                t.insert(
                    prefix,
                    Arc::new(FibEntry {
                        nexthops,
                        fanout: next_fanout,
                    }),
                );
            }
            t
        });
        self.bump();
        before.get(prefix)
    }

    pub fn remove_face(&self, face_id: FaceId) {
        if !self.routes_to(face_id) {
            return;
        }
        self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            let mut entries = Vec::new();
            t.dump(&mut Vec::new(), &mut entries);
            for (prefix, entry) in entries {
                if entry.nexthops.iter().any(|n| n.face_id == face_id) {
                    let nexthops: Vec<_> = entry
                        .nexthops
                        .iter()
                        .filter(|n| n.face_id != face_id)
                        .cloned()
                        .collect();
                    if nexthops.is_empty() {
                        t.remove(&prefix);
                    } else {
                        t.insert(
                            &prefix,
                            Arc::new(FibEntry {
                                nexthops,
                                fanout: entry.fanout,
                            }),
                        );
                    }
                }
            }
            t
        });
        self.bump();
    }

    pub fn remove_nexthop(&self, prefix: &Name, face_id: FaceId) {
        let leads = |e: Arc<FibEntry>| e.nexthops.iter().any(|n| n.face_id == face_id);
        if !self.get(prefix).is_some_and(leads) {
            return;
        }
        self.trie.rcu(|cur| {
            let mut t = FibTrie::clone(cur);
            if let Some(existing) = t.get(prefix) {
                let nexthops: Vec<_> = existing
                    .nexthops
                    .iter()
                    .filter(|n| n.face_id != face_id)
                    .cloned()
                    .collect();
                if nexthops.is_empty() {
                    t.remove(prefix);
                } else {
                    t.insert(
                        prefix,
                        Arc::new(FibEntry {
                            nexthops,
                            fanout: existing.fanout,
                        }),
                    );
                }
            }
            t
        });
        self.bump();
    }
}

impl Default for Fib {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::NameComponent;

    fn name1(s: &'static str) -> Name {
        Name::from_components([NameComponent::generic(Bytes::from_static(s.as_bytes()))])
    }

    fn name2(a: &'static str, b: &'static str) -> Name {
        Name::from_components([
            NameComponent::generic(Bytes::from_static(a.as_bytes())),
            NameComponent::generic(Bytes::from_static(b.as_bytes())),
        ])
    }

    /// The FIB holds nothing at or under `/rfx` (W-RF-8): there a reverse
    /// route would shadow it, at any depth.
    #[test]
    fn the_fib_holds_nothing_under_the_reflexive_namespace() {
        let fib = Fib::new();
        let deep: Name = "/rfx/a/b".parse().unwrap();
        fib.add_nexthop(&name1("rfx"), FaceId(1), 0);
        fib.add_nexthop(&name2("rfx", "a"), FaceId(1), 0);
        fib.add_nexthop(&deep, FaceId(1), 0);
        fib.set_nexthops(
            &deep,
            vec![FibNexthop {
                face_id: FaceId(1),
                cost: 0,
            }],
        );
        fib.update_nexthops(&deep, |_| {
            vec![FibNexthop {
                face_id: FaceId(1),
                cost: 0,
            }]
        });
        assert!(fib.dump().is_empty(), "{:?}", fib.dump());
        assert!(fib.lpm(&"/rfx/a/b/c".parse().unwrap()).is_none());
        // A component merely spelled `rfx` deeper down is an ordinary name.
        fib.add_nexthop(&name2("app", "rfx"), FaceId(1), 0);
        assert!(fib.get(&name2("app", "rfx")).is_some());
    }

    #[test]
    fn lpm_empty_returns_none() {
        let fib = Fib::new();
        assert!(fib.lpm(&name1("a")).is_none());
    }

    #[test]
    fn add_nexthop_and_lpm() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        let entry = fib.lpm(&name1("a")).unwrap();
        assert_eq!(entry.nexthops.len(), 1);
        assert_eq!(entry.nexthops[0].face_id, FaceId(1));
        assert_eq!(entry.nexthops[0].cost, 10);
    }

    #[test]
    fn lpm_returns_longest_prefix() {
        let fib = Fib::new();
        fib.add_nexthop(&Name::root(), FaceId(1), 10);
        fib.add_nexthop(&name1("a"), FaceId(2), 10);
        // "a/b" should match "a" (longer than root)
        let entry = fib.lpm(&name2("a", "b")).unwrap();
        assert_eq!(entry.nexthops[0].face_id, FaceId(2));
    }

    #[test]
    fn add_nexthop_updates_cost() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        fib.add_nexthop(&name1("a"), FaceId(1), 20);
        let entry = fib.lpm(&name1("a")).unwrap();
        assert_eq!(entry.nexthops.len(), 1);
        assert_eq!(entry.nexthops[0].cost, 20);
    }

    #[test]
    fn add_multiple_nexthops() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        fib.add_nexthop(&name1("a"), FaceId(2), 20);
        let entry = fib.lpm(&name1("a")).unwrap();
        assert_eq!(entry.nexthops.len(), 2);
    }

    #[test]
    fn remove_nexthop_removes_face() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        fib.add_nexthop(&name1("a"), FaceId(2), 20);
        fib.remove_nexthop(&name1("a"), FaceId(1));
        let entry = fib.lpm(&name1("a")).unwrap();
        assert_eq!(entry.nexthops.len(), 1);
        assert_eq!(entry.nexthops[0].face_id, FaceId(2));
    }

    #[test]
    fn remove_last_nexthop_deletes_entry() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        fib.remove_nexthop(&name1("a"), FaceId(1));
        assert!(fib.lpm(&name1("a")).is_none());
    }

    #[test]
    fn remove_nonexistent_is_noop() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        fib.remove_nexthop(&name1("a"), FaceId(99));
        let entry = fib.lpm(&name1("a")).unwrap();
        assert_eq!(entry.nexthops.len(), 1);
    }

    #[test]
    fn remove_face_cleans_all_prefixes() {
        let fib = Fib::new();
        fib.add_nexthop(&name1("a"), FaceId(1), 10);
        fib.add_nexthop(&name1("a"), FaceId(2), 20);
        fib.add_nexthop(&name1("b"), FaceId(1), 5);
        fib.add_nexthop(&name2("c", "d"), FaceId(1), 0);

        fib.remove_face(FaceId(1));

        // /a still has face 2
        let entry = fib.lpm(&name1("a")).unwrap();
        assert_eq!(entry.nexthops.len(), 1);
        assert_eq!(entry.nexthops[0].face_id, FaceId(2));
        // /b was the only nexthop for face 1 → entry removed
        assert!(fib.lpm(&name1("b")).is_none());
        // /c/d was the only nexthop for face 1 → entry removed
        assert!(fib.lpm(&name2("c", "d")).is_none());
    }

    #[test]
    fn nexthops_excluding_filters_in_face() {
        let entry = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(1),
                cost: 0,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 0,
            },
        ]);
        let filtered = entry.nexthops_excluding(FaceId(1));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].face_id, FaceId(2));
    }

    /// Every question of a consumer opens a face and closes it: whoever asks again on a change
    /// of the routes would hear of each and never stop.
    #[test]
    fn removing_what_is_not_there_is_no_change() {
        let fib = Fib::new();
        let (there, gone): (Name, Name) = ("/a".parse().unwrap(), "/b".parse().unwrap());
        fib.add_nexthop(&there, FaceId(1), 0);
        let mut changes = fib.changes();
        fib.remove_face(FaceId(2));
        fib.remove_nexthop(&there, FaceId(2));
        fib.remove_nexthop(&gone, FaceId(1));
        fib.remove_prefix(&gone);
        assert!(!changes.has_changed().unwrap());
        fib.remove_face(FaceId(1));
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        fib.add_nexthop(&there, FaceId(1), 0);
        changes.borrow_and_update();
        fib.remove_nexthop(&there, FaceId(1));
        assert!(changes.has_changed().unwrap() && fib.get(&there).is_none());
    }
}
