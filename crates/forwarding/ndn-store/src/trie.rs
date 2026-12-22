use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use ndn_packet::{Name, NameComponent};

/// Concurrent name trie mapping name prefixes to values. Per-node `RwLock`
/// lets readers descend without holding parent locks. Used by the
/// `StrategyTable` and the reflexive table.
///
/// Writers also hold one lock at a time, so a removal can prune a node that
/// an insert has already stepped into. A pruned node is marked `detached`
/// under its own write lock while its parent's is held, and a writer that
/// finds its node detached starts its descent over: no write ever lands in
/// a node that is no longer reachable. Readers ignore the mark; a pruned
/// node is empty, so a reader that reaches one simply finds nothing.
pub struct NameTrie<V: Clone + Send + Sync + 'static> {
    root: Link<V>,
}

type Link<V> = Arc<RwLock<TrieNode<V>>>;

struct TrieNode<V> {
    entry: Option<V>,
    children: HashMap<NameComponent, Link<V>>,
    /// Pruned from its parent; never written again.
    detached: bool,
}

impl<V> TrieNode<V> {
    fn new() -> Self {
        Self {
            entry: None,
            children: HashMap::new(),
            detached: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.entry.is_none() && self.children.is_empty()
    }
}

impl<V: Clone + Send + Sync + 'static> NameTrie<V> {
    pub fn new() -> Self {
        Self {
            root: Arc::new(RwLock::new(TrieNode::new())),
        }
    }

    pub fn lpm(&self, name: &Name) -> Option<V> {
        let root = self.root.read().unwrap();
        let mut best = root.entry.clone();
        let mut current: Arc<RwLock<TrieNode<V>>> = Arc::clone(&self.root);
        drop(root);

        for component in name.components() {
            let child_arc = {
                let node = current.read().unwrap();
                node.children.get(component).map(Arc::clone)
            };
            match child_arc {
                None => break,
                Some(child) => {
                    let node = child.read().unwrap();
                    if node.entry.is_some() {
                        best = node.entry.clone();
                    }
                    drop(node);
                    current = child;
                }
            }
        }
        best
    }

    pub fn get(&self, name: &Name) -> Option<V> {
        let mut current = Arc::clone(&self.root);
        for component in name.components() {
            let child = {
                let node = current.read().unwrap();
                node.children.get(component).map(Arc::clone)
            };
            match child {
                None => return None,
                Some(c) => current = c,
            }
        }
        let node = current.read().unwrap();
        node.entry.clone()
    }

    pub fn insert(&self, name: &Name, value: V) {
        self.update(name, |entry| *entry = Some(value));
    }

    /// Atomic read-modify-write at the leaf, holding the leaf's write lock
    /// across `f`. `f` receives `&mut Option<V>`: `Some` for an existing
    /// entry, `None` for a vacant leaf; mutating to `None` clears the entry
    /// (and a leaf left empty is pruned, so a refused write leaks no node).
    pub fn update<R>(&self, name: &Name, f: impl FnOnce(&mut Option<V>) -> R) -> R {
        'descent: loop {
            let mut path: Vec<(Link<V>, NameComponent)> =
                Vec::with_capacity(name.components().len());
            let mut current = Arc::clone(&self.root);
            for component in name.components() {
                let child = {
                    let mut node = current.write().unwrap();
                    if node.detached {
                        continue 'descent;
                    }
                    node.children
                        .entry(component.clone())
                        .or_insert_with(|| Arc::new(RwLock::new(TrieNode::new())))
                        .clone()
                };
                #[cfg(test)]
                step_hook::fire();
                path.push((current, component.clone()));
                current = child;
            }
            let (result, emptied) = {
                let mut node = current.write().unwrap();
                if node.detached {
                    continue 'descent;
                }
                let result = f(&mut node.entry);
                (result, node.is_empty())
            };
            if emptied {
                prune(path);
            }
            return result;
        }
    }

    pub fn remove(&self, name: &Name) {
        self.remove_if(name, |_| true);
    }

    /// Remove the value at `name` only if `doomed(&value)` holds, checked
    /// under the leaf's write lock, and return it. A value replaced since the
    /// caller looked is left alone (`None`).
    pub fn remove_if(&self, name: &Name, doomed: impl FnOnce(&V) -> bool) -> Option<V> {
        // Remember the path so empty nodes can be pruned on the way back up.
        //
        // This used to clear `entry` and stop, leaving the node itself in its
        // parent's `children` map forever. Every name ever inserted then
        // leaked its whole chain of nodes, even after the value was removed --
        // and for the Content Store's prefix index that is one chain per
        // unique Data name. A live video stream mints a fresh name per chunk,
        // so on a 3-airframe fleet the forwarder grew ~1-1.5 GB/day and hit
        // hard memory exhaustion in about three days (2.9 GB RSS on a 3.7 GB
        // node with no swap), while the CS itself sat correctly at its 64 MB
        // cap -- the entry count plateaued and RSS kept climbing to 45x it.
        let mut path: Vec<(Link<V>, NameComponent)> = Vec::with_capacity(name.components().len());
        let mut current = Arc::clone(&self.root);
        for component in name.components() {
            let child = {
                let node = current.read().unwrap();
                node.children.get(component).map(Arc::clone)
            };
            match child {
                None => return None,
                Some(c) => {
                    path.push((current, component.clone()));
                    current = c;
                }
            }
        }
        let (taken, emptied) = {
            let mut node = current.write().unwrap();
            // A detached node is empty, so it is never `doomed` here.
            if !node.entry.as_ref().is_some_and(doomed) {
                return None;
            }
            let taken = node.entry.take();
            (taken, node.is_empty())
        };
        if emptied {
            prune(path);
        }
        taken
    }

    /// Total nodes currently allocated, excluding the root.
    ///
    /// Exists so the "remove leaves the node behind" regression is observable:
    /// entry counts alone cannot see it, which is why it grew unbounded in the
    /// field for days while every other table looked correct.
    pub fn node_count(&self) -> usize {
        fn count<V>(node: &Arc<RwLock<TrieNode<V>>>) -> usize {
            let n = node.read().unwrap();
            n.children.values().map(|c| 1 + count(c)).sum()
        }
        count(&self.root)
    }

    pub fn dump(&self) -> Vec<(Name, V)> {
        let mut out = Vec::new();
        dump_subtree(&self.root, &mut Vec::new(), &mut out);
        out
    }
}

impl<V: Clone + Send + Sync + 'static> Default for NameTrie<V> {
    fn default() -> Self {
        Self::new()
    }
}

/// Walk back up `path` (each parent with the component leading down)
/// dropping nodes that hold neither a value nor any children, stopping at the
/// first one still needed. Each node is checked and marked `detached` under
/// its own write lock while its parent's is held, so a writer that stepped
/// into it before the prune sees the mark and starts over. Locks go
/// parent-then-child, the order every descent uses, and no descent holds two
/// at once, so this cannot deadlock.
fn prune<V>(path: Vec<(Link<V>, NameComponent)>) {
    for (parent, component) in path.into_iter().rev() {
        let mut parent_node = parent.write().unwrap();
        let Some(child) = parent_node.children.get(&component) else {
            break;
        };
        {
            let mut child_node = child.write().unwrap();
            if !child_node.is_empty() {
                break;
            }
            child_node.detached = true;
        }
        parent_node.children.remove(&component);
    }
}

fn dump_subtree<V: Clone + Send + Sync + 'static>(
    node: &Arc<RwLock<TrieNode<V>>>,
    path: &mut Vec<NameComponent>,
    out: &mut Vec<(Name, V)>,
) {
    let guard = node.read().unwrap();
    if let Some(v) = &guard.entry {
        out.push((Name::from_components(path.iter().cloned()), v.clone()));
    }
    let children: Vec<(NameComponent, Arc<RwLock<TrieNode<V>>>)> = guard
        .children
        .iter()
        .map(|(k, v)| (k.clone(), Arc::clone(v)))
        .collect();
    drop(guard);
    for (comp, child) in children {
        path.push(comp);
        dump_subtree(&child, path, out);
        path.pop();
    }
}

/// Test-only seam: runs once on the inserting thread between releasing a
/// node's lock and taking its child's, the window a concurrent prune hits.
#[cfg(test)]
mod step_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    pub(super) fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn fire() {
        if let Some(f) = HOOK.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::{Name, NameComponent};

    /// An insert that has stepped into a node which a concurrent removal
    /// then prunes must not write into the detached node: the entry would
    /// be unreachable, i.e. lost.
    #[test]
    fn an_insert_never_lands_in_a_node_pruned_under_it() {
        let trie: Arc<NameTrie<u32>> = Arc::new(NameTrie::new());
        let ab = name(&["a", "b"]);
        let abc = name(&["a", "b", "c"]);
        trie.insert(&ab, 1);
        // The insert of /a/b/c has just let go of the root; before it locks
        // /a, the removal of /a/b prunes /a/b and /a, now empty.
        let remover = Arc::clone(&trie);
        let doomed = ab.clone();
        step_hook::set(move || remover.remove(&doomed));
        trie.insert(&abc, 2);
        assert_eq!(trie.get(&abc), Some(2), "the inserted entry was lost");
        assert_eq!(trie.lpm(&name(&["a", "b", "c", "d"])), Some(2));

        // Same for `update`.
        let remover = Arc::clone(&trie);
        let doomed = abc.clone();
        let abd = name(&["a", "b", "d"]);
        step_hook::set(move || remover.remove(&doomed));
        trie.update(&abd, |e| *e = Some(3));
        assert_eq!(trie.get(&abd), Some(3), "the updated entry was lost");
    }

    #[test]
    fn remove_prunes_empty_nodes_instead_of_leaking_them() {
        // The field failure this guards: `remove` cleared the value but left
        // the node in its parent's children map, so every unique name ever
        // inserted leaked its whole chain. The Content Store's prefix index
        // sees one unique name per video chunk, so the forwarder grew
        // ~1-1.5 GB/day and exhausted a 3.7 GB node in ~3 days while the CS
        // entry count sat correctly at its cap.
        let trie: NameTrie<u32> = NameTrie::new();
        assert_eq!(trie.node_count(), 0);

        // Churn distinct names the way a live stream mints cursors.
        for i in 0..500u32 {
            let n = name(&["muas", "v2", "iuas-01", "video", &i.to_string()]);
            trie.insert(&n, i);
            trie.remove(&n);
        }
        // Every one was removed, so nothing may remain allocated.
        assert_eq!(
            trie.node_count(),
            0,
            "removed names left trie nodes behind — this is the unbounded leak"
        );
    }

    #[test]
    fn remove_keeps_nodes_that_are_still_needed() {
        let trie: NameTrie<u32> = NameTrie::new();
        let parent = name(&["a", "b"]);
        let child = name(&["a", "b", "c"]);
        trie.insert(&parent, 1);
        trie.insert(&child, 2);

        // Removing the child must not disturb the parent's entry.
        trie.remove(&child);
        assert_eq!(trie.get(&parent), Some(1));
        assert_eq!(trie.get(&child), None);

        // Removing a prefix that still has descendants must keep the path.
        trie.insert(&child, 3);
        trie.remove(&parent);
        assert_eq!(trie.get(&child), Some(3));
        assert_eq!(trie.get(&parent), None);

        trie.remove(&child);
        assert_eq!(trie.node_count(), 0);
    }

    fn name(components: &[&str]) -> Name {
        Name::from_components(
            components
                .iter()
                .map(|s| NameComponent::generic(Bytes::copy_from_slice(s.as_bytes()))),
        )
    }

    #[test]
    fn lpm_empty_trie_returns_none() {
        let trie: NameTrie<u32> = NameTrie::new();
        assert!(trie.lpm(&name(&["a", "b"])).is_none());
    }

    #[test]
    fn lpm_exact_match() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a", "b"]), 42);
        assert_eq!(trie.lpm(&name(&["a", "b"])), Some(42));
    }

    #[test]
    fn lpm_prefix_wins() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a"]), 1);
        trie.insert(&name(&["a", "b"]), 2);
        // Query /a/b/c — most specific match is /a/b.
        assert_eq!(trie.lpm(&name(&["a", "b", "c"])), Some(2));
    }

    #[test]
    fn lpm_shorter_prefix_fallback() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a"]), 1);
        // /a/b is not in the trie; fallback to /a.
        assert_eq!(trie.lpm(&name(&["a", "b"])), Some(1));
    }

    #[test]
    fn lpm_root_matches_everything() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&Name::root(), 99);
        assert_eq!(trie.lpm(&name(&["x", "y", "z"])), Some(99));
    }

    #[test]
    fn get_returns_none_for_missing_prefix() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a", "b"]), 5);
        assert!(trie.get(&name(&["a"])).is_none());
        assert!(trie.get(&name(&["a", "b", "c"])).is_none());
    }

    #[test]
    fn get_returns_exact_entry() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a", "b"]), 7);
        assert_eq!(trie.get(&name(&["a", "b"])), Some(7));
    }

    #[test]
    fn insert_replaces_value() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a"]), 1);
        trie.insert(&name(&["a"]), 2);
        assert_eq!(trie.get(&name(&["a"])), Some(2));
    }

    #[test]
    fn remove_clears_entry() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.insert(&name(&["a", "b"]), 10);
        trie.remove(&name(&["a", "b"]));
        assert!(trie.get(&name(&["a", "b"])).is_none());
    }

    #[test]
    fn remove_nonexistent_is_noop() {
        let trie: NameTrie<u32> = NameTrie::new();
        trie.remove(&name(&["x"])); // should not panic
    }
}
