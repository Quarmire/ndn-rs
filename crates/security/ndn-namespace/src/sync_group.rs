//! Each held namespace's sync group on this device's forwarder:
//! `<ns>/32=sync` ([`ndn_security::sync_group`]), where the namespace's
//! devices say what they wrote (`docs/specs/heap.md` §2.5). Not the
//! trust-context group of [`crate::sync`].
//!
//! A forwarder holding a namespace's trust context runs the namespace's
//! group with the multicast strategy ([`carry`]), so a Sync Interest goes
//! to every face the group is routed to, never back where it came from: the
//! device's own member (its data layer registers the group for its sync
//! face) and each link that carries the namespace (the link library routes
//! the group over a link while it is up and admitted in the namespace, as it
//! routes the linked device's name). [`Participant::new`](crate::Participant::new)
//! carries the group of every namespace the keyring holds then and of each
//! one it adopts later, until the namespace is forgotten
//! ([`crate::keep::forget`]): then the group takes the strategy of the
//! prefixes above it again, unless the namespace is in transit here.
//!
//! A relay carries the group of a namespace it serves without holding it
//! while the namespace is in transit there (the link library's host calls
//! [`carry`] when the first served device of it links and [`release`] when
//! the last one leaves), so the namespace's devices linked to it reach each
//! other in their group.

use std::collections::HashSet;
use std::sync::Arc;

use ndn_engine::ForwarderEngine;
use ndn_packet::Name;
use ndn_security::{Keyring, sync_group};
use ndn_store::StrategyTable;
use ndn_strategy::{ErasedStrategy, MulticastStrategy};

/// Run `namespace`'s sync group with the multicast strategy on `engine`.
pub fn carry(engine: &ForwarderEngine, namespace: &Name) {
    install(&engine.strategy_table(), namespace);
}

/// Undo [`carry`]: `namespace`'s sync group takes the strategy of the
/// prefixes above it again — unless `engine` holds the namespace's trust
/// context, whose group keeps the multicast strategy `carry_held` gave it.
pub fn release(engine: &ForwarderEngine, namespace: &Name) {
    if engine
        .keyring()
        .is_some_and(|k| k.version_of(namespace).is_some())
    {
        return;
    }
    engine.strategy_table().remove(&sync_group(namespace));
    tracing::debug!(
        target: "security",
        %namespace,
        group = %sync_group(namespace),
        "the namespace's sync group no longer runs with the multicast strategy"
    );
}

fn install(strategies: &StrategyTable<dyn ErasedStrategy>, namespace: &Name) {
    strategies.insert(
        &sync_group(namespace),
        Arc::new(MulticastStrategy::new()) as Arc<dyn ErasedStrategy>,
    );
    tracing::debug!(
        target: "security",
        %namespace,
        group = %sync_group(namespace),
        "the namespace's sync group runs with the multicast strategy"
    );
}

/// The namespaces whose group [`carry_held`] carries: each once, from when
/// it is first held until it is forgotten ([`forgotten`]).
pub(crate) type Carried = Arc<parking_lot::Mutex<HashSet<Name>>>;

/// Carry the group of every namespace `keyring` holds, now and as it adopts
/// new ones: each once, when first held (a newer version of a held
/// namespace leaves its strategy as it is).
pub(crate) fn carry_held(engine: &ForwarderEngine, keyring: &Keyring) -> Carried {
    let strategies = engine.strategy_table();
    let carried = Carried::default();
    let first = {
        let strategies = Arc::clone(&strategies);
        let carried = Arc::clone(&carried);
        move |namespace: &Name| {
            if carried.lock().insert(namespace.clone()) {
                install(&strategies, namespace);
            }
        }
    };
    // Listening first: a namespace adopted while the held ones are walked
    // is carried either way, and only once.
    let adopted = first.clone();
    keyring.on_adoption(move |ctx| adopted(ctx.namespace()));
    for ctx in keyring.contexts() {
        first(ctx.namespace());
    }
    carried
}

/// `namespace` was forgotten ([`crate::keep::forget`]): its group is
/// carried again once it is held again, and takes the strategy of the
/// prefixes above it now — unless the keyring holds the namespace again
/// already (adopted meanwhile: carried as it is), or the namespace is in
/// transit here, whose last transit releases it ([`release`]).
pub(crate) fn forgotten(
    engine: &ForwarderEngine,
    keyring: &Keyring,
    carried: &Carried,
    namespace: &Name,
) {
    let mut carried = carried.lock();
    if keyring.version_of(namespace).is_some() {
        return;
    }
    carried.remove(namespace);
    engine.transit().unless_in_transit(namespace, || {
        engine.strategy_table().remove(&sync_group(namespace));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_engine::{EngineBuilder, EngineConfig};
    use ndn_security::SignedTrustContext;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn strategy_at(engine: &ForwarderEngine, name: &Name) -> Option<Name> {
        engine
            .strategy_table()
            .dump()
            .into_iter()
            .find(|(prefix, _)| prefix == name)
            .map(|(_, s)| s.name().clone())
    }

    /// A namespace held at start and one adopted later both have their
    /// group run with multicast; nothing else gets a strategy.
    #[tokio::test]
    async fn held_and_adopted_namespaces_run_their_group_with_multicast() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .build()
            .await
            .unwrap();
        let keyring = Keyring::new();
        keyring
            .adopt(Arc::new(SignedTrustContext::hierarchical(n("/alice"))))
            .unwrap();
        let before = engine.strategy_table().dump().len();

        carry_held(&engine, &keyring);
        let multicast = MulticastStrategy::strategy_name();
        assert_eq!(
            strategy_at(&engine, &n("/alice/32=sync")),
            Some(multicast.clone())
        );
        assert_eq!(strategy_at(&engine, &n("/home/bob/32=sync")), None);

        keyring
            .adopt(Arc::new(SignedTrustContext::hierarchical(n("/home/bob"))))
            .unwrap();
        assert_eq!(
            strategy_at(&engine, &n("/home/bob/32=sync")),
            Some(multicast)
        );
        assert_eq!(engine.strategy_table().dump().len(), before + 2);
        shutdown.shutdown().await;
    }

    /// A namespace carried without being held is released back to the
    /// strategies above it; a held one keeps its multicast.
    #[tokio::test]
    async fn release_drops_the_strategy_of_a_namespace_not_held_only() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security(Arc::new(ndn_security::SecurityManager::new()))
            .build()
            .await
            .unwrap();
        let keyring = engine.keyring().expect("the engine validates");
        keyring
            .adopt(Arc::new(SignedTrustContext::hierarchical(n("/alice"))))
            .unwrap();
        let multicast = MulticastStrategy::strategy_name();
        for ns in ["/alice", "/visitor"] {
            carry(&engine, &n(ns));
            assert_eq!(
                strategy_at(&engine, &sync_group(&n(ns))),
                Some(multicast.clone())
            );
            release(&engine, &n(ns));
        }
        assert_eq!(strategy_at(&engine, &n("/alice/32=sync")), Some(multicast));
        assert_eq!(strategy_at(&engine, &n("/visitor/32=sync")), None);
        shutdown.shutdown().await;
    }
}
