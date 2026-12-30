//! Keeping and serving the list of what a person's removed devices signed
//! before they were lost.
//!
//! A trust context may name such a list ([`ndn_security::stood`]): packets
//! under `<ns>/32=trust-context/32=stood`, each trusted by the digest that
//! names it. A person's own devices, those that sign in the namespace, keep
//! the whole list beside the cut manifests of its versions, serve it, and
//! have it at hand for what they judge; anybody else fetches the few packets
//! a verdict needs, as they fetch a certificate.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::EngineAppExt;
use ndn_engine::ForwarderEngine;
use ndn_packet::{Data, Name};
use ndn_security::stood::{PACKETS_MAX, StoodLists, is_stood_part};
use tokio_util::sync::CancellationToken;

use crate::ContextStore;
use crate::publish::PublishedContexts;

/// How many times what is missing is asked for before the device leaves it to
/// the next version, or the next start.
const ATTEMPTS: u32 = 5;
/// The wait before the first retry, doubled each time.
const FIRST_RETRY: Duration = Duration::from_secs(2);

/// Keep the list `root` names whole, in the background, when this device
/// signs in `namespace`. What is stored of it is at hand at once.
pub(crate) fn keep(
    engine: &ForwarderEngine,
    store: &Arc<dyn ContextStore>,
    publisher: Option<&PublishedContexts>,
    namespace: &Name,
    root: Option<&Name>,
) {
    let unfinished = match root {
        Some(_) => None,
        None => store.unfinished_list(namespace),
    };
    let Some(root) = root.or(unfinished.as_ref()) else {
        return;
    };
    let own = (engine.security()).is_some_and(|m| m.signing_identity_for(namespace).is_ok());
    if !own {
        return;
    }
    let held = match engine.validator() {
        Some(validator) => validator.cert_cache_arc(),
        None => Arc::new(ndn_security::CertCache::new()),
    };
    if take_stored(store.as_ref(), held.stood(), publisher, namespace, root) {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let (engine, store, publisher) = (engine.clone(), Arc::clone(store), publisher.cloned());
    let (namespace, root) = (namespace.clone(), root.clone());
    runtime.spawn(async move {
        let mut wait = FIRST_RETRY;
        for attempt in 1..=ATTEMPTS {
            let publisher = publisher.as_ref();
            let Err(why) = fetch(
                &engine,
                store.as_ref(),
                publisher,
                held.stood(),
                &namespace,
                &root,
            )
            .await
            else {
                return;
            };
            tracing::warn!(
                target: "security",
                namespace = %namespace,
                attempt,
                error = %why,
                "the list of what removed devices made before isn't whole here yet; what is \
                 missing is fetched when it is needed"
            );
            if matches!(why, NotWhole::TooLong) {
                return;
            }
            tokio::time::sleep(wait).await;
            wait *= 2;
        }
    });
}

/// Take what `store` has of the list into `held`, and serve it: the device
/// that made the list stored it before it signed the version. Whether that is
/// all of it.
fn take_stored(
    store: &dyn ContextStore,
    held: &StoodLists,
    publisher: Option<&PublishedContexts>,
    namespace: &Name,
    root: &Name,
) -> bool {
    let stored = store.stored_cut_manifests(namespace).unwrap_or_else(|e| {
        tracing::warn!(
            target: "security",
            namespace = %namespace,
            error = %e,
            "cannot read the stored list packets"
        );
        Vec::new()
    });
    let stored: HashMap<Name, Data> = (stored.into_iter())
        .filter_map(|wire| Data::decode(wire).ok())
        .map(|data| (full_name(&data), data))
        .filter(|(name, _)| is_stood_part(name))
        .collect();
    if let Some(publisher) = publisher {
        let wires: Vec<Bytes> = stored.values().map(|d| d.raw().clone()).collect();
        publisher.publish_cut_manifests(namespace, &wires);
    }
    let again = |name: &Name| Data::decode(stored.get(name)?.raw().clone()).ok();
    held.take(namespace, root, again).is_empty()
}

fn full_name(data: &Data) -> Name {
    let name = data.name.as_ref().clone();
    name.append_implicit_digest(data.implicit_digest())
}

/// Why a list isn't whole here.
enum NotWhole {
    Missing(Name),
    TooLong,
}

impl std::fmt::Display for NotWhole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(name) => write!(f, "{name} is not to be had"),
            Self::TooLong => write!(
                f,
                "it has more than {PACKETS_MAX} packets, more than any list may have; no more is \
                 kept"
            ),
        }
    }
}

/// Fetch what is missing of the list, level by level, from the nodes that
/// serve the namespace (not from this device's own publisher), store it and
/// serve it. An error names one packet that was not to be had.
async fn fetch(
    engine: &ForwarderEngine,
    store: &dyn ContextStore,
    publisher: Option<&PublishedContexts>,
    held: &StoodLists,
    namespace: &Name,
    root: &Name,
) -> Result<(), NotWhole> {
    let cancel = CancellationToken::new();
    let _face = cancel.clone().drop_guard();
    let mut consumer = engine.consumer_past(publisher.map(|p| p.face()), cancel);
    let mut asked: HashSet<Name> = HashSet::new();
    loop {
        let mut missing = held.missing(namespace, root);
        missing.retain(|name| asked.insert(name.clone()));
        if asked.len() > PACKETS_MAX {
            return Err(NotWhole::TooLong);
        }
        if missing.is_empty() {
            return match held.missing(namespace, root).first() {
                None => Ok(()),
                Some(name) => Err(NotWhole::Missing(name.clone())),
            };
        }
        let mut brought: Vec<Bytes> = Vec::with_capacity(missing.len());
        for name in missing {
            let data = match consumer.fetch(name.clone()).await {
                Ok(data) => data,
                Err(e) => {
                    tracing::debug!(target: "security", packet = %name, error = %e, "list packet not had");
                    continue;
                }
            };
            if full_name(&data) != name || held.insert(&data).is_err() {
                continue;
            }
            let wire = data.raw().clone();
            if let Err(e) = store.persist_cut_manifest(namespace, &wire) {
                tracing::warn!(
                    target: "security",
                    packet = %name,
                    error = %e,
                    "list packet served but not stored"
                );
            }
            brought.push(wire);
        }
        if let Some(publisher) = publisher {
            publisher.publish_cut_manifests(namespace, &brought);
        }
    }
}

#[cfg(test)]
mod tests {
    use ndn_security::stood::{self, Listing};
    use ndn_security::{Keyring, SecurityManager};
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::host::PibContextStore;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    async fn engine(mgr: Arc<SecurityManager>) -> (ForwarderEngine, ndn_engine::ShutdownHandle) {
        ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
            .security(mgr)
            .build()
            .await
            .unwrap()
    }

    /// A device that signs in the namespace keeps the whole list, stored and
    /// at hand, and has it at hand from its store after a restart; one that
    /// only follows it asks for nothing.
    #[tokio::test]
    async fn ones_own_device_keeps_the_whole_list_and_nobody_else() {
        let ns = n("/a");
        let own = Arc::new(SecurityManager::new());
        let root = ndn_cert::init_namespace(&SecurityManager::new(), &ns).unwrap();
        let key = n("/a/member/desk/KEY/k");
        let signer = ndn_security::Ed25519Signer::from_seed(&[3; 32], key.clone());
        own.register_identity_signer(key, Arc::new(signer));
        let listing = Listing {
            key: n("/a/member/phone/KEY/k"),
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
            public_key: Bytes::from_static(&[7; 32]),
            lost_at: 1,
            digests: (0..1000u32)
                .map(|i| ndn_security::public_key_digest(&i.to_be_bytes()))
                .collect(),
        };
        let list = stood::build(&ns, 2, vec![listing], vec![], &stood::Fill::new([1; 32])).unwrap();

        // Who serves it: a device that has it stored.
        let dir = tempfile::tempdir().unwrap();
        ndn_cert::persist_context(dir.path(), &root.context, &root.context_data).unwrap();
        let serving = PibContextStore::new(dir.path());
        for wire in &list.packets {
            serving.persist_cut_manifest(&ns, wire).unwrap();
        }
        let tasks = TaskTracker::new();
        let cancel = CancellationToken::new();
        let (face, publisher) =
            crate::publish::prepare(&serving, ndn_transport::FaceId(0xFFFF_0005));
        let (server, server_down) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .face(face)
                .build()
                .await
                .unwrap();
        publisher.spawn(&server, cancel.clone(), &tasks);

        for (mgr, keeps) in [(own, true), (Arc::new(SecurityManager::new()), false)] {
            let keyring: &Arc<Keyring> = mgr.keyring();
            if keyring.held_for(&ns).is_none() {
                let ctx = ndn_security::SignedTrustContext::decode_content(
                    root.context_data.content().unwrap(),
                    1,
                );
                keyring.adopt(Arc::new(ctx.unwrap())).unwrap();
            }
            let (engine, down) = engine(Arc::clone(&mgr)).await;
            let up = engine.faces().alloc_id();
            let (face, near) = ndn_face::local::InProcFace::new(up, 64);
            engine.add_face(face, cancel.clone());
            engine.fib().add_nexthop(&ns, up, 0);
            let there = server.faces().alloc_id();
            let (face, far) = ndn_face::local::InProcFace::new(there, 64);
            server.add_face(face, cancel.clone());
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(pkt) = near.recv() => { let _ = far.send(pkt).await; }
                        Some(pkt) = far.recv() => { let _ = near.send(pkt).await; }
                        else => return,
                    }
                }
            });

            let dir = tempfile::tempdir().unwrap();
            let store: Arc<dyn ContextStore> = Arc::new(PibContextStore::new(dir.path()));
            keep(&engine, &store, None, &ns, Some(&list.root));
            let stored = || store.stored_cut_manifests(&ns).unwrap().len();
            for _ in 0..200 {
                if stored() == list.packets.len() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(stored(), if keeps { list.packets.len() } else { 0 });
            if keeps {
                let again = StoodLists::default();
                assert!(take_stored(store.as_ref(), &again, None, &ns, &list.root));
                assert!(again.missing(&ns, &list.root).is_empty());
            }
            down.shutdown().await;
        }
        cancel.cancel();
        server_down.shutdown().await;
    }
}
