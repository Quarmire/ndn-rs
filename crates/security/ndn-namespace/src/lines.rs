//! What this device does where a namespace it follows changes its roots
//! (`docs/specs/trust-context.md` §5.2): before a recovery is taken from a link
//! it asks the others linked for the namespace, and it tells the person once of a
//! newer line that it can't follow.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use ndn_cert::report::TrustEvent;
use ndn_engine::ForwarderEngine;
use ndn_packet::{Data, Name};
use ndn_security::{LineWatch, SignedTrustContext};
use ndn_transport::FaceId;
use tokio::sync::broadcast;

use crate::ContextStore;
use crate::refresh::{LINKS_ASKED, links_to};

/// How long the others have to say what they have, all together.
const OTHERS_WAIT: Duration = Duration::from_secs(5);

pub(crate) struct Lines {
    engine: ForwarderEngine,
    /// This device's own publisher: what it has is no news.
    own: Option<FaceId>,
    store: Arc<dyn ContextStore>,
    events: broadcast::Sender<TrustEvent>,
    /// The namespaces told of.
    told: parking_lot::Mutex<HashSet<Name>>,
}

impl Lines {
    pub(crate) fn new(
        engine: ForwarderEngine,
        own: Option<FaceId>,
        store: Arc<dyn ContextStore>,
        events: broadcast::Sender<TrustEvent>,
    ) -> Self {
        Self {
            engine,
            own,
            store,
            events,
            told: Default::default(),
        }
    }

    /// Tell of another line of `namespace`, once while somebody listens.
    pub(crate) fn tell(&self, namespace: &Name, held: u64, offered: Option<u64>) {
        let mut told = self.told.lock();
        if told.contains(namespace) {
            return;
        }
        let event = TrustEvent::OtherLine {
            namespace: namespace.to_string(),
            held,
            offered: offered.unwrap_or_default(),
        };
        if self.events.send(event).is_ok() {
            told.insert(namespace.clone());
        }
    }

    /// Whoever is taken in by that name next is told of anew.
    pub(crate) fn forgotten(&self, namespace: &Name) {
        self.told.lock().remove(namespace);
    }

    /// Whether a version of `namespace` kept here lists the anchor that signed
    /// `offered`: else any stranger could have made it.
    fn signed_by_one_known(&self, namespace: &Name, offered: &Data) -> bool {
        let Ok((_, signer)) = ndn_cert::open_signed_context(offered) else {
            return false;
        };
        let kept = self.store.stored_versions(namespace).unwrap_or_default();
        (kept.iter().filter_map(|stored| stored.read.as_ref().ok())).any(|(ctx, _)| {
            (ctx.anchors().iter()).any(|a| a.value().public_key == signer.public_key)
        })
    }
}

impl LineWatch for Lines {
    fn known_to_others<'a>(
        &'a self,
        held: &'a Arc<SignedTrustContext>,
    ) -> BoxFuture<'a, Vec<Arc<SignedTrustContext>>> {
        Box::pin(async move {
            let namespace = held.namespace();
            let mut links = links_to(&self.engine, self.own, namespace);
            links.truncate(LINKS_ASKED);
            let until = tokio::time::Instant::now() + OTHERS_WAIT;
            let mut known = Vec::with_capacity(links.len());
            // One after the other, since two questions for one name would share an
            // answer. One that says nothing takes its share of the time, not the rest's.
            for (at, (link, _)) in links.iter().enumerate() {
                let left = until.saturating_duration_since(tokio::time::Instant::now());
                let share = left / (links.len() - at) as u32;
                let last =
                    ndn_identity::last_of_these_roots(&self.engine, self.own, *link, held, share);
                known.extend(last.await);
            }
            known
        })
    }

    fn did_not_follow(
        &self,
        held: &Arc<SignedTrustContext>,
        offered: Option<&Data>,
        another_line: bool,
    ) {
        let namespace = held.namespace();
        if self.told.lock().contains(namespace) {
            return;
        }
        if another_line || offered.is_some_and(|d| self.signed_by_one_known(namespace, d)) {
            let version = offered.and_then(|d| d.name.components().last()?.as_version());
            self.tell(namespace, held.version(), version);
        }
    }
}
