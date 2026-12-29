//! Which values the service fetched though nobody asked (`docs/specs/data-service.md`, H12): once
//! their collection is left they go, so that what a stolen device listed doesn't keep the disk
//! full. `/localhost/ndn-data/unasked/<collection>/<version>`: 1 from the fetch on until somebody
//! reads it, 0 once it was forgotten with its collection.

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{Forget, Store, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_policy::PolicyId;
use ndn_sync::DataStore;

use crate::store::record;

const FETCHED: &[u8] = &[1];
const FORGOTTEN: &[u8] = &[0];
/// So many are forgotten before others have their turn.
const BREATH: usize = 64;

#[derive(Clone)]
pub(crate) struct Unasked(pub(crate) Arc<dyn DataStore>);

fn under(p: &PolicyId) -> Name {
    record("unasked").append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

fn at(p: &PolicyId, v: &VersionName) -> Name {
    under(p).append_component(NameComponent::generic(v.name().encode_to_tlv()))
}

impl Unasked {
    pub(crate) fn fetches(&self, p: &PolicyId, v: &VersionName) {
        self.0.insert(at(p, v), Bytes::from_static(FETCHED));
    }

    /// Somebody read it: from now on it is theirs.
    pub(crate) fn read(&self, p: &PolicyId, v: &VersionName) {
        let at = at(p, v);
        if self.0.contains(&at) {
            self.0.remove(&at);
        }
    }

    /// Whether it was forgotten only because its collection was left.
    pub(crate) fn is_forgotten(&self, p: &PolicyId, v: &VersionName) -> bool {
        self.0.get(&at(p, v)).is_some_and(|w| w == FORGOTTEN)
    }

    /// Forget those of `p`, which was left. The versions stay, and what `person` wrote.
    pub(crate) async fn forget(&self, p: &PolicyId, person: &Name, store: &Store) {
        let all = self.0.scan_under(&under(p), 0);
        let fetched = all.into_iter().filter(|(_, how)| how == FETCHED);
        for (i, (at, _)) in fetched.enumerate() {
            let last = at.components().last();
            let name = last.and_then(|c| Name::decode_from_tlv(c.value.clone()).ok());
            let Some(v) = name.and_then(|name| VersionName::parse(name).ok()) else {
                continue;
            };
            if v.writer() == *person {
                continue;
            }
            match store.forget(v.name(), Forget::Value) {
                Ok(()) => self.0.insert(at, Bytes::from_static(FORGOTTEN)),
                Err(e) => tracing::warn!(version = %v.name(), why = %e.why, "it stays here"),
            }
            if i % BREATH == BREATH - 1 {
                tokio::task::yield_now().await;
            }
        }
    }
}
