//! The encryption key of this person's that the lists made for a revoked one may be given to
//! (`docs/specs/data-service.md`, §7c). Whoever can sign the person's trust context can list a key of
//! theirs in it, or certify one under the name of hers, so what the context lists is not enough:
//! the key itself has to come of something the person did on this device. That is a removal or a
//! recovery, kept in `own-key` with what it came of, or a pairing by a code, which the agent keeps.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::fields::{FieldError, Fields, write_name};
use ndn_security::{KeyRole, PersonEncKey};
use ndn_tlv::TlvWriter;
use parking_lot::Mutex;

use crate::index::is_index;
use crate::recovering::is_noted;
use crate::service::Parts;
use crate::store::record;

const KEY: u64 = 0x81;
const AFTER: u64 = 0x83;

/// The X25519 public key, and the device key whose revocation it came with.
struct OwnKey {
    key: [u8; 32],
    after: Name,
}

impl OwnKey {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_tlv(KEY, &self.key);
        write_name(&mut w, AFTER, &self.after);
        w.finish()
    }

    fn decode(kept: Bytes) -> Result<OwnKey, FieldError> {
        let mut f = Fields::read(kept)?;
        let (key, after) = (f.array(KEY)?, f.name(AFTER)?);
        f.end(KEY..=AFTER)?;
        Ok(OwnKey { key, after })
    }
}

/// The keys there are, and what is known of the things that don't open.
#[derive(Default)]
pub(crate) struct OwnKeys {
    /// The one of the last pairing by a code.
    accepted: Mutex<Option<[u8; 32]>>,
    shut: Mutex<Shut>,
}

#[derive(Default)]
struct Shut {
    /// Something didn't open at the last round.
    seen: bool,
    told: bool,
}

impl Parts {
    /// The key that is kept. A damaged note is none: it only gives.
    fn own_key(&self) -> Option<OwnKey> {
        let kept = OwnKey::decode(self.ds.get(&record("own-key"))?);
        kept.map_err(|e| tracing::warn!(%e, "a damaged note of the own key is passed over"))
            .ok()
    }

    /// What is kept here and by the agent counts from now on.
    pub(crate) async fn takes_own_key(&self) {
        match self.agent.accepted_key().await {
            Ok(key) => *self.own_keys.accepted.lock() = key,
            Err(e) => {
                tracing::warn!(why = %e.why, "whether this device was paired again is not known");
            }
        }
        self.gives_older();
    }

    fn gives_older(&self) {
        let own = self.own_key().map(|own| own.key);
        let accepted = *self.own_keys.accepted.lock();
        self.access
            .gives_older_to(own.into_iter().chain(accepted).collect());
    }

    /// Tell what doesn't open here for want of an older key, once it didn't at two rounds, as the
    /// key packets may be on their way; and no more once it opens. `round`: this is one. Not while
    /// a recovery begun here is looked at, which tells more.
    pub(crate) async fn tell_shut(&self, round: bool) {
        if (!round && !self.own_keys.shut.lock().told) || is_noted(&self.ds) {
            return;
        }
        let mut shut = BTreeMap::new();
        for p in self.own().iter().filter(|p| !is_index(p)) {
            let things = self.access.shut(p).await.unwrap_or(0);
            if things > 0 {
                shut.insert(p.prefix(), things);
            }
        }
        let now = Shut {
            seen: !shut.is_empty(),
            told: false,
        };
        let was = std::mem::replace(&mut *self.own_keys.shut.lock(), now);
        if shut.is_empty() {
            if was.told {
                self.alerts.shared_over();
            }
        } else if was.seen {
            self.own_keys.shut.lock().told = true;
            self.alerts.older_shut(&shut);
        }
    }

    /// Tell in which collections something lies under a key that is too old to be given to a device
    /// paired with this one, and no more once nothing does.
    pub(crate) async fn tell_too_old(&self) {
        let keys = match self.agent.keys_not_given().await {
            Ok(keys) => keys.into_iter().collect::<BTreeSet<Name>>(),
            Err(e) => {
                tracing::warn!(why = %e.why, "whether a paired device gets every key is not known");
                return;
            }
        };
        let mut of = BTreeSet::new();
        if !keys.is_empty() {
            for p in self.own().iter().filter(|p| !is_index(p)) {
                if self.access.lies_under(p, &keys).await.unwrap_or(false) {
                    of.insert(p.prefix());
                }
            }
        }
        self.alerts.too_old_to_give(of);
    }

    /// A removal the person made here revoked `after` and lists `key`. Not synced yet.
    pub(crate) fn removed_for(&self, after: &Name, key: &PersonEncKey) {
        let held = self.validator.keyring().held(&self.me.person);
        let listed = held.and_then(|c| c.person_enc_listing().ok());
        if listed.is_some_and(|l| l.key == key.key) {
            self.keep_own_key(after, key);
        }
    }

    /// The recovery begun here, which revoked this device's key `after`, is in force: the key it
    /// lists, once. One listed later came of something else. Whether it is noted now, to be synced
    /// before the note of the recovery goes.
    pub(crate) async fn recovered_for(&self, after: &Name) -> bool {
        if self.own_key().is_some_and(|own| own.after == *after) {
            return false;
        }
        let held = self.validator.keyring().held(&self.me.person);
        if held.is_none_or(|c| !c.has_key_role(&self.me.key, KeyRole::ROOT_DEVICE)) {
            return false;
        }
        self.has_key_certificate().await;
        let Ok(listed) = self.access.own_current().await else {
            return false;
        };
        self.keep_own_key(after, &listed);
        true
    }

    fn keep_own_key(&self, after: &Name, key: &PersonEncKey) {
        let own = OwnKey {
            key: key.public,
            after: after.clone(),
        };
        self.ds.insert(record("own-key"), own.encode());
        self.gives_older();
    }
}
