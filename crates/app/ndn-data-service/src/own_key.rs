//! The encryption key of this person's that the lists made for a revoked one may be given to
//! (`docs/specs/data-service.md`, §7c). Whoever can sign the person's trust context can list a key of
//! theirs in it, or certify one under the name of hers, so what the context lists is not enough:
//! the key itself has to come of something the person did on this device. It is kept in `own-key`,
//! with what it came of.

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::fields::{FieldError, Fields, write_name};
use ndn_security::{KeyRole, PersonEncKey};
use ndn_tlv::TlvWriter;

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

impl Parts {
    /// The key that is kept. A damaged note is none: it only gives.
    fn own_key(&self) -> Option<OwnKey> {
        let kept = OwnKey::decode(self.ds.get(&record("own-key"))?);
        kept.map_err(|e| tracing::warn!(%e, "a damaged note of the own key is passed over"))
            .ok()
    }

    /// At a start: what is kept counts again.
    pub(crate) fn takes_own_key(&self) {
        self.access
            .gives_older_to(self.own_key().map(|own| own.key));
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
        self.access.gives_older_to(Some(own.key));
    }
}
