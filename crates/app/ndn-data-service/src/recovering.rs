//! A recovery of the person's trust context on this device (`docs/specs/data-service.md`, §7f): the
//! device gets another key and name, and the one it had so far is revoked with the lost root's.
//! Before that is signed the service writes nothing more and notes what stands; opened anew as
//! the new device it signs all of it anew ([`Parts::take_revocations`]), looks whether everything
//! that was noted stands, and tells the person.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_object::{KIND_ADDRESS, VersionName};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::fields::{FieldError, Fields, write_name};
use ndn_packet::{Data, Name};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Refused};
use ndn_security::{FirstVerified, KeyRole, RecordBound, SignedTrustContext};
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_tlv::TlvWriter;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, RwLockReadGuard};
use tokio::time::Instant;

use crate::agent::{LostKey, OtherDevice, Ready, Told};
use crate::index::is_index;
use crate::refusal;
use crate::service::Parts;
use crate::store::{self, record};

/// How long a paired device waits for the one that recovered the person's identity, how often it
/// looks, and how long nothing more is to come of it.
const HEARS_WITHIN: Duration = Duration::from_secs(24 * 3_600);
const LOOKS_EVERY: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_secs(60);
const COMES_WITHIN: Duration = Duration::from_secs(600);

const KEY: u64 = 0x81;
const COLLECTION: u64 = 0x83;
const THINGS: u64 = 0x85;

/// The versions this device just signed, by implicit digest, until the first-verified record of
/// each says so.
#[derive(Default)]
pub(crate) struct Signed(Mutex<JustSigned>);

/// The digests, and the same in order.
type JustSigned = (HashSet<[u8; 32]>, VecDeque<[u8; 32]>);

impl Signed {
    /// As many as are signed at once, and more: one whose version is never stored stays.
    const MOST: usize = 4_096;

    fn add(&self, wire: &Bytes) {
        let of_version = Data::decode(wire.clone()).ok();
        let of_version = of_version.filter(|d| VersionName::parse((*d.name).clone()).is_ok());
        let Some(data) = of_version else { return };
        let (all, order) = &mut *self.0.lock();
        let digest = data.implicit_digest();
        if all.insert(digest) {
            order.push_back(digest);
        }
        if order.len() > Self::MOST
            && let Some(oldest) = order.pop_front()
        {
            all.remove(&oldest);
        }
    }

    /// Whether this device signed it; asked once.
    pub(crate) fn take(&self, digest: &[u8; 32]) -> bool {
        self.0.lock().0.remove(digest)
    }
}

/// Signs as this device until it is put down.
pub(crate) struct Pen {
    with: Arc<dyn PacketSigner>,
    signed: Arc<Signed>,
    /// Why nothing is signed.
    down: RwLock<Option<Refused>>,
}

impl Pen {
    pub(crate) fn new(with: Arc<dyn PacketSigner>, signed: Arc<Signed>) -> Arc<Pen> {
        Arc::new(Pen {
            with,
            signed,
            down: RwLock::new(None),
        })
    }

    /// Nothing is signed any more once this returns, and `why` says why; or everything again.
    pub(crate) async fn put_down(&self, why: Option<Refused>) {
        *self.down.write().await = why;
    }

    pub(crate) async fn is_down(&self) -> bool {
        self.down.read().await.is_some()
    }

    async fn writes(&self) -> Result<RwLockReadGuard<'_, Option<Refused>>, Refused> {
        let down = self.down.read().await;
        match &*down {
            Some(why) => Err(why.clone()),
            None => Ok(down),
        }
    }
}

impl PacketSigner for Pen {
    fn key(&self) -> &Name {
        self.with.key()
    }

    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            let _writes = self.writes().await?;
            let wire = self.with.sign(data).await?;
            self.signed.add(&wire);
            Ok(wire)
        })
    }

    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            let _writes = self.writes().await?;
            let wires = self.with.sign_many(data).await?;
            wires.iter().for_each(|wire| self.signed.add(wire));
            Ok(wires)
        })
    }

    // Asking writes nothing.
    fn sign_interest<'a>(
        &'a self,
        interest: InterestBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.with.sign_interest(interest)
    }
}

/// The first octets of the digest of an object's id.
type Thing = [u8; 8];

fn thing(oid: &Name) -> Thing {
    let mut out = [0; 8];
    out.copy_from_slice(&Sha256::digest(oid.encode_to_tlv())[..8]);
    out
}

/// What stood when the device with the key `key` wrote no more.
#[derive(Debug, PartialEq, Eq)]
struct Note {
    key: Name,
    /// By the prefix of the collection.
    stood: BTreeMap<Name, BTreeSet<Thing>>,
}

impl Note {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        write_name(&mut w, KEY, &self.key);
        for (collection, things) in &self.stood {
            write_name(&mut w, COLLECTION, collection);
            let all: Vec<u8> = things.iter().flatten().copied().collect();
            w.write_tlv(THINGS, &all);
        }
        w.finish()
    }

    fn decode(kept: Bytes) -> Result<Note, FieldError> {
        let mut f = Fields::read(kept)?;
        let key = f.name(KEY)?;
        let mut stood = BTreeMap::new();
        while let Some(name) = f.maybe(COLLECTION) {
            let name = ndn_packet::fields::read_name(COLLECTION, name)?;
            let things = f.one(THINGS)?;
            let all = things.chunks_exact(8).filter_map(|c| c.try_into().ok());
            stood.insert(name, all.collect());
        }
        f.end(KEY..=THINGS)?;
        Ok(Note { key, stood })
    }

    fn kept(ds: &Arc<dyn ndn_sync::DataStore>) -> Option<Result<Note, FieldError>> {
        Some(Note::decode(ds.get(&record("recovery"))?))
    }
}

/// Whether what a recovery begun here has to bring back is still looked at.
pub(crate) fn is_noted(ds: &Arc<dyn ndn_sync::DataStore>) -> bool {
    ds.contains(&record("recovery"))
}

/// Note `oid` as one that stood in the collection with this prefix.
#[cfg(test)]
pub(crate) fn also_stood(ds: &Arc<dyn ndn_sync::DataStore>, prefix: &Name, oid: &Name) {
    let mut note = Note::kept(ds).unwrap().unwrap();
    note.stood.get_mut(prefix).unwrap().insert(thing(oid));
    ds.insert(record("recovery"), note.encode());
}

impl Parts {
    /// The keys of this person's other devices that signed something here, for a recovery to
    /// revoke with the root lost at `lost_at`. One that was first seen after that counts since
    /// then: whoever has the root may have certified it.
    pub(crate) fn other_devices(&self, lost_at: u64) -> Result<Vec<OtherDevice>, Refused> {
        let held = self.validator.keyring().held(&self.me.person);
        let policies = self.policy.policies();
        let known: BTreeMap<[u8; 32], Name> = (policies.iter())
            .flat_map(|p| self.policy.signers(p))
            .filter(|s| s.person == self.me.person && s.key != self.me.key)
            .filter(|s| !held.as_ref().is_some_and(|c| c.is_revoked(&s.key)))
            .map(|s| (s.key_digest, s.key))
            .collect();
        let bound = RecordBound {
            held_before_ms: Some(lost_at),
        };
        let mut out = Vec::new();
        for (digest, key) in known {
            let before = match self.validator.suspect_marks() {
                Some(marks) => marks.cut_candidates_of(&key, &digest, bound)?,
                None => Vec::new(),
            };
            let lost_at = before.is_empty().then_some(lost_at);
            out.push(OtherDevice {
                key,
                digest,
                lost_at,
            });
        }
        Ok(out)
    }

    /// Make ready for a recovery that revokes `lost`, this device's own key among them: nothing is
    /// written any more until [`writes_again`](Self::writes_again), and what is missing of the
    /// others' is fetched. Nothing can be signed for it here: that is for this device's next key.
    pub(crate) async fn before_recovery(&self, lost: &[LostKey]) -> Result<Ready, Refused> {
        self.pen.put_down(Some(refusal::recovering())).await;
        let done = self.note(lost).await;
        if done.is_err() {
            self.writes_again().await;
        }
        done
    }

    async fn note(&self, lost: &[LostKey]) -> Result<Ready, Refused> {
        self.fetch_for(lost).await?;
        self.synced().await?;
        // What a thief wrote since is not to be missed afterwards.
        let mut others = lost.to_vec();
        others.retain(|l| l.key != self.me.key);
        let keys: Vec<Name> = others.iter().map(|l| l.key.clone()).collect();
        let done = match self.mark_lost(others).await {
            Ok(_) => self.note_marked(lost).await,
            Err(e) => Err(e),
        };
        self.unmark(&keys)?;
        done
    }

    async fn note_marked(&self, lost: &[LostKey]) -> Result<Ready, Refused> {
        let held = self.validator.keyring().held(&self.me.person);
        let is_root = |key: &Name| {
            let held = held.as_ref();
            held.is_some_and(|c| c.has_key_role(key, KeyRole::ROOT_DEVICE))
        };
        let keys = self.keys_of(lost);
        let gone: BTreeSet<[u8; 32]> = keys.keys().copied().collect();
        let others = lost.iter().map(|l| &l.key);
        let others = others.filter(|key| **key != self.me.key && !is_root(key));
        let mut told: BTreeSet<Told> = others
            .map(|key| Told::WaitsForDevice(device_of(key)))
            .collect();
        let mut roots = gone.clone();
        roots.retain(|by| keys.get(by).is_some_and(|l| is_root(&l.key)));
        let (mut things, mut others, mut stood) = (0, 0, BTreeMap::new());
        for p in self.policy.policies() {
            let own = p.owner == self.me.person;
            if own {
                let keyless = self.access.keyless(&p).await.unwrap_or_default();
                told.extend(keyless.into_iter().map(Told::ReadsLater));
            }
            let not_here = self.not_here(&p, &gone).await?;
            others += self.policy.left_out(&p, &roots);
            let lost_for_good = |by: &[u8; 32]| roots.contains(by);
            things += not_here.values().filter(|by| lost_for_good(by)).count();
            if is_index(&p) {
                continue;
            }
            let all = self.standing(&p).await?;
            let all = all.iter().filter(|oid| !not_here.contains_key(*oid));
            stood.insert(p.prefix(), all.map(thing).collect());
        }
        if things > 0 {
            told.insert(Told::ThingsLost(things));
        }
        if others > 0 {
            told.insert(Told::OthersLost(others));
        }
        let note = Note {
            key: self.me.key.clone(),
            stood,
        };
        self.ds.insert(record("recovery"), note.encode());
        store::sync(&self.ds).await?;
        Ok(Ready {
            kept: Vec::new(),
            told: told.into_iter().collect(),
        })
    }

    /// Whether this device signed something kept here with one of the keys `of`.
    fn signed_with(&self, of: impl Fn(&Name) -> bool) -> bool {
        let own = self.signed_here();
        let policies = self.policy.policies();
        let mut versions = (policies.iter()).flat_map(|p| self.policy.versions(p, None));
        versions.any(|(v, s)| {
            of(&s.key)
                && (self.policy.copies(v.name()).iter())
                    .any(|c| own.contains(&v.name().clone().append_implicit_digest(*c)))
        })
    }

    /// Whether `ctx` revokes a key this device had, and another device made it: that one says
    /// anew what it had of this one's, and people write on over that. What this device says anew
    /// before it has heard that would come back beside it as an old value.
    fn waits_for_recovery(&self, ctx: &SignedTrustContext) -> bool {
        !ctx.has_key_role(&self.me.key, KeyRole::ROOT_DEVICE)
            && self.signed_with(|key| *key != self.me.key && ctx.is_revoked(key))
    }

    /// Returns once the device that made `ctx`, if it is a recovery that revoked a key this
    /// device had, was heard in a collection of this person's, and nothing more of this person's
    /// comes for a while, which it waits for 10 minutes at most; or after a day. Whether it waited.
    pub(crate) async fn hears_the_recovery(&self, ctx: &SignedTrustContext) -> bool {
        if !self.waits_for_recovery(ctx) {
            return false;
        }
        self.alerts.shared_coming();
        let made: BTreeSet<Name> = (ctx.keys_with_role(KeyRole::ROOT_DEVICE))
            .filter(|key| ndn_cert::roles::parse_device_key(&self.me.person, key).is_some())
            .map(device_of)
            .collect();
        let hears = async {
            let own = || {
                let mut all = self.policy.policies();
                all.retain(|p| p.owner == self.me.person);
                all
            };
            let heard = |p: &PolicyId| self.notices.devices(p).iter().any(|d| made.contains(d));
            let owes = |p: &PolicyId| self.notices.status(p).policy_missing > 0;
            while !own().iter().any(heard) {
                tokio::time::sleep(LOOKS_EVERY).await;
            }
            // Others in these collections, too, may write without end.
            let theirs = || {
                let versions = |p: &PolicyId| self.policy.versions(p, None);
                let all = own().into_iter().flat_map(|p| versions(&p));
                all.filter(|(_, s)| s.person == self.me.person).count()
            };
            let comes = async {
                let (mut known, mut since) = (theirs(), Instant::now());
                while since.elapsed() < QUIET || own().iter().any(owes) {
                    tokio::time::sleep(LOOKS_EVERY).await;
                    let now = theirs();
                    if now != known {
                        (known, since) = (now, Instant::now());
                    }
                }
            };
            let _ = tokio::time::timeout(COMES_WITHIN, comes).await;
        };
        let stopping = self.stopping();
        tokio::select! {
            _ = tokio::time::timeout(HEARS_WITHIN, hears) => {}
            () = stopping.cancelled() => {}
        }
        true
    }

    /// What this device wrote with an earlier key of its own after the recovery that revoked it,
    /// and before it heard of it, counts too: until now, not until `lost_at`. Only what it signed
    /// itself: of what a copy of that key wrote nothing is kept. Nothing is changed for a key
    /// that isn't among those a recovery `revoked`, or when somebody else changed rules with it.
    pub(crate) fn count_own(
        &self,
        revoked: &BTreeSet<Name>,
        lost: &mut [LostKey],
    ) -> Result<(), Refused> {
        let (false, Some(marks)) = (revoked.is_empty(), self.validator.suspect_marks()) else {
            return Ok(());
        };
        let own = self.signed_here();
        for l in lost.iter_mut().filter(|l| revoked.contains(&l.key)) {
            let of = |ms| {
                let bound = RecordBound {
                    held_before_ms: Some(ms),
                };
                marks.cut_candidates(&l.key, bound)
            };
            let before: HashSet<Name> = (of(l.lost_at)?.into_iter()).map(|c| c.full_name).collect();
            let all = of(u64::MAX)?;
            let mine = |full: &Name| own.contains(full);
            if !all.iter().any(|c| mine(&c.full_name)) {
                continue;
            }
            let others: Vec<Name> = (all.into_iter().map(|c| c.full_name))
                .filter(|full| !before.contains(full) && !mine(full))
                .collect();
            let is_data = |full: &Name| {
                let bare = full.components()[..full.len() - 1].iter().cloned();
                let version = VersionName::parse(Name::from_components(bare));
                version.is_ok_and(|v| v.keyword() == b"obj")
            };
            if !others.iter().all(is_data) {
                continue;
            }
            let full = |r: &FirstVerified| r.name.clone().append_implicit_digest(r.implicit_digest);
            marks.forget_data(|key, r| *key == l.key && others.contains(&full(r)))?;
            l.lost_at = (self.clock)();
        }
        Ok(())
    }

    /// The recovery was not signed.
    pub(crate) async fn writes_again(&self) {
        self.ds.remove(&record("recovery"));
        if let Err(e) = store::sync(&self.ds).await {
            tracing::warn!(why = %e.why, "a note of a recovery given up stays until the next start");
        }
        self.pen.put_down(None).await;
        self.feed.turn();
    }

    /// The objects of `p` of which something stands, a removal too. A device's address isn't one:
    /// it ends with the device's key, and the new one tells its own.
    async fn standing(&self, p: &PolicyId) -> Result<BTreeSet<Name>, Refused> {
        let held = self.policy.held_data(p).await?;
        let mut oids: BTreeSet<Name> = held.iter().map(|v| v.pid()).collect();
        for (v, _) in self.policy.of_kind(p, KIND_ADDRESS) {
            oids.remove(&v.pid());
        }
        let mut out = BTreeSet::new();
        for oid in oids {
            if !self.policy.heads(p, &oid).await?.all.is_empty() {
                out.insert(oid);
            }
        }
        Ok(out)
    }

    /// The objects of `p` that can't be signed anew once the keys `gone` are, and the key whose
    /// word is lost then.
    async fn not_here(
        &self,
        p: &PolicyId,
        gone: &BTreeSet<[u8; 32]>,
    ) -> Result<BTreeMap<Name, [u8; 32]>, Refused> {
        let mut out = BTreeMap::new();
        let mut torn = self.policy.torn(p, gone).await?;
        torn.retain(|t| t.anew().is_some());
        if torn.is_empty() {
            return Ok(out);
        }
        let writes = match self.may_write(p).await {
            Ok(_) => true,
            Err(e) if e.reason.next() == NextStep::AskOwner => false,
            Err(e) => return Err(e),
        };
        for t in &torn {
            let Some(anew) = t.anew() else { continue };
            if writes && self.still_here(p, t, &anew).await?.is_some() {
                continue;
            }
            let oid = t.head.pid();
            let of = self.policy.versions(p, Some(&oid));
            let signer = of.into_iter().find(|(v, _)| *v == t.head);
            if let Some((_, signer)) = signer {
                out.insert(oid, signer.key_digest);
            }
        }
        Ok(out)
    }

    /// Look whether what an earlier key of this device noted stands, and tell the person. While
    /// something is still to be signed anew, that it comes.
    pub(crate) async fn look_back(&self) {
        let Some(note) = Note::kept(&self.ds) else {
            return;
        };
        let done = match note {
            Ok(note) => self.compare(note).await,
            Err(e) => {
                self.ds.remove(&record("recovery"));
                Err(refusal::store_failed("the note of the recovery", e))
            }
        };
        if let Err(e) = done {
            self.alerts.shared_unknown(&e);
        }
    }

    async fn compare(&self, note: Note) -> Result<(), Refused> {
        let held = self.validator.keyring().held(&self.me.person);
        let taken = held.is_some_and(|c| c.is_revoked(&note.key));
        if note.key == self.me.key {
            // It wasn't signed: this device goes on as it was.
            if !taken && !self.pen.is_down().await {
                self.ds.remove(&record("recovery"));
            }
            return Ok(());
        }
        if !taken || self.persons.held_back().is_some() {
            self.alerts.shared_coming();
            return Ok(());
        }
        if self.recovered_for(&note.key).await {
            store::sync(&self.ds).await?;
        }
        self.policy.refresh().await?;
        let mut missing = BTreeMap::new();
        for (prefix, stood) in &note.stood {
            let mut policies = self.policy.policies().into_iter();
            let now: BTreeSet<Thing> = match policies.find(|p| p.prefix() == *prefix) {
                Some(p) => self.standing(&p).await?.iter().map(thing).collect(),
                None => BTreeSet::new(),
            };
            let lacks = stood.difference(&now).count();
            if lacks > 0 {
                missing.insert(prefix.clone(), lacks);
            }
        }
        if missing.is_empty() {
            self.alerts.shared_kept(note.stood.len());
            self.ds.remove(&record("recovery"));
            return store::sync(&self.ds).await;
        }
        self.alerts.shared_missing(&missing);
        Ok(())
    }
}

/// The device a key's name lies under.
fn device_of(key: &Name) -> Name {
    let c = key.components();
    let at = c.iter().rposition(|c| c.value.as_ref() == b"KEY");
    Name::from_components(c[..at.unwrap_or(c.len())].iter().cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_reads_as_it_was_written() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let things = |all: &[u8]| all.iter().map(|x| [*x; 8]).collect::<BTreeSet<Thing>>();
        let note = Note {
            key: n("/a/admin/phone/KEY/1"),
            stood: BTreeMap::from([(n("/a/x"), things(&[1, 2])), (n("/a/y"), things(&[]))]),
        };
        assert_eq!(Note::decode(note.encode()), Ok(note));
    }
}
