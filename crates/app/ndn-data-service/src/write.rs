//! Writing and reading (`docs/specs/data-service.md`, Writing).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::Sealed;
use ndn_channel::{Core as _, Kept, Object, Standing};
use ndn_data_client::PATH_MAX;
use ndn_object::{
    Draft, KIND_ADDRESS, KIND_DATA_MIN, Oid, PARENTS_MAX, VALUE_MAX, Value, VersionName, envelope,
    is_for_few,
};
use ndn_packet::fields::{FieldError, Fields, write_name, write_names, write_number};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{Admitted, PolicyId};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{Claim, StreamLedger as _};
use ndn_sync::DataStore;
use ndn_tlv::{TlvWriter, varu64_size};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::MutexGuard;

use crate::agent::Right;
use crate::apps::Caller;
use crate::places::Place;
use crate::refusal;
use crate::service::Parts;
use crate::store::record;

/// How long an owner's device may take to make a list anew that a save waits for.
const MENDS_WITHIN: Duration = Duration::from_secs(2);
/// How long it is remembered what a `put` was about to write, of how many, and of how many of
/// one app in a sandbox.
const ASKED_AGAIN_MS: u64 = 600_000;
const REMEMBERED: usize = 4_096;
const REMEMBERED_OF_ONE: usize = 512;
/// The versions of one `put_many`.
const BATCH: usize = 64;

const OID: u64 = 0x81;
const PARENT: u64 = 0x83;
const DIGEST: u64 = 0x85;
const AT: u64 = 0x87;

/// What a `put` was about to write.
#[derive(Debug, PartialEq, Eq)]
struct Intent {
    oid: Name,
    parents: Vec<Name>,
    /// Of the value.
    digest: [u8; 32],
    at_ms: u64,
}

impl Intent {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        write_name(&mut w, OID, &self.oid);
        write_names(&mut w, PARENT, &self.parents);
        w.write_tlv(DIGEST, &self.digest);
        write_number(&mut w, AT, self.at_ms);
        w.finish()
    }

    fn decode(kept: Bytes) -> Result<Intent, FieldError> {
        let mut f = Fields::read(kept)?;
        let intent = Intent {
            oid: f.name(OID)?,
            parents: f.names(PARENT)?,
            digest: f.array(DIGEST)?,
            at_ms: f.number(AT)?,
        };
        f.end(OID..=AT)?;
        Ok(intent)
    }
}

/// A write asked for: by whom, and the 16 octets that tell it from every other of theirs.
#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    pub(crate) who: &'a Caller,
    pub(crate) id: &'a [u8; 16],
}

impl Asked<'_> {
    /// `/localhost/ndn-data/put/<id>`, or `…/<id>/<app>`: nobody's writes are another's.
    fn at(&self) -> Name {
        let at = record("put").append(self.id);
        match self.who {
            Caller::Service | Caller::Person => at,
            Caller::App(app) => at.append(app.as_bytes()),
        }
    }
}

/// Of which app the write remembered at `at` is.
fn app_of(at: &Name) -> Option<&[u8]> {
    let below = at.components().get(record("put").len() + 1);
    below.map(|app| &app.value[..])
}

/// The `put`s remembered, oldest first.
pub(crate) struct Intents(Mutex<VecDeque<(u64, Name)>>);

impl Intents {
    pub(crate) fn open(ds: &Arc<dyn DataStore>) -> Intents {
        let mut all: Vec<(u64, Name)> = Vec::new();
        for (at, kept) in ds.scan_under(&record("put"), 0) {
            match Intent::decode(kept) {
                Ok(i) => all.push((i.at_ms, at)),
                Err(_) => ds.remove(&at),
            }
        }
        all.sort();
        Intents(Mutex::new(all.into()))
    }

    /// Remember `intent` of the write `asked`, and forget what is too old or too much: of an app
    /// in a sandbox its own first.
    fn keep(&self, ds: &Arc<dyn DataStore>, asked: Asked<'_>, intent: &Intent) {
        let at = asked.at();
        ds.insert(at.clone(), intent.encode());
        let mut all = self.0.lock();
        all.retain(|(_, other)| *other != at);
        if let Some(app) = app_of(&at) {
            let of_it = |other: &Name| app_of(other) == Some(app);
            if all.iter().filter(|(_, other)| of_it(other)).count() >= REMEMBERED_OF_ONE
                && let Some(oldest) = all.iter().position(|(_, other)| of_it(other))
                && let Some((_, old)) = all.remove(oldest)
            {
                ds.remove(&old);
            }
        }
        all.push_back((intent.at_ms, at));
        while let Some((since, _)) = all.front()
            && (all.len() > REMEMBERED || intent.at_ms.saturating_sub(*since) > ASKED_AGAIN_MS)
            && let Some((_, old)) = all.pop_front()
        {
            ds.remove(&old);
        }
    }
}

/// Makes writes durable, those that wait together by one sync.
#[derive(Default)]
pub(crate) struct Syncs {
    /// How many asked for it, each after its write.
    pub(crate) asked: AtomicU64,
    /// Up to which they have it, held while that goes on.
    pub(crate) durable: tokio::sync::Mutex<u64>,
}

/// A version to be signed.
pub(crate) struct Writes<'a> {
    pub(crate) kind: u64,
    pub(crate) parents: Vec<VersionName>,
    pub(crate) sealed: bool,
    pub(crate) path: &'a Name,
    pub(crate) value: &'a Bytes,
}

/// The parents of what goes on from `o`: its heads, the highest first.
fn parents_of(o: Option<&Object>) -> Vec<VersionName> {
    let heads = o.into_iter().flat_map(|o| o.stands.heads.iter());
    heads.take(PARENTS_MAX).cloned().collect()
}

/// Whether `path` has a part under which only keys lie: the agent signs no such name.
pub(crate) fn names_keys(path: &Name) -> bool {
    let word = NameComponent::generic(Bytes::from_static(b"KEY"));
    path.components().contains(&word)
}

/// Why something isn't written.
pub(crate) enum Not {
    /// For good, or until the caller asks again.
    Refused(Refused),
    /// This device makes the list anew by itself: this is why, if it doesn't.
    Yet(Refused),
    /// The collection's rules are other ones by now: it is to be made anew under those.
    Moved,
}

impl From<Refused> for Not {
    fn from(e: Refused) -> Not {
        Not::Refused(e)
    }
}

fn digest(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

/// Of the objects at one path: what stands there is that of these alone.
fn standing(there: &[Object]) -> Vec<&Object> {
    let live: Vec<&Object> = there.iter().filter(|o| !o.removed).collect();
    match live.is_empty() {
        true => there.iter().collect(),
        false => live,
    }
}

impl Parts {
    /// Write `value` at `path` of `p` over what stands there, for `who`; an empty one removes it.
    /// `id` tells this write from every other; `again`: it was asked for before and nobody heard
    /// the answer. The version, durable by then; `None` when there was nothing to remove.
    pub(crate) async fn put(
        self: &Arc<Self>,
        who: &Caller,
        p: &PolicyId,
        path: &Name,
        value: &Bytes,
        id: &[u8; 16],
        again: bool,
    ) -> Result<Option<VersionName>, Refused> {
        let place = self.places.of(p);
        let turn = place.turn.lock().await;
        self.put_in(turn, who, p, path, value, id, again).await
    }

    /// As [`put`](Self::put), whose turn it is.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn put_in(
        self: &Arc<Self>,
        turn: MutexGuard<'_, ()>,
        who: &Caller,
        p: &PolicyId,
        path: &Name,
        value: &Bytes,
        id: &[u8; 16],
        again: bool,
    ) -> Result<Option<VersionName>, Refused> {
        let octets = path_len(path);
        if !(1..=PATH_MAX).contains(&octets) {
            return Err(refusal::bad_path(octets));
        }
        // A plain value's path is in its name. It is the same for a sealed one, whatever the
        // collection becomes later.
        if names_keys(path) {
            return Err(refusal::key_in_path());
        }
        if value.len() as u64 > VALUE_MAX {
            return Err(refusal::too_large(value.len()));
        }
        self.may(who, p, Right::Write)?;
        let asked = Asked { who, id };
        let place = self.places.of(p);
        let known = match again {
            true => self.written(p, asked, value).await?,
            false => None,
        };
        let written = match known {
            Some(v) => Some(v),
            None => {
                (self.write(p, &place, path, value, asked).await).map_err(|e| self.may_pass(e))?
            }
        };
        drop(turn);
        if written.is_some() {
            self.synced().await?;
        }
        Ok(written)
    }

    /// `e`, or that it passes by itself: while a revocation of this person's own keys waits here,
    /// what they signed is refused, and signed anew.
    fn may_pass(&self, e: Refused) -> Refused {
        let revoked = e.reason == Reason::new(NextStep::AskOwner, 38);
        match revoked && self.persons.held_back().is_some() {
            true => refusal::not_anew_yet(),
            false => e,
        }
    }

    /// The version that the `put` `asked` made, if it came so far. `RetryLater` 196 when nothing
    /// is known of it.
    async fn written(
        &self,
        p: &PolicyId,
        asked: Asked<'_>,
        value: &Bytes,
    ) -> Result<Option<VersionName>, Refused> {
        let kept = self.ds.get(&asked.at());
        let intent = kept.and_then(|kept| Intent::decode(kept).ok());
        let intent = intent.ok_or_else(refusal::not_known_if_saved)?;
        if intent.digest != digest(value) {
            return Err(refusal::other_value());
        }
        let own = self.objects.key_digest();
        for (v, signer) in self.policy.versions(p, Some(&intent.oid)) {
            if signer.key_digest != own {
                continue;
            }
            let held = self.objects.store().fetch(v.name())?;
            let held = held.map(|wire| envelope(&wire)).transpose()?;
            if held.is_none_or(|e| e.parents != intent.parents) {
                continue;
            }
            // Another write of this device's may have had the same place: only the value tells.
            let there = self.feed.local().value(p, &v, false).await;
            if there.is_ok_and(|there| digest(&there) == intent.digest) {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    /// Return once nothing more is signed under rules of `p` that were in force before.
    pub(crate) async fn signed_so_far(&self, p: &PolicyId) {
        let place = self.places.of(p);
        drop(place.signing.lock().await);
    }

    async fn write(
        self: &Arc<Self>,
        p: &PolicyId,
        place: &Place,
        path: &Name,
        value: &Bytes,
        asked: Asked<'_>,
    ) -> Result<Option<VersionName>, Refused> {
        let mut mended = false;
        loop {
            let why = match self.try_write(p, place, path, value, asked).await {
                Ok(written) => return Ok(written),
                Err(Not::Moved) => continue,
                Err(Not::Refused(e)) => return Err(e),
                Err(Not::Yet(e)) => e,
            };
            if mended {
                return Err(why);
            }
            mended = true;
            // However long it takes, it is made to its end.
            let (me, of) = (Arc::clone(self), p.clone());
            let mends = self.tasks.spawn(async move { me.mend_list(&of).await });
            let done = tokio::time::timeout(MENDS_WITHIN, mends).await;
            if !matches!(done, Ok(Ok(Ok(())))) {
                return Err(why);
            }
        }
    }

    async fn try_write(
        &self,
        p: &PolicyId,
        place: &Place,
        path: &Name,
        value: &Bytes,
        asked: Asked<'_>,
    ) -> Result<Option<VersionName>, Not> {
        self.may(asked.who, p, Right::Write)?;
        self.may_store(asked.who, value.len())?;
        let (head, heads) = self.may_write(p).await?;
        let sealed = self.policy.acl_of(&head).is_some();
        let there = self.places.at(p, path).await?;
        let removes = value.is_empty();
        if removes && there.objects.iter().all(|o| o.removed) {
            return match there.hides {
                true => Err(refusal::hidden(&p.owner).into()),
                false => Ok(None),
            };
        }
        // What can't be opened here is not written over: it stands beside this, for all to see
        // who can open both.
        let there = there.objects;
        // What is written goes on from what stands, if that is of the collection's kind.
        let stands = standing(&there);
        let oids: Vec<Name> = stands.iter().map(|o| o.oid.clone()).collect();
        let winner = match oids.is_empty() {
            true => None,
            false => self.feed.local().together(p, &oids).await?,
        };
        let main = winner.and_then(|w| {
            let oid = w.version.pid();
            stands.into_iter().find(|o| o.oid == oid)
        });
        let mut drafts = Vec::new();
        let claim = self.claim(p).await?;
        let main = match main {
            Some(o) if self.is_sealed(o.stands.version.name())? == sealed => Some(o),
            _ => None,
        };
        if main.is_some() || !removes {
            let what = Writes {
                kind: KIND_DATA_MIN,
                parents: parents_of(main),
                sealed,
                path,
                value,
            };
            drafts.push(self.draft(p, &head, &claim, what).await?);
        }
        // Each other object there is removed, or it would stand beside this one.
        let others = (there.iter())
            .filter(|o| !o.removed && main.is_none_or(|m| m.oid != o.oid))
            .take(BATCH - 1);
        let nothing = Bytes::new();
        for o in others {
            let what = Writes {
                kind: KIND_DATA_MIN,
                parents: parents_of(Some(o)),
                sealed: self.is_sealed(o.stands.version.name())?,
                path,
                value: &nothing,
            };
            drafts.push(self.draft(p, &head, &claim, what).await?);
        }

        // It took a while: by now the owner may have let somebody go, whose list this must not
        // be sealed under. Whoever does so here waits for `signing` before they say it is done.
        let _signing = place.signing.lock().await;
        if self.heads(p).await? != heads {
            return Err(Not::Moved);
        }
        let first = &drafts[0];
        let oid = first.oid.as_ref().ok_or_else(refusal::not_a_collection)?;
        let intent = Intent {
            oid: oid.pid(),
            parents: first.parents.iter().map(|v| v.name().clone()).collect(),
            digest: digest(value),
            at_ms: (self.clock)(),
        };
        // So may what the person allows an app.
        self.may(asked.who, p, Right::Write)?;
        self.count(asked.who, value.len())?;
        self.intents.keep(&self.ds, asked, &intent);
        match self.sign_all(p, drafts).await {
            Ok(made) => Ok(made.into_iter().next()),
            Err(e) => {
                self.uncount(asked.who, value.len());
                Err(e.into())
            }
        }
    }

    /// Sign and store `drafts`, versions of `p`. They count here at once.
    pub(crate) async fn sign_all(
        &self,
        p: &PolicyId,
        drafts: Vec<Draft>,
    ) -> Result<Vec<VersionName>, Refused> {
        let made = self.objects.put_many(drafts).await?;
        for v in &made {
            // The next write finds it, though nobody was told yet.
            let held = self.objects.store().fetch(v.name())?;
            let wire =
                held.ok_or_else(|| refusal::store_failed(v.name(), "it was just written"))?;
            if let Admitted::Pending { want } = self.policy.admit(wire).await? {
                tracing::warn!(version = %v.name(), ?want, "an own version doesn't count yet");
            }
            self.places.changed(p, v.pid());
        }
        Ok(made)
    }

    pub(crate) async fn heads(&self, p: &PolicyId) -> Result<Vec<VersionName>, Refused> {
        let mut heads = self.policy.policy_heads(p).await?;
        heads.sort();
        Ok(heads)
    }

    /// The policy version to write under, and all that are in force, if this person may write in
    /// `p`: `AskOwner` 128 if not, `RetryLater` 128 while that isn't known.
    pub(crate) async fn may_write(
        &self,
        p: &PolicyId,
    ) -> Result<(VersionName, Vec<VersionName>), Refused> {
        // Of the rules alone: somebody let go can't open the list any more, and is to hear why.
        let members = self.policy.members(p).await?;
        if members.writers.is_empty() {
            return Err(refusal::on_hold());
        }
        if !members.writers.contains(&self.me.person) {
            return Err(match self.heads(p).await?.is_empty() {
                true => refusal::no_rules(&p.owner, p.owner == self.me.person),
                false
                    if !members.removed.contains(&self.me.person)
                        && self.policy.fallen_access(p).await?.writer =>
                {
                    refusal::rules_fell(&p.owner)
                }
                false => refusal::may_not_write(),
            });
        }
        // Written now, it would be plain.
        if self.is_unfinished(p) {
            return Err(refusal::key_not_here(&p.owner));
        }
        let heads = self.heads(p).await?;
        for head in &heads {
            let body = self.policy.body(head).await?;
            if body.acl.is_none() && is_for_few(&p.pid) {
                continue;
            }
            if p.owner == self.me.person || body.writers.contains(&self.me.person) {
                return Ok((head.clone(), heads));
            }
        }
        Err(match heads.is_empty() {
            true => refusal::no_rules(&p.owner, p.owner == self.me.person),
            false if is_for_few(&p.pid) => refusal::key_not_here(&p.owner),
            false => refusal::on_hold(),
        })
    }

    /// Whether the version `v`, which stands, is sealed.
    pub(crate) fn is_sealed(&self, v: &Name) -> Result<bool, Refused> {
        let head = self.objects.store().fetch(v)?;
        let head = head.ok_or_else(|| refusal::store_failed(v, "it stands and isn't there"))?;
        Ok(envelope(&head)?.acl.is_some())
    }

    /// The version `what`, of the object of its parents, else of a new one at its path.
    pub(crate) async fn draft(
        &self,
        p: &PolicyId,
        head: &VersionName,
        claim: &Claim,
        what: Writes<'_>,
    ) -> Result<Draft, Not> {
        let Writes {
            kind,
            parents,
            sealed,
            path,
            value,
        } = what;
        let pid = p.pid.components();
        let plain = |rest: &Name| -> Result<Oid, Refused> {
            let (root, below) = pid
                .split_first()
                .and_then(|(root, below)| Some((root.value[..].try_into().ok()?, below)))
                .ok_or_else(refusal::not_a_collection)?;
            Ok(Oid {
                root: ndn_object::ObjectRoot(root),
                readable: below.iter().chain(rest.components()).cloned().collect(),
            })
        };
        let (oid, value, path) = match sealed {
            false => (plain(path)?, Value::Plain(value.clone()), None),
            true => {
                let root = match parents.first() {
                    Some(v) => v.root(),
                    None => self.objects.reserve_sealed_root()?,
                };
                let value = match self.access.seal(head, root, value).await {
                    Ok(Sealed::Value(value)) => value,
                    Ok(Sealed::Unproven { want }) => {
                        self.notices.want(p, &want);
                        return Err(refusal::key_not_here(&p.owner).into());
                    }
                    // The list came before this person's key to it.
                    Err(e)
                        if e.reason.next() == NextStep::AskOwner
                            && self.notices.status(p).owed > 0 =>
                    {
                        return Err(refusal::key_not_here(&p.owner).into());
                    }
                    Err(e) => return Err(self.not_under(p, e).await),
                };
                let sealed_path = match kind {
                    KIND_ADDRESS => None,
                    _ => Some(self.access.seal_path(&value, root, path).await?),
                };
                let oid = Oid {
                    root,
                    readable: Vec::new(),
                };
                (oid, value, sealed_path)
            }
        };
        Ok(Draft {
            oid: Some(oid),
            kind,
            parents,
            policy: Some(head.clone()),
            claim: claim.clone(),
            value,
            path,
        })
    }

    /// Why nothing is sealed under the list of `p`, in words that say who can help.
    async fn not_under(&self, p: &PolicyId, e: Refused) -> Not {
        let own = p.owner == self.me.person;
        let is = |n| e.reason == Reason::new(NextStep::RetryLater, n);
        if is(65) {
            // Where they name the same people one of them is made; else a person has to say who is
            // in, and nothing is made.
            let why = match self.split(p).await {
                Ok(Some(_)) => refusal::lists_disagree(&p.owner, own),
                // Where one doesn't open here, nobody here knows that somebody has to decide.
                _ => refusal::lists_not_one_yet(&p.owner),
            };
            return match own {
                true => Not::Yet(why),
                false => Not::Refused(why),
            };
        }
        if is(66) {
            let by = self.access.stale_by(p).await.unwrap_or_default();
            let why = refusal::stale_list(&by, &p.owner);
            return match own {
                true => Not::Yet(why),
                false => Not::Refused(why),
            };
        }
        e.into()
    }

    /// This store's claim on the stream of `p`: one for each collection, the same in each run.
    pub(crate) async fn claim(&self, p: &PolicyId) -> Result<Claim, Refused> {
        let mut instance = Sha256::new();
        instance.update(b"ndn-data/claim/1");
        instance.update(p.prefix().encode_to_tlv());
        let instance: [u8; 32] = instance.finalize().into();
        let mut first = [0; 16];
        first.copy_from_slice(&instance[..16]);
        let ledger = self.objects.ledger();
        ledger.claim(self.objects.key_digest(), &p.pid, first).await
    }

    /// Return once everything written so far is on the disk.
    pub(crate) async fn synced(&self) -> Result<(), Refused> {
        let mine = self.syncs.asked.fetch_add(1, Ordering::SeqCst) + 1;
        let mut durable = self.syncs.durable.lock().await;
        if *durable < mine {
            let all = self.syncs.asked.load(Ordering::SeqCst);
            let done = self.objects.store().barrier().await;
            done.map_err(|e| self.as_told(e))?;
            *durable = all;
        }
        Ok(())
    }

    /// What stands at `path` of `p`, with its value, fetched if it isn't here; `None` for
    /// nothing.
    pub(crate) async fn read(&self, p: &PolicyId, path: &Name) -> Result<Option<Kept>, Refused> {
        let Some(stands) = self.stands_at(p, path).await? else {
            return Ok(None);
        };
        let value = self.feed.local().value(p, &stands.version, true).await?;
        self.unasked.read(p, &stands.version);
        Ok(Some(Kept {
            path: path.clone(),
            value: Some(value),
            version: Some(stands.version),
            by: stands.by,
            device: stands.device,
            said_again_by: stands.said_again_by,
            heads: stands.heads,
            omitted: stands.omitted,
        }))
    }
}

impl Parts {
    /// What stands of all objects at `path` of `p` together; `None` for nothing. `RetryLater` 67
    /// when something may be there that can't be opened here, for 10 minutes since the first such
    /// was met; for the empty path, where nothing lies, as long as there is any.
    pub(crate) async fn stands_at(
        &self,
        p: &PolicyId,
        path: &Name,
    ) -> Result<Option<Standing>, Refused> {
        let core = self.feed.local();
        core.may_read(p).await?;
        let there = self.places.at(p, path).await?;
        let live: Vec<Name> = (there.objects.iter())
            .filter(|o| !o.removed)
            .map(|o| o.oid.clone())
            .collect();
        match live.is_empty() {
            true if there.waits || (there.hides && path.is_empty()) => {
                Err(refusal::hidden(&p.owner))
            }
            true => Ok(None),
            false => core.together(p, &live).await,
        }
    }
}

/// The octets of the components of `path`, as the channels count them.
fn path_len(path: &Name) -> usize {
    let one =
        |c: &NameComponent| varu64_size(c.typ) + varu64_size(c.value.len() as u64) + c.value.len();
    path.components().iter().map(one).sum()
}
