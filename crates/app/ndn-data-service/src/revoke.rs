//! Removing a device of the person's (`docs/specs/data-service.md`, §7c): nothing it signed counts
//! once its key is revoked, so what stands by it is signed anew by a device that stays, before
//! the revocation is made here, or taken here when it was made elsewhere.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt as _;
use futures::stream::FuturesUnordered;
use ndn_access::{LEFT_OUT, Opened};
use ndn_channel::Core as _;
use ndn_object::{Draft, VersionName};
use ndn_packet::fields::{FieldError, Fields, write_name, write_number};
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_policy::{Anew, PolicyId, Signer, Torn};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::person_enc::{KeyId, PersonEncKey};
use ndn_security::{Certificate, RecordBound, SignedTrustContext};
use ndn_tlv::TlvWriter;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::agent::{KeptOfKey, LostKey, Ready, Told};
use crate::contexts::Persons;
use crate::refusal;
use crate::service::Parts;
use crate::store::{self, record};
use crate::write::{Not, Writes, names_keys};

/// The most keys revoked at once.
const KEYS_MAX: usize = 16;
/// How long is waited for all that is missing of the lost devices' before the revocation is made.
const FETCH_WITHIN: Duration = Duration::from_secs(10);
/// How long the own devices wait for each other, the n-th of them n times.
const TURN: Duration = Duration::from_secs(30);
/// How long is waited for what the device that made the revocation wrote anew.
const COMES_WITHIN: Duration = Duration::from_secs(600);
/// How long a revocation that is signed may take to come here.
const SIGNED_WITHIN: Duration = Duration::from_secs(600);
/// How long after a try that failed the next is made: at first, and at most; and after how many
/// what can't be mended is given up.
const PAUSE: Duration = Duration::from_secs(5);
const PAUSE_MAX: Duration = Duration::from_secs(600);
const TRIES: usize = 10;
/// How often at most it is begun anew because something came meanwhile that isn't to count.
const ROUNDS: usize = 4;
/// The versions, and the octets, signed together.
const BATCH: usize = 64;
const BATCH_OCTETS: usize = 16 << 20;

const KEY: u64 = 0x81;
const DIGEST: u64 = 0x83;
const LOST_AT: u64 = 0x85;
const NEW_ENC: u64 = 0x87;

/// A revocation another program of the person's is making.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Run {
    lost: Vec<LostKey>,
    new_enc: Option<Bytes>,
}

impl Run {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        for l in &self.lost {
            write_name(&mut w, KEY, &l.key);
            if let Some(digest) = &l.digest {
                w.write_tlv(DIGEST, digest);
            }
            write_number(&mut w, LOST_AT, l.lost_at);
        }
        if let Some(cert) = &self.new_enc {
            w.write_tlv(NEW_ENC, cert);
        }
        w.finish()
    }

    fn decode(kept: Bytes) -> Result<Run, FieldError> {
        let mut f = Fields::read(kept)?;
        let mut lost = Vec::new();
        while let Some(key) = f.maybe(KEY) {
            let mut one = Fields::read({
                let mut w = TlvWriter::new();
                w.write_tlv(KEY, &key);
                w.finish()
            })?;
            let digest = f.maybe(DIGEST).and_then(|d| d[..].try_into().ok());
            lost.push(LostKey {
                key: one.name(KEY)?,
                digest,
                lost_at: f.number(LOST_AT)?,
            });
        }
        let new_enc = f.maybe(NEW_ENC);
        f.end(KEY..=NEW_ENC)?;
        Ok(Run { lost, new_enc })
    }

    /// The one that was under way when the last run of the service ended.
    pub(crate) fn left(ds: &Arc<dyn ndn_sync::DataStore>) -> Option<Run> {
        let run = Run::decode(ds.get(&record("revoking"))?);
        run.map_err(|e| tracing::warn!(%e, "a damaged record of a revocation is passed over"))
            .ok()
    }

    pub(crate) fn keys(&self) -> Vec<Name> {
        self.lost.iter().map(|l| l.key.clone()).collect()
    }
}

/// The keys suspected, as the agent said last, and those marked here until they are revoked.
pub(crate) struct Suspected {
    pub(crate) said: Vec<(Name, u64)>,
    here: BTreeMap<Name, u64>,
    /// Those that the version that waits will not certify ([`Parts::doubt`]).
    doubted: BTreeMap<Name, u64>,
}

impl Suspected {
    pub(crate) fn new(said: Vec<(Name, u64)>) -> Suspected {
        Suspected {
            said,
            here: BTreeMap::new(),
            doubted: BTreeMap::new(),
        }
    }
    fn all(&self) -> Vec<(Name, u64)> {
        let mut all: BTreeMap<Name, u64> = self.here.clone();
        let said = self.said.iter().map(|(key, since)| (key, since));
        for (key, since) in said.chain(&self.doubted) {
            let at = all.entry(key.clone()).or_insert(*since);
            *at = (*at).min(*since);
        }
        all.into_iter().collect()
    }
}

/// What a revocation is made ready with.
pub(crate) struct Losses {
    lost: Vec<LostKey>,
    /// Of each public key, by its digest: its name, and what of it counts.
    by: BTreeMap<[u8; 32], (Name, RecordBound)>,
}

impl Losses {
    fn bounds(&self) -> Vec<([u8; 32], RecordBound)> {
        self.by.iter().map(|(k, (_, bound))| (*k, *bound)).collect()
    }

    fn digests(&self) -> BTreeSet<[u8; 32]> {
        self.by.keys().copied().collect()
    }
}

/// Whether the agent refused for its keyring is locked: its own refusal to open something, or
/// `sign-failed`. The numbers of a `RetryLater` below 32 are the agent's.
fn is_locked(e: &Refused) -> bool {
    e.reason == Reason::new(NextStep::FixLocal, 6)
        || (0..32).any(|n| e.reason == Reason::new(NextStep::RetryLater, n))
}

/// The encryption key that `cert` certifies.
fn enc_key(cert: &Data) -> Option<PersonEncKey> {
    let public = cert
        .content()
        .and_then(|c| ndn_security::spki::unwrap_x25519(c))?;
    let read = Certificate::decode(cert).ok()?;
    Some(PersonEncKey {
        key: read.key_name(),
        cert: (*cert.name).clone(),
        public,
        id: KeyId::of(&public),
        not_after_ms: read.valid_until / 1_000_000,
    })
}

impl Parts {
    /// The marks in force are those the agent said and those made here.
    pub(crate) fn mark_all(&self) -> Result<(), Refused> {
        let all = self.suspected.lock().all();
        let done = self.mark(&all);
        // A mark ticks nowhere, and the programs' sessions tell at a tick.
        self.feed.turn();
        done
    }

    /// Nothing the keys of `lost` sign from now on counts, nor what this device first saw after
    /// they were lost.
    pub(crate) async fn mark_lost(&self, lost: Vec<LostKey>) -> Result<Losses, Refused> {
        let now = (self.clock)();
        let mut losses = Losses {
            lost,
            by: BTreeMap::new(),
        };
        {
            let mut suspected = self.suspected.lock();
            for l in &losses.lost {
                let at = suspected.here.entry(l.key.clone()).or_insert(l.lost_at);
                *at = (*at).min(l.lost_at).min(now);
            }
        }
        self.mark_all()?;
        // Of one that signed nothing here no certificate may be held.
        for l in losses.lost.iter().filter(|l| l.digest.is_some()) {
            let marked = self.validator.suspect_marks();
            let marked = marked.and_then(|m| m.suspected(&l.key));
            let since = marked.unwrap_or(l.lost_at.min(now));
            self.validator.suspect_with(&l.key, since, l.digest)?;
        }
        self.policy.refresh().await?;
        for (digest, l) in self.keys_of(&losses.lost) {
            let bound = RecordBound {
                held_before_ms: Some(l.lost_at.min(now)),
            };
            losses.by.insert(digest, (l.key.clone(), bound));
        }
        Ok(losses)
    }

    /// While `ctx` waits here, the issuers it revokes are still believed: whoever has the lost
    /// computer can certify another device in this person's name. So what a key of theirs signed
    /// that `ctx` doesn't certify counts only if it was here before `since`. Whether one is new.
    fn doubt(&self, ctx: &SignedTrustContext, since: u64) -> Result<bool, Refused> {
        let policies = self.policy.policies();
        let keys: BTreeSet<Name> = (policies.iter())
            .flat_map(|p| self.policy.signers(p))
            .filter(|s| s.person == self.me.person && s.key != self.me.key)
            .map(|s| s.key)
            .filter(|key| !ctx.is_revoked(key) && self.loses_issuer(ctx, key))
            .collect();
        let any = {
            let mut suspected = self.suspected.lock();
            let known = suspected.doubted.len();
            for key in keys {
                suspected.doubted.entry(key).or_insert(since);
            }
            suspected.doubted.len() > known
        };
        if any {
            self.mark_all()?;
        }
        Ok(any)
    }

    /// Whether each certificate held of `key` rests on one that `ctx` revokes.
    fn loses_issuer(&self, ctx: &SignedTrustContext, key: &Name) -> bool {
        let certs = self.validator.cert_cache();
        let (mut next, mut seen) = (vec![key.clone()], BTreeSet::new());
        let mut loses = false;
        while let Some(key) = next.pop() {
            for cert in certs.vouched(&key) {
                let Some(issuer) = cert.issuer.as_deref() else {
                    continue;
                };
                if ctx.is_revoked(&cert.name) || ctx.is_revoked(issuer) {
                    loses = true;
                } else if ctx.is_anchor(issuer) {
                    return false;
                } else if seen.insert(issuer.clone()) {
                    next.push(issuer.clone());
                }
            }
        }
        loses
    }

    /// Every public key known by the names of `lost`, by its digest.
    pub(crate) fn keys_of<'a>(&self, lost: &'a [LostKey]) -> BTreeMap<[u8; 32], &'a LostKey> {
        let policies = self.policy.policies();
        let signers = policies.iter().flat_map(|p| self.policy.signers(p));
        let known = signers.filter_map(|s| {
            let of = lost.iter().find(|l| l.key == s.key)?;
            Some((s.key_digest, of))
        });
        let said = lost.iter().filter_map(|l| Some((l.digest?, l)));
        known.chain(said).collect()
    }

    pub(crate) fn unmark(&self, keys: &[Name]) -> Result<(), Refused> {
        self.suspected.lock().here.retain(|k, _| !keys.contains(k));
        self.mark_all()
    }

    fn own_policies(&self) -> Vec<PolicyId> {
        let mut all = self.policy.policies();
        all.retain(|p| p.owner == self.me.person);
        all
    }

    /// Whether a key that `ctx` leaves without an issuer signed `t`'s head, or what is to be said
    /// again in its place ([`doubt`](Self::doubt)).
    fn is_doubtful(&self, p: &PolicyId, t: &Torn, ctx: &SignedTrustContext) -> bool {
        let of = t.anew().map(|a| a.of);
        let theirs = |v: &VersionName| *v == t.head || of.as_ref() == Some(v);
        let signed = self.policy.versions(p, Some(&t.head.pid())).into_iter();
        let in_doubt = self.in_doubt(ctx);
        (signed.filter(|(v, _)| theirs(v))).any(|(_, s)| in_doubt(&s))
    }

    /// Whether a key is to be doubted for the sake of `ctx` and isn't yet: it isn't marked, and
    /// what it signs stands.
    fn in_doubt<'a>(
        &'a self,
        ctx: &'a SignedTrustContext,
    ) -> impl Fn(&Signer) -> bool + Send + Sync + 'a {
        let doubted: BTreeSet<Name> = self.suspected.lock().doubted.keys().cloned().collect();
        move |s| {
            s.person == self.me.person
                && s.key != self.me.key
                && !ctx.is_revoked(&s.key)
                && !doubted.contains(&s.key)
                && self.loses_issuer(ctx, &s.key)
        }
    }

    /// Sign anew what stands in `p` by the keys `lost`, or on them. How many things can't be:
    /// they aren't here whole, or this person may not write there any more. Nothing is fetched.
    /// `waits`: the version that waits for this, and since when what it doesn't certify is in
    /// doubt.
    async fn write_anew(
        &self,
        p: &PolicyId,
        lost: &BTreeSet<[u8; 32]>,
        waits: Option<(&SignedTrustContext, u64)>,
    ) -> Result<usize, Refused> {
        let place = self.places.of(p);
        let _turn = place.turn.lock().await;
        // Its rules may become other ones while it is sealed; then what is left to do is looked
        // at again.
        'again: loop {
            let mut gone = 0;
            let mut torn = self.policy.torn(p, lost).await?;
            torn.retain(|t| t.anew().is_some());
            // It may have come since it was looked for last.
            if let Some((ctx, since)) = waits
                && torn.iter().any(|t| self.is_doubtful(p, t, ctx))
            {
                self.doubt(ctx, since)?;
                self.policy.refresh().await?;
                continue;
            }
            if torn.is_empty() {
                return Ok(0);
            }
            let (head, heads) = match self.may_write(p).await {
                Ok(may) => may,
                Err(e) if e.reason.next() == NextStep::AskOwner => return Ok(torn.len()),
                Err(e) => return Err(e),
            };
            let claim = self.claim(p).await?;
            let mut batch: Vec<Draft> = Vec::new();
            let mut octets = 0;
            for t in &torn {
                let Some(anew) = t.anew() else { continue };
                let Some((path, value)) = self.still_here(p, t, &anew).await? else {
                    gone += 1;
                    continue;
                };
                let sealed = self.is_sealed(t.head.name())?;
                let mut before: Option<VersionName> = None;
                let rows = anew.rows.len();
                for row in anew.rows {
                    let parents = row.into_iter().filter_map(|q| q.or_else(|| before.clone()));
                    let what = Writes {
                        kind: anew.kind,
                        parents: parents.collect(),
                        sealed,
                        path: &path,
                        value: &value,
                    };
                    let draft = match self.draft(p, &head, &claim, what).await {
                        Ok(draft) => draft,
                        Err(Not::Refused(e) | Not::Yet(e)) => return Err(e),
                        Err(Not::Moved) => continue 'again,
                    };
                    octets += value.len();
                    batch.push(draft);
                    // Each version of a row names the one before.
                    if rows == 1 && batch.len() < BATCH && octets < BATCH_OCTETS {
                        continue;
                    }
                    octets = 0;
                    match self
                        .sign_under(p, &heads, std::mem::take(&mut batch))
                        .await?
                    {
                        Some(made) => before = made.into_iter().next_back(),
                        None => continue 'again,
                    }
                }
            }
            if self.sign_under(p, &heads, batch).await?.is_none() {
                continue;
            }
            return Ok(gone);
        }
    }

    /// [`sign_all`](Self::sign_all), if the rules in force are still `heads`.
    async fn sign_under(
        &self,
        p: &PolicyId,
        heads: &[VersionName],
        drafts: Vec<Draft>,
    ) -> Result<Option<Vec<VersionName>>, Refused> {
        let place = self.places.of(p);
        let _signing = place.signing.lock().await;
        if self.heads(p).await? != heads {
            return Ok(None);
        }
        match drafts.is_empty() {
            true => Ok(Some(Vec::new())),
            false => self.sign_all(p, drafts).await.map(Some),
        }
    }

    /// Where the object of `t` lies, and the value to write there, if both can be told. An error
    /// when they may be later: the agent doesn't open anything now.
    pub(crate) async fn still_here(
        &self,
        p: &PolicyId,
        t: &Torn,
        anew: &Anew,
    ) -> Result<Option<(Name, Bytes)>, Refused> {
        let value = match self.access.open_value(&anew.of).await {
            Ok(Opened::Value(value)) => value,
            Err(e) if e.reason.next() == NextStep::RetryLater => return Err(e),
            Ok(Opened::Unproven { .. }) | Err(_) => return Ok(None),
        };
        let oid = t.head.pid();
        let found = (self.feed.local())
            .objects(p, Some(std::slice::from_ref(&oid)))
            .await?;
        let mut objects = found.into_iter().flat_map(|f| f.objects);
        let object = objects.find(|o| o.oid == oid);
        let path = object.map(|o| o.path).filter(|path| !names_keys(path));
        Ok(path.map(|path| (path, value)))
    }

    /// Fetch what is missing of what the devices with the keys `lost` wrote: once those are
    /// revoked nobody gives it any more. All at once, so that what nobody gives holds up nothing
    /// that somebody does.
    async fn fetch_lost(&self, lost: &[LostKey]) -> Result<(), Refused> {
        let own = self.own_policies();
        let mut ticks = self.ticks();
        let core = self.feed.local();
        let mut asked = BTreeSet::new();
        let mut values = FuturesUnordered::new();
        loop {
            let digests: BTreeSet<[u8; 32]> = self.keys_of(lost).into_keys().collect();
            for p in self.policy.policies() {
                for torn in self.policy.torn(&p, &digests).await? {
                    let Some(anew) = torn.anew() else { continue };
                    if asked.insert(anew.of.clone()) {
                        let p = p.clone();
                        values.push(async move { core.value(&p, &anew.of, true).await.is_ok() });
                    }
                }
            }
            loop {
                let waits = own.iter().any(|p| !self.policy.wanted(p).is_empty());
                if values.is_empty() && !waits {
                    return Ok(());
                }
                tokio::select! {
                    Some(_) = values.next() => {}
                    moved = ticks.changed() => match moved {
                        Ok(()) => break,
                        Err(_) => return Ok(()),
                    },
                }
            }
        }
    }

    /// Fetch the key of every reader of an own collection for whom none is here: a list made
    /// anew gives nobody one without it.
    async fn fetch_readers_keys(&self) {
        let mut readers = BTreeSet::new();
        for p in self.own_policies() {
            readers.extend(self.access.agreed(&p).await.unwrap_or_default());
        }
        let fetches: FuturesUnordered<_> = readers.iter().map(|r| self.fetch_key(r)).collect();
        fetches.collect::<()>().await;
    }

    /// The lists are made anew and count: whoever is in one without a key gets theirs, without
    /// waiting for the next round.
    pub(crate) async fn give_keys(&self) {
        let given = async {
            for p in self.own_policies() {
                for person in self.access.keyless(&p).await.unwrap_or_default() {
                    self.fetch_key(&person).await;
                }
                if let Err(e) = self.access.wrap_pending(&p).await {
                    tracing::debug!(collection = %p.prefix(), why = %e.why, "nobody is given a key");
                }
            }
        };
        let _ = tokio::time::timeout(FETCH_WITHIN, given).await;
    }

    // Before a revocation is made (V).

    /// Make the collections ready for a revocation of `lost`. Whatever comes of it,
    /// [`revoked`](Self::revoked) is to follow.
    pub(crate) async fn revoking(
        &self,
        lost: Vec<LostKey>,
        new_enc: Option<Bytes>,
    ) -> Result<Ready, Refused> {
        let mut said = self.revokes.lock().await;
        *said = None;
        if lost.iter().any(|l| l.key == self.me.key) {
            return self.before_recovery(&lost).await;
        }
        if lost.len() > KEYS_MAX {
            return Err(refusal::too_many_keys(lost.len(), KEYS_MAX));
        }
        let run = Run { lost, new_enc };
        self.ds.insert(record("revoking"), run.encode());
        store::sync(&self.ds).await?;
        self.persons.expects(&run.keys(), true);
        self.notices.hold(true);
        let ready = self.make_ready(&run).await;
        self.notices.hold(false);
        let own = self.own_policies();
        let told = async {
            for p in &own {
                if let Err(e) = self.notices.announced(p).await {
                    let why = &e.why;
                    tracing::warn!(collection = %p.prefix(), %why, "the others aren't told yet");
                }
            }
        };
        let _ = tokio::time::timeout(FETCH_WITHIN, told).await;
        ready
    }

    /// Fetch what is missing of what the devices with the keys `lost` wrote, and the readers'
    /// keys, for a while.
    pub(crate) async fn fetch_for(&self, lost: &[LostKey]) -> Result<(), Refused> {
        // The lost device may hold back what it announced: one wait for all of it.
        let theirs = async {
            tokio::time::timeout(FETCH_WITHIN, self.fetch_lost(lost))
                .await
                .unwrap_or(Ok(()))
        };
        let keys = tokio::time::timeout(FETCH_WITHIN, self.fetch_readers_keys());
        tokio::join!(theirs, keys).0
    }

    async fn make_ready(&self, run: &Run) -> Result<Ready, Refused> {
        self.fetch_for(&run.lost).await?;
        let before = self.others_listed().await;
        let losses = self.mark_lost(run.lost.clone()).await?;
        let (bounds, digests) = (losses.bounds(), losses.digests());
        let mut ready = Ready::default();
        let mut tops = Vec::new();
        for p in self.own_policies().iter().filter(|_| !bounds.is_empty()) {
            let claim = self.claim(p).await?;
            let made = self.policy.ratify(&claim, p, &bounds).await?;
            for top in &made.checkpoints {
                let copies = self.objects.store().copies(top.name())?;
                let full = copies
                    .first()
                    .map(|d| top.name().clone().append_implicit_digest(*d));
                tops.extend(full);
            }
        }
        if !bounds.is_empty() {
            self.access.reissue(&bounds).await?;
        }
        if let Some(wire) = &run.new_enc {
            let unfit = || refusal::agent_unfit("the new encryption key's certificate is damaged");
            let cert = Data::decode(wire.clone()).map_err(|_| unfit())?;
            let key = enc_key(&cert).ok_or_else(unfit)?;
            self.objects.store().insert(wire.clone())?;
            let by: Vec<[u8; 32]> = digests.iter().copied().collect();
            let changed = self.access.reversion(&key, &by).await?;
            // Beside people it names versions, which lie under a keyword.
            let of_people = |(name, _): &(Name, Refused)| {
                let keyword = |c: &NameComponent| c.typ == tlv_type::KEYWORD;
                !name.components().iter().any(keyword)
            };
            let told: BTreeSet<Told> = (changed.into_iter())
                .flat_map(|c| c.pending)
                .filter(of_people)
                .map(|(person, why)| match why.reason == LEFT_OUT {
                    true => Told::LeftOut(person),
                    false => Told::ReadsLater(person),
                })
                .collect();
            ready.told.extend(told);
        } else {
            self.lists_of_the_lost().await?;
        }
        let mut gone = 0;
        for p in self.policy.policies() {
            gone += self.write_anew(&p, &digests, None).await?;
        }
        if gone > 0 {
            ready.told.push(Told::ThingsLost(gone));
        }
        let left = self.others_left(&before).await;
        if left > 0 {
            ready.told.push(Told::CollectionsLeft(left));
        }
        let policies = self.policy.policies();
        let others: usize = (policies.iter().map(|p| self.policy.left_out(p, &digests))).sum();
        if others > 0 {
            ready.told.push(Told::OthersLost(others));
        }
        let listed = self.access.readmits(&bounds, &tops)?;
        self.synced().await?;
        ready.kept = self.by_key(&losses, listed)?;
        Ok(ready)
    }

    /// `listed`, each with the key that signed it; the others with the first.
    fn by_key(&self, losses: &Losses, listed: Vec<Name>) -> Result<Vec<KeptOfKey>, Refused> {
        let mut kept: BTreeMap<[u8; 32], KeptOfKey> = (losses.by.iter())
            .map(|(digest, (key, _))| {
                let of = KeptOfKey {
                    key: key.clone(),
                    digest: *digest,
                    exact: Vec::new(),
                };
                (*digest, of)
            })
            .collect();
        for full in listed {
            let wire = self.objects.store().fetch(&full)?;
            let signer = match wire {
                Some(wire) => Some(ndn_object::envelope(&wire)?.signer),
                None => None,
            };
            let at = signer.filter(|s| kept.contains_key(s));
            let at = at.or_else(|| kept.keys().next().copied());
            if let Some(of) = at.and_then(|at| kept.get_mut(&at)) {
                of.exact.push(full);
            }
        }
        Ok(kept.into_values().collect())
    }

    /// How many of these collections of others nothing names any more.
    async fn others_left(&self, before: &BTreeSet<PolicyId>) -> usize {
        let (now, joined) = (self.others_listed().await, self.joined_here());
        let left = before
            .iter()
            .filter(|p| !now.contains(p) && !joined.contains(p));
        left.count()
    }

    /// The revocation was `signed`, or won't be.
    pub(crate) async fn revoked(&self, signed: bool) {
        if !signed && self.pen.is_down().await {
            return self.writes_again().await;
        }
        self.ends_after(Some(signed)).await;
    }

    /// The revocation whose end is known is in order once it is held here. One that was said to be
    /// signed and doesn't come is undone: if it comes later it is one made elsewhere.
    pub(crate) async fn end_what_waits(&self) {
        self.ends_after(None).await;
        self.look_back().await;
    }

    async fn ends_after(&self, signed: Option<bool>) {
        if Run::left(&self.ds).is_none() {
            return;
        }
        let mut said = self.revokes.lock().await;
        let Some(run) = Run::left(&self.ds) else {
            return;
        };
        if signed.is_some() {
            *said = Some(Instant::now());
        }
        let Some(at) = *said else { return };
        if signed != Some(false) && !self.is_revoked(&run) && at.elapsed() < SIGNED_WITHIN {
            return;
        }
        match self.ends(&run).await {
            Ok(()) => {
                drop(said);
                self.give_keys().await;
            }
            Err(e) => {
                let why = &e.why;
                tracing::warn!(%why, "a revocation's end is not in order; it is tried again");
            }
        }
    }

    fn is_revoked(&self, run: &Run) -> bool {
        let held = self.validator.keyring().held(&self.me.person);
        held.is_some_and(|c| run.lost.iter().all(|l| c.is_revoked(&l.key)))
    }

    /// The run `run` is over: its keys are revoked, or they won't be, and then the lists made for
    /// it are made anew for the key that is listed.
    async fn ends(&self, run: &Run) -> Result<(), Refused> {
        let keys = run.keys();
        let revoked = self.is_revoked(run);
        let cert = run.new_enc.clone().and_then(|w| Data::decode(w).ok());
        let new_enc = cert.as_ref().and_then(enc_key);
        if revoked {
            self.persons.treated(&keys).await?;
        } else {
            if let Some(key) = &new_enc {
                for p in self.own_policies() {
                    self.list_back(&p, key).await?;
                }
            }
            self.persons.expects(&keys, false);
        }
        // By the sync that ends the run, or a start between the two would know of neither.
        if revoked && let (Some(after), Some(new)) = (keys.first(), &new_enc) {
            self.removed_for(after, new);
        }
        self.ds.remove(&record("revoking"));
        store::sync(&self.ds).await?;
        self.unmark(&keys)?;
        if revoked {
            self.drop_records_of(&keys);
        }
        Ok(())
    }

    /// `keys` are revoked, and nothing more is to be done about it.
    async fn settled(&self, keys: &[Name]) -> Result<(), Refused> {
        self.persons.treated(keys).await?;
        self.suspected.lock().doubted.clear();
        self.unmark(keys)?;
        self.drop_records_of(keys);
        Ok(())
    }

    async fn list_back(&self, p: &PolicyId, key: &PersonEncKey) -> Result<(), Refused> {
        for head in self.policy.policy_heads(p).await? {
            if let Some(list) = self.policy.acl_of(&head)
                && self.access.wraps_own_to(&list, key).await
            {
                return self.same_list(p).await;
            }
        }
        Ok(())
    }

    /// Make those own lists anew that a key marked or revoked signed: nobody writes for their
    /// readers.
    async fn lists_of_the_lost(&self) -> Result<(), Refused> {
        for p in self.own_policies() {
            let by = self.access.stale_by(&p).await.unwrap_or_default();
            if by.contains(&self.me.person) {
                self.same_list(&p).await?;
            }
        }
        Ok(())
    }

    /// Another list of `p` for the same people. Not while its lists name different ones: whom it
    /// is for then, the person settles.
    async fn same_list(&self, p: &PolicyId) -> Result<(), Refused> {
        let of = self.access.readers(p).await?;
        if of.confirm.is_empty() && of.elsewhere.is_empty() {
            self.access.change_list(p, of.agreed).await?;
        }
        Ok(())
    }

    /// What an earlier run of the service left of a revocation: it is held by now, or it won't be
    /// waited for.
    pub(crate) async fn end_what_was_left(&self) {
        let _run = self.revokes.lock().await;
        if let Some(run) = Run::left(&self.ds)
            && let Err(e) = self.ends(&run).await
        {
            tracing::warn!(why = %e.why, "a revocation that was given up is not undone yet");
        }
        self.notices.hold(false);
    }

    /// Whether anything kept here was signed with `key`.
    pub(crate) fn wrote(&self, key: &Name) -> bool {
        let all = self.policy.policies();
        (all.iter()).any(|p| self.policy.signers(p).iter().any(|s| s.key == *key))
    }

    // Before a revocation made elsewhere is taken (B).

    /// Mend what each revocation of an own device tears, before it is in force here, for ever.
    pub(crate) async fn take_revocations(me: Weak<Parts>) {
        loop {
            let persons: Arc<Persons> = {
                let Some(me) = me.upgrade() else { return };
                // A recovery under way here has put it down already, and says so.
                if let Some(by) = me.persons.removed()
                    && !me.pen.is_down().await
                {
                    let cut = by.newest.revocation_cut(&me.me.key);
                    let since = cut.and_then(|c| c.lost_at());
                    me.pen.put_down(Some(refusal::removed(since))).await;
                    if me.persons.revokers(&by).await.perhaps.contains(&me.me.key) {
                        let why = refusal::recovered_elsewhere(since);
                        me.pen.put_down(Some(why)).await;
                    }
                }
                me.look_back().await;
                me.mend().await;
                me.look_back().await;
                Arc::clone(&me.persons)
            };
            persons.comes.notified().await;
        }
    }

    async fn mend(&self) {
        let (mut pause, mut tries, mut first) = (PAUSE, 0, true);
        let (mut waited, mut recovery) = (false, BTreeSet::new());
        while let Some(ctx) = self.persons.held_back() {
            if first && self.hears_the_recovery(&ctx).await {
                waited = true;
                recovery = self.persons.revokers_of_held_back().await.recovery;
            }
            let mut done = self.mend_one(&ctx, first, &recovery).await;
            first = false;
            // The marks hold meanwhile, however long the person is away from a locked keyring.
            if done.as_ref().is_err_and(|e| !is_locked(e)) {
                tries += 1;
                if tries >= TRIES {
                    done = self.give_up(&ctx).await;
                }
            }
            if let Err(e) = done {
                tracing::warn!(why = %e.why, "what a removed device wrote is not written anew yet");
                let stopping = self.stopping();
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    () = stopping.cancelled() => return,
                }
                pause = (pause * 2).min(PAUSE_MAX);
            } else {
                self.give_keys().await;
            }
        }
        if waited {
            self.alerts.shared_over();
        }
    }

    /// The revocation is taken, whatever it tears: a store or a collection that is broken holds
    /// it up no longer.
    async fn give_up(&self, ctx: &SignedTrustContext) -> Result<(), Refused> {
        let keys = self.persons.untreated(ctx);
        for key in keys.iter().filter(|k| self.wrote(k)) {
            self.alerts.lost(key, None);
        }
        self.settled(&keys).await
    }

    /// `first`: it wasn't tried before, and the others get their turn. `recovery`: the keys a
    /// recovery on another device revoked.
    async fn mend_one(
        &self,
        ctx: &SignedTrustContext,
        first: bool,
        recovery: &BTreeSet<Name>,
    ) -> Result<(), Refused> {
        let _run = self.revokes.lock().await;
        let keys = self.persons.untreated(ctx);
        let mut lost = Vec::new();
        for key in &keys {
            let cut = ctx.revocation_cut(key);
            match cut.and_then(|c| c.lost_at()) {
                Some(lost_at) => lost.push(LostKey {
                    key: key.clone(),
                    digest: cut.and_then(|c| c.key_digest().copied()),
                    lost_at,
                }),
                None if self.wrote(key) => self.alerts.lost(key, None),
                None => {}
            }
        }
        if let Some(since) = lost.iter().map(|l| l.lost_at).min() {
            let since = since.min((self.clock)());
            self.count_own(recovery, &mut lost)?;
            let before = self.others_listed().await;
            self.doubt(ctx, since)?;
            let mut gone = 0;
            for round in 0..ROUNDS {
                let turn = first && round == 0;
                gone = self.mend_lost(ctx, lost.clone(), since, turn).await?;
                if !self.doubt(ctx, since)? {
                    break;
                }
            }
            let left = self.others_left(&before).await;
            if gone + left > 0
                && let Some(l) = lost.first()
            {
                self.alerts.lost(&l.key, Some((gone, left)));
            }
        }
        self.settled(&keys).await
    }

    /// Mend what the loss of `lost` tears; `turn`: once the others had theirs. `since` when the
    /// keys that `ctx` leaves without an issuer are in doubt. How many things are gone.
    async fn mend_lost(
        &self,
        ctx: &SignedTrustContext,
        lost: Vec<LostKey>,
        since: u64,
        turn: bool,
    ) -> Result<usize, Refused> {
        let losses = self.mark_lost(lost).await?;
        self.ratify_anew(ctx, &losses, since).await?;
        if turn {
            self.wait_for_the_others(ctx, &losses).await;
            if self.doubt(ctx, since)? {
                self.policy.refresh().await?;
                self.ratify_anew(ctx, &losses, since).await?;
            }
        }
        self.lists_of_the_lost().await?;
        let digests = losses.digests();
        let (mut gone, mut failed) = (0, None);
        for p in self.policy.policies() {
            match self.write_anew(&p, &digests, Some((ctx, since))).await {
                Ok(n) => gone += n + self.policy.left_out(&p, &digests),
                Err(e) => failed = failed.filter(is_locked).or(Some(e)),
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        self.synced().await?;
        Ok(gone)
    }

    /// Sign anew the own rules, and the lists, that rest on a lost key, but those whose rules
    /// `ctx` itself lists.
    async fn ratify_anew(
        &self,
        ctx: &SignedTrustContext,
        losses: &Losses,
        since: u64,
    ) -> Result<(), Refused> {
        let listed = |p: &PolicyId| {
            let pol = NameComponent::keyword(Bytes::from_static(b"pol"));
            let at = p.owner.clone().append_component(pol);
            let at = at.components().iter().chain(p.pid.components()).cloned();
            let at = Name::from_components(at);
            let cuts = ctx.revocation_cuts().iter();
            cuts.flat_map(|c| c.exact()).any(|n| n.has_prefix(&at))
        };
        let bounds = losses.bounds();
        let mut any = false;
        for p in self.own_policies() {
            let signers = self.policy.signers(&p);
            let theirs = (signers.iter()).any(|s| losses.by.contains_key(&s.key_digest));
            if theirs && !listed(&p) {
                let claim = self.claim(&p).await?;
                if self.doubt(ctx, since)? {
                    self.policy.refresh().await?;
                }
                let in_doubt = self.in_doubt(ctx);
                for some in bounds.chunks(KEYS_MAX) {
                    let made = (self.policy).ratify_without(&claim, &p, some, &in_doubt);
                    made.await?;
                }
                any = true;
            }
        }
        if any {
            self.access.reissue(&bounds).await?;
        }
        Ok(())
    }

    /// One device after the other, so that each thing is written anew once. Nothing goes wrong
    /// if two do it at once. Only the own collections are waited for: members of other people's
    /// could announce without end what never comes.
    async fn wait_for_the_others(&self, ctx: &SignedTrustContext, losses: &Losses) {
        let mut devices = BTreeSet::from([self.me.device.clone()]);
        for p in self.policy.policies() {
            let own = self.policy.signers(&p).into_iter();
            let own = own.filter(|s| s.person == self.me.person && !ctx.is_revoked(&s.key));
            devices.extend(own.map(|s| s.device));
        }
        let before = devices.iter().take_while(|d| **d != self.me.device).count();
        let stopping = self.stopping();
        let turn = async {
            tokio::time::sleep(TURN * u32::try_from(before).unwrap_or(u32::MAX)).await;
            let cuts = ctx.revocation_cuts().iter();
            let made_ready = cuts
                .filter(|c| losses.lost.iter().any(|l| l.key == *c.key()))
                .any(|c| !c.exact().is_empty());
            if made_ready {
                let mut ticks = self.ticks();
                let comes = async {
                    let owes = |p: &PolicyId| self.notices.status(p).owed > 0;
                    while self.own_policies().iter().any(owes) {
                        if ticks.changed().await.is_err() {
                            return;
                        }
                    }
                };
                let _ = tokio::time::timeout(COMES_WITHIN, comes).await;
            }
        };
        tokio::select! {
            () = turn => {}
            () = stopping.cancelled() => {}
        }
    }
}

/// Held while a revocation is made ready or mended. When the agent said that the one it was
/// making is signed, or won't be.
pub(crate) type Revokes = tokio::sync::Mutex<Option<Instant>>;
/// For [`Parts`].
pub(crate) type Marks = Mutex<Suspected>;
