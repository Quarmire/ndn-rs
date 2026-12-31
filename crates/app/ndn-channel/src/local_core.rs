//! [`Core`] over the data core of this process: who may take part is read from the policy and its
//! list of readers, and what is kept from the objects.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_access::{Access, Opened, Placed};
use ndn_notice::Notices;
use ndn_object::{Envelope, Objects, Value, VersionName, envelope, is_for_few, is_value};
use ndn_packet::{Data, Name};
use ndn_policy::{Changed, Policy, PolicyId, Signer};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{Certificate, SuspectMarks, Validator};
use parking_lot::Mutex;
use tokio::sync::watch;

use super::core::{Core, CoreFuture, Epoch, Found, Object, Parties, Standing};
use super::limits::NAME_MAX;
use super::refusal;
use super::table::name_octets_len;
use super::wire::{CERT_MAX, CHAIN_MAX, CHAIN_OCTETS_MAX};

/// How often an answer is read again because the collection moved while it was read.
const TRIES: usize = 8;

/// The octets of a sealed value of nothing: its nonce and its tag.
const SEALED_NOTHING: usize = 28;

/// The most octets of a sealed value that is opened to see whether it is another one's, and of
/// how many versions the outcome is remembered.
const SAME_MAX: u64 = 4 << 20;
const SAME_KEPT: usize = 4_096;

/// The data core of this process.
pub struct LocalCore {
    policy: Arc<Policy>,
    access: Arc<Access>,
    objects: Arc<Objects>,
    notices: Arc<Notices>,
    validator: Arc<Validator>,
    me: Signer,
    /// Whether a sealed version has the value of the one it says again: that never changes.
    same: Mutex<HashMap<Name, bool>>,
}

impl LocalCore {
    /// The data core made of these parts, on the device whose key is `key`. It empties
    /// `Notices::take_changed`: nothing else may call that.
    pub fn new(
        policy: Arc<Policy>,
        access: Arc<Access>,
        objects: Arc<Objects>,
        notices: Arc<Notices>,
        validator: Arc<Validator>,
        key: Name,
    ) -> Arc<LocalCore> {
        // What a new trust context changes may be a key's right alone, of which no policy moves.
        let ticks = Arc::downgrade(&policy);
        validator.keyring().on_adoption(move |_| {
            if let Some(policy) = ticks.upgrade() {
                policy.queued_on();
            }
        });
        let at = key.components().iter().rposition(|c| *c.value == *b"KEY");
        let me = Signer {
            key_digest: objects.key_digest(),
            device: Name::from_components(key.components().iter().take(at.unwrap_or(0)).cloned()),
            person: objects.writer().clone(),
            key,
        };
        Arc::new(LocalCore {
            policy,
            access,
            objects,
            notices,
            validator,
            me,
            same: Mutex::default(),
        })
    }

    /// `answer` as it is of one state of `p`, and the epoch of that.
    async fn steady<'a, T>(
        &'a self,
        p: &'a PolicyId,
        answer: impl Fn() -> CoreFuture<'a, Result<T, Refused>>,
    ) -> Result<(T, u64), Refused> {
        let epoch = self.epoch_of(p);
        for _ in 0..TRIES {
            let before = epoch();
            let got = answer().await;
            if epoch() == before {
                return got.map(|got| (got, before));
            }
        }
        Err(refusal::undecided(
            "the collection's policy changed each time it was read",
        ))
    }

    /// Whether some head of `p` in force here names a list of readers. Undecided when none is in
    /// force.
    async fn is_sealed(&self, p: &PolicyId) -> Result<bool, Refused> {
        let heads = self.policy.policy_heads(p).await?;
        if heads.is_empty() {
            let what = match p.owner == self.me.person {
                true => "If this stays so, make it again".to_owned(),
                false => format!("If this stays so, ask {} for a new code", p.owner),
            };
            return Err(refusal::undecided(format_args!(
                "no version of the policy of {} is in force here yet. {what}",
                p.pid
            )));
        }
        let mut listed = false;
        for head in &heads {
            listed |= self.policy.body(head).await?.acl.is_some();
        }
        if !listed && is_for_few(&p.pid) {
            return Err(refusal::undecided(format_args!(
                "the list of who reads {} is not here yet",
                p.pid
            )));
        }
        Ok(listed)
    }

    async fn parties_now(&self, p: &PolicyId) -> Result<Parties, Refused> {
        if self.policy.on_hold(p).await? {
            return Err(refusal::undecided(
                "the collection is on hold: a revocation names versions that are not here yet",
            ));
        }
        let sealed = self.is_sealed(p).await?;
        let members = self.policy.members(p).await?;
        let mut readers = BTreeSet::new();
        if sealed {
            readers.extend(self.access.agreed(p).await?);
            // None may mean a list nobody else is on, or one that does not open here.
            if readers.is_empty() {
                let list = self.access.readers(p).await.map_err(|why| {
                    refusal::undecided(format_args!(
                        "the list of readers does not open here ({})",
                        why.why
                    ))
                })?;
                readers.extend(list.agreed.into_iter().map(|r| r.person));
            }
        }
        let removed = self.policy.removed(p).await?;
        let writers: BTreeSet<Name> = members.writers.into_iter().collect();
        readers.retain(|r| !removed.contains(r) && !writers.contains(r));
        Ok(Parties { writers, readers })
    }

    async fn may_read_now(&self, p: &PolicyId) -> Result<(), Refused> {
        if self.policy.on_hold(p).await? || !self.is_sealed(p).await? || self.me.person == p.owner {
            return Ok(());
        }
        if self.policy.removed(p).await?.contains(&self.me.person) {
            return Err(refusal::may_not_read(format_args!(
                "the owner let {} go",
                self.me.person
            )));
        }
        match self.access.readers(p).await {
            Ok(list) => {
                let on = |of: &[ndn_access::Reader]| of.iter().any(|r| r.person == self.me.person);
                if on(&list.agreed) {
                    Ok(())
                } else if on(&list.confirm) || on(&list.elsewhere) {
                    Err(refusal::undecided(
                        "the owner's devices disagree whether this person reads here",
                    ))
                } else {
                    Err(refusal::may_not_read(format_args!(
                        "the list of readers does not name {}",
                        self.me.person
                    )))
                }
            }
            // The list is there and no key to it. While something is still being fetched that may be
            // on its way.
            Err(why) if why.reason.next() == NextStep::AskOwner => {
                if self.policy.fallen_access(p).await?.reader {
                    return Err(refusal::rules_fell(&p.owner));
                }
                if self.notices.status(p).owed > 0 {
                    return Err(refusal::undecided(format_args!(
                        "the key to the list of readers is not here yet ({})",
                        why.why
                    )));
                }
                Err(refusal::may_not_read(format_args!(
                    "the list of readers gives {} no key",
                    self.me.person
                )))
            }
            Err(why) => Err(refusal::undecided(format_args!(
                "the list of readers does not open here yet ({})",
                why.why
            ))),
        }
    }

    fn envelope(&self, v: &VersionName) -> Result<Option<Envelope>, Refused> {
        let wire = self.objects.store().fetch(v.name())?;
        wire.map(|wire| envelope(&wire)).transpose()
    }

    /// Whether `v`, whose envelope this is, removes its object: its value is empty.
    async fn removes(&self, v: &VersionName, envelope: &Envelope) -> Result<bool, Refused> {
        if envelope.acl.is_none() || envelope.blob.is_some() {
            return Ok(envelope
                .inline
                .as_ref()
                .is_some_and(|value| value.is_empty()));
        }
        let value = self.objects.value(v, None).await?;
        Ok(matches!(value, Value::Sealed { ct, .. } if ct.len() == SEALED_NOTHING))
    }

    /// What stands of the objects `oids` of `p`, read as one. `signers`: who signed which version, as
    /// it was read before.
    pub(crate) async fn standing(
        &self,
        p: &PolicyId,
        oids: &[Name],
        signers: &HashMap<Name, Signer>,
    ) -> Result<Option<Standing>, Refused> {
        let heads = self.policy.heads_at(p, oids).await?;
        let Some(version) = heads.winner else {
            return Ok(None);
        };
        let of = |signer: &Signer| (signer.person.clone(), signer.device.clone());
        let known = signers.get(version.name()).map(of).or_else(|| {
            // It came since.
            let now = self.policy.versions(p, Some(&version.pid()));
            now.iter().find(|(v, _)| *v == version).map(|(_, s)| of(s))
        });
        let Some((mut by, mut device)) = known else {
            return Ok(None);
        };
        let mut said_again_by = None;
        if let Some((of, signer)) = self.policy.said_again(p, &version).await?
            && self.same_value(&version, &of).await?
        {
            by = signer.person;
            said_again_by = Some(std::mem::replace(&mut device, signer.device));
        }
        Ok(Some(Standing {
            by,
            device,
            said_again_by,
            version,
            heads: heads.all,
            omitted: heads.omitted,
        }))
    }

    /// Whether the value of `v` is that of `of`, compared as they are read, as far as both are
    /// here (BY4). Sealed twice, one value is different octets each time.
    async fn same_value(&self, v: &VersionName, of: &VersionName) -> Result<bool, Refused> {
        let (Some(a), Some(b)) = (self.envelope(v)?, self.envelope(of)?) else {
            return Ok(false);
        };
        if a.acl.is_none() && b.acl.is_none() {
            return Ok(a.inline == b.inline && a.blob == b.blob);
        }
        // One is never said again as the other: a sealed version has only sealed parents, and
        // where there is a list no plain one counts.
        if a.acl.is_none() || b.acl.is_none() {
            return Ok(false);
        }
        if let Some(known) = self.same.lock().get(v.name()) {
            return Ok(*known);
        }
        let large = |e: &Envelope| e.blob.is_some_and(|(size, _)| size > SAME_MAX);
        if large(&a) || large(&b) {
            return Ok(false);
        }
        let same = if self.removes(v, &a).await? && self.removes(of, &b).await? {
            true
        } else {
            // Without the key to the other one's list nobody can tell; it may come.
            match (self.open_value(v).await, self.open_value(of).await) {
                (Ok(Ok(a)), Ok(Ok(b))) => a == b,
                _ => return Ok(false),
            }
        };
        let mut all = self.same.lock();
        if all.len() >= SAME_KEPT {
            all.clear();
        }
        all.insert(v.name().clone(), same);
        Ok(same)
    }

    pub(crate) fn signers<'a>(
        &self,
        p: &PolicyId,
        of: impl IntoIterator<Item = Option<&'a Name>>,
    ) -> HashMap<Name, Signer> {
        of.into_iter()
            .flat_map(|oid| self.policy.versions(p, oid))
            .map(|(v, signer)| (v.name().clone(), signer))
            .collect()
    }

    async fn objects_now(
        &self,
        p: &PolicyId,
        of: Option<&[Name]>,
    ) -> Result<Option<Found>, Refused> {
        if self.policy.on_hold(p).await? {
            return Ok(None);
        }
        let (oids, signers): (BTreeSet<Name>, _) = match of {
            Some(of) => (
                of.iter().cloned().collect(),
                self.signers(p, of.iter().map(Some)),
            ),
            None => {
                let held = self.policy.held_data(p).await?;
                (
                    held.iter().map(VersionName::pid).collect(),
                    self.signers(p, [None]),
                )
            }
        };
        let mut found = Found::default();
        let mut sealed: Vec<(Name, Standing, Envelope)> = Vec::new();
        for oid in oids {
            let one = std::slice::from_ref(&oid);
            let Some(stands) = self.standing(p, one, &signers).await? else {
                continue;
            };
            let Some(envelope) = self.envelope(&stands.version)? else {
                found.later.push(oid);
                continue;
            };
            if !is_value(envelope.kind) {
                continue;
            }
            if envelope.acl.is_some() {
                sealed.push((oid, stands, envelope));
            } else if oid.len() > p.pid.len() && oid.has_prefix(&p.pid) {
                // A plain object lies where its name says, below the policy's.
                let below = &oid.components()[p.pid.len()..];
                let path = Name::from_components(below.iter().cloned());
                let object = self.object(oid, path, stands, &envelope).await?;
                found.objects.push(object);
            }
        }
        let winners: Vec<VersionName> = sealed.iter().map(|(_, s, _)| s.version.clone()).collect();
        let places = self.access.open_path(&winners).await;
        for ((oid, stands, envelope), place) in sealed.into_iter().zip(places) {
            match place {
                // What a member wrote there is a path like any other, or nowhere.
                Ok(Placed::At(path)) if is_path(&path) => {
                    let object = self.object(oid, path, stands, &envelope).await?;
                    found.objects.push(object);
                }
                Ok(Placed::At(_) | Placed::Nowhere) => {}
                Ok(Placed::Unproven { want }) => {
                    self.notices.want(p, &want);
                    if !self.is_removed(&stands, &envelope).await? {
                        found.later.push(oid);
                    }
                }
                // Not `AskOwner`: that isn't for this person. If an owner changes that, there are
                // other rules, and all is read again.
                Err(why) if why.reason.next() == NextStep::RetryLater => {
                    if !self.is_removed(&stands, &envelope).await? {
                        found.later.push(oid);
                    }
                }
                Err(why) => {
                    tracing::debug!(%oid, "an object's path cannot be read: {}", why.why);
                }
            }
        }
        // A hold that began meanwhile left out what it hides.
        Ok((!self.policy.on_hold(p).await?).then_some(found))
    }

    /// The object `oid`, whose winning head's envelope is `winner`.
    async fn object(
        &self,
        oid: Name,
        path: Name,
        stands: Standing,
        winner: &Envelope,
    ) -> Result<Object, Refused> {
        let removed = self.is_removed(&stands, winner).await?;
        Ok(Object {
            oid,
            path,
            stands: Arc::new(stands),
            removed,
        })
    }

    /// Whether each head of what `stands` removes it, told without a key; `winner` is the
    /// envelope of the winning one.
    async fn is_removed(&self, stands: &Standing, winner: &Envelope) -> Result<bool, Refused> {
        let mut removed = self.removes(&stands.version, winner).await?;
        for head in stands.heads.iter().filter(|v| **v != stands.version) {
            if !removed {
                break;
            }
            removed = match self.envelope(head)? {
                Some(envelope) => self.removes(head, &envelope).await?,
                None => false,
            };
        }
        Ok(removed)
    }

    /// The value of `v` as far as it is here.
    async fn open_value(&self, v: &VersionName) -> Result<Result<Bytes, Vec<Name>>, Refused> {
        Ok(match self.access.open_value(v).await? {
            Opened::Value(value) => Ok(value),
            Opened::Unproven { want } => Err(want),
        })
    }

    /// The certificate of `key` that lasts longest, of those vouched for.
    fn certificate(&self, key: &Name) -> Option<Certificate> {
        let held = self.validator.cert_cache().vouched(key);
        held.into_iter().max_by_key(|c| c.valid_until)
    }
}

/// Whether something may lie at `path`: what an emission's path may be.
fn is_path(path: &Name) -> bool {
    !path.is_empty() && name_octets_len(path) <= NAME_MAX
}

impl Core for LocalCore {
    fn epoch_of(&self, p: &PolicyId) -> Epoch {
        let keyring = Arc::clone(self.validator.keyring());
        let marks: Option<Arc<SuspectMarks>> = self.validator.suspect_marks().cloned();
        let authority = self.policy.authority(p);
        Arc::new(move || {
            keyring.generation()
                + marks.as_ref().map_or(0, |marks| marks.epoch())
                + authority.load(Ordering::SeqCst)
        })
    }

    fn moved(&self) -> watch::Receiver<u64> {
        self.notices.changes()
    }

    fn parties<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
        Box::pin(self.steady(p, move || Box::pin(self.parties_now(p))))
    }

    fn me(&self) -> Result<Signer, Refused> {
        Ok(self.me.clone())
    }

    fn stands(&self, s: &Signer) -> Result<u64, Refused> {
        self.policy.stands(s)
    }

    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        carried: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Signer, Refused>> {
        Box::pin(async move {
            // From the top: one below is genuine only while those above it are held. Whoever asks
            // may carry anything, and what is not genuine is kept nowhere: it would stand before a
            // true one of the same key.
            let cache = self.validator.cert_cache();
            let mut added = Vec::new();
            for wire in carried.iter().rev() {
                let read = Data::decode(wire.clone()).ok();
                if let Some(cert) = read.and_then(|data| Certificate::decode(&data).ok())
                    && self.validator.is_genuine(&cert)
                {
                    let held = cache.all(&cert.key_name());
                    if !held.iter().any(|c| c.name == cert.name)
                        && cache.insert_unverified(cert.clone())
                    {
                        added.push(cert);
                    }
                }
            }
            let signer = self.policy.authenticate_packet(wire).await;
            // Those the packet was believed by are vouched for now, and stay.
            for cert in &added {
                cache.drop_unverified(cert);
            }
            signer.map_err(|why| match why.reason.next() {
                NextStep::RetryLater => refusal::unknown_device(why.why),
                _ => why,
            })
        })
    }

    fn chain(&self) -> Vec<Bytes> {
        let mut out: Vec<Bytes> = Vec::new();
        let mut key = Some(self.me.key.clone());
        let mut left = CHAIN_OCTETS_MAX;
        while let Some(of) = key.take()
            && out.len() < CHAIN_MAX
            && let Some(cert) = self.certificate(&of)
            && let Some(wire) = cert.data_wire()
            && wire.len() <= left.min(CERT_MAX)
        {
            left -= wire.len();
            out.push(wire);
            key = cert
                .issuer
                .map(|issuer| (*issuer).clone())
                .filter(|issuer| !self.validator.is_trust_anchor(issuer) && *issuer != of);
        }
        out
    }

    fn may_read<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let read = self.steady(p, move || Box::pin(self.may_read_now(p)));
            read.await.map(|((), _)| ())
        })
    }

    fn take_changed(&self) -> Changed {
        self.notices.take_changed()
    }

    fn objects<'a>(
        &'a self,
        p: &'a PolicyId,
        of: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
        Box::pin(self.objects_now(p, of))
    }

    fn together<'a>(
        &'a self,
        p: &'a PolicyId,
        oids: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
        Box::pin(async move {
            let signers = self.signers(p, oids.iter().map(Some));
            self.standing(p, oids, &signers).await
        })
    }

    fn value<'a>(
        &'a self,
        p: &'a PolicyId,
        v: &'a VersionName,
        fetch: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            let mut got = self.open_value(v).await?;
            if let (Err(want), true) = (&got, fetch) {
                self.notices.want(p, want);
                self.objects.value(v, Some(&self.notices.net(p))).await?;
                got = self.open_value(v).await?;
            }
            got.map_err(|want| {
                let want: Vec<String> = want.iter().map(Name::to_string).collect();
                refusal::undecided(format_args!("{} waits for {}", v.name(), want.join(", ")))
            })
        })
    }
}
