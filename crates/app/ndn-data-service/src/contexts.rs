//! The trust contexts the service judges by: those the agent keeps, and those of people who only
//! write in a followed collection. The latter are taken by name from their first version on, asked
//! first of whoever gave the notice, and kept as packets under
//! `/localhost/ndn-data/context/<person>/<version>`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::{CaExchange, CertError, ContextRefresh, Unfetched, VersionSource, read_versions};
use ndn_notice::Contexts;
use ndn_object::Net;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_refusal::Refused;
use ndn_security::cert_name::key_name_of;
use ndn_security::self_certifying::{Genesis, self_certifying_digest};
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_security::{KeyRole, Keyring, SignedTrustContext};
use ndn_sync::{DataStore, StoreOp};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::refusal;
use crate::service::ASK_FOR;
use crate::store::record;

/// How long after a round in which nobody had a context the next one begins: at first, and at
/// most.
const PAUSE: Duration = Duration::from_secs(1);
const PAUSE_MAX: Duration = Duration::from_secs(60);

fn keyword() -> NameComponent {
    NameComponent::keyword(Bytes::from_static(TRUST_CONTEXT_KEYWORD))
}

/// The person whose context `name` names, and the version, if it names one.
fn person_of(name: &Name) -> Option<(Name, Option<u64>)> {
    let c = name.components();
    let at = c.iter().position(|x| *x == keyword())?;
    let person = Name::from_components(c[..at].iter().cloned());
    Some((person, c.last().and_then(|v| v.as_version())))
}

/// `wires`, each opened, by person and version.
fn by_person(wires: &[Bytes]) -> BTreeMap<Name, BTreeMap<u64, (Arc<SignedTrustContext>, Data)>> {
    let mut out: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    for wire in wires {
        let opened = Data::decode(wire.clone())
            .map_err(|e| e.to_string())
            .and_then(|data| {
                let (ctx, _) = ndn_cert::open_signed_context(&data).map_err(|e| e.to_string())?;
                Ok((Arc::new(ctx), data))
            });
        match opened {
            Ok((ctx, data)) => {
                let of = out.entry(ctx.namespace().clone()).or_default();
                of.insert(ctx.version(), (ctx, data));
            }
            Err(why) => tracing::warn!(why, "a trust context kept here is damaged"),
        }
    }
    out
}

/// Take the newest of `versions`, which this device or its agent checked, unless a newer one is
/// held. Which recovery kits count there is told by how each came, in the order of the versions,
/// `start` the one the history starts with if it isn't the first.
async fn take(
    keyring: &Keyring,
    versions: &BTreeMap<u64, (Arc<SignedTrustContext>, Data)>,
    start: Option<u64>,
) -> Result<(), String> {
    let Some((version, (newest, _))) = versions.last_key_value() else {
        return Ok(());
    };
    let person = newest.namespace();
    let before = keyring.held(person);
    let later = |v: &u64| before.as_ref().is_none_or(|h| h.version() < *v);
    let new = versions.iter().filter(|(v, _)| later(v));
    let new = new.map(|(_, (ctx, data))| (&**ctx, data));
    ndn_cert::judge_in_order(before.as_deref(), new, start);
    while let Some(held) = keyring.held(person).filter(|h| h.version() < *version) {
        match keyring.adopt_update_from(&held, Arc::clone(newest)) {
            Ok(()) => return Ok(()),
            // Another one was taken meanwhile.
            Err(Some(_)) => {}
            Err(None) => break,
        }
    }
    if keyring.held(person).is_some() {
        return Ok(());
    }
    if !matches!(self_certifying_digest(person), Ok(Some(_))) {
        return keyring.adopt(Arc::clone(newest)).map_err(|e| e.to_string());
    }
    let first = versions
        .get(&1)
        .ok_or("its first version, which its name proves, is not here")?;
    let genesis = Genesis::open_stored(&first.1)
        .await
        .map_err(|e| e.to_string())?;
    keyring
        .adopt_genesis(&genesis, Arc::clone(newest))
        .map_err(|e| e.to_string())
}

/// The device keys of `person` that `newer` revokes and `held` doesn't.
fn newly_revoked(
    person: &Name,
    held: &SignedTrustContext,
    newer: &SignedTrustContext,
) -> Vec<Name> {
    let keys = newer.revocations().iter().filter(|k| !held.is_revoked(k));
    let of_device = |k: &&Name| ndn_cert::roles::parse_device_key(person, k).is_some();
    keys.filter(of_device).cloned().collect()
}

/// Whether a recovery made `next`, the version after `held`: it revokes the root `held` had.
fn is_recovery(held: &SignedTrustContext, next: &SignedTrustContext) -> bool {
    let mut anchors = held.anchors().iter();
    anchors.any(|a| {
        let key = key_name_of(a.key());
        next.is_revoked(&key) && !held.has_key_role(&key, KeyRole::RECOVERY_ANCHOR)
    })
}

/// The own version `newest`, which isn't taken, and the one held.
#[derive(Clone)]
pub(crate) struct NotTaken {
    held: Arc<SignedTrustContext>,
    pub(crate) newest: Arc<SignedTrustContext>,
    wire: Bytes,
}

/// The versions between two, by name.
struct Between<'a> {
    from: From<'a>,
    newest: (u64, Bytes),
    until: tokio::time::Instant,
}

impl VersionSource for Between<'_> {
    async fn fetch(&mut self, at: u64, _: &SignedTrustContext) -> Result<Data, Unfetched> {
        if at == self.newest.0 {
            let newest = Data::decode(self.newest.1.clone());
            return newest.map_err(|e| Unfetched::Missing(e.to_string()));
        }
        if tokio::time::Instant::now() >= self.until {
            return Err(Unfetched::MissingUntil {
                next: u64::MAX,
                reason: "it took too long".into(),
            });
        }
        let name = ndn_cert::rdr_prefix(self.from.person).append_version(at);
        let got = ndn_cert::fetch_versioned_context(&mut self.from, &name).await;
        got.map_err(|e| Unfetched::Missing(e.to_string()))
    }
}

/// What revoked the keys that a version of the own context revokes.
#[derive(Default)]
pub(crate) struct Revokers {
    /// By a recovery, or by a version that one may lie before.
    pub(crate) perhaps: BTreeSet<Name>,
    /// By a recovery.
    pub(crate) recovery: BTreeSet<Name>,
}

/// `/localhost/ndn-data/treated/<key>`: what this key's loss tears here was mended.
fn treated_at(key: &Name) -> Name {
    record("treated").append_component(NameComponent::generic(key.encode_to_tlv()))
}

/// `/localhost/ndn-data/starts/<person>`: the version of their context whose recovery kits all
/// count here, however they came, as eight octets.
fn start_at(person: &Name) -> Name {
    record("starts").append_component(NameComponent::generic(person.encode_to_tlv()))
}

/// Say of the contexts kept in `store` by a program that didn't know of starts where each begins:
/// once, before anything newer is taken ([`ndn_cert::first_kits_after_a_gap`]).
async fn settle(store: &Arc<dyn DataStore>) -> Result<(), Refused> {
    let settled = record("starts");
    if store.get(&settled).is_some() {
        return Ok(());
    }
    let kept = store.scan_under(&record("context"), 0);
    let kept: Vec<Bytes> = kept.into_iter().map(|(_, wire)| wire).collect();
    let mut ops = Vec::new();
    for (person, versions) in by_person(&kept) {
        let at = start_at(&person);
        let first = ndn_cert::first_kits_after_a_gap(versions.values().map(|(ctx, _)| &**ctx));
        if let Some(version) = first.filter(|_| store.get(&at).is_none()) {
            let version = Bytes::copy_from_slice(&version.to_be_bytes());
            ops.push(StoreOp::Insert(at, version));
        }
    }
    ops.push(StoreOp::Insert(settled, Bytes::from_static(&[1])));
    store.apply(ops);
    crate::store::sync(store).await
}

/// At least which version is wanted, and who may have it.
type Wanted = (Option<u64>, Vec<Name>);

/// The contexts of the persons this service meets.
pub(crate) struct Persons {
    me: Weak<Persons>,
    /// The own person, and this device's key.
    own: Name,
    key: Name,
    /// The own keys whose loss is mended, or about to be by whoever revokes them.
    treated: Mutex<BTreeSet<Name>>,
    /// A version of the own context revokes this device's key.
    removed: Mutex<Option<NotTaken>>,
    /// A version of the own context that revokes keys whose loss isn't mended yet.
    back: Mutex<Option<(Arc<SignedTrustContext>, Bytes)>>,
    /// There may be one.
    pub(crate) comes: Notify,
    keyring: Arc<Keyring>,
    store: Arc<dyn DataStore>,
    net: Net,
    /// Of the persons the agent keeps.
    agents: Mutex<BTreeMap<Name, Vec<Bytes>>>,
    /// The first version of everybody the agent told of in this run: without it nobody is taken
    /// again after a restart.
    firsts: Mutex<BTreeMap<Name, Bytes>>,
    /// Wanted, and who may have it, the likeliest first.
    wanted: Mutex<BTreeMap<Name, Wanted>>,
    /// Somebody else may have one that is wanted.
    news: Notify,
    /// Ticks when another version may be held.
    moved: watch::Sender<u64>,
    stop: CancellationToken,
}

impl Persons {
    /// The contexts kept in `store`, with what the agent keeps (`agents`). Refused without the
    /// context of `me`. `expected`: the own keys that are being revoked by an earlier run's
    /// agent.
    pub(crate) async fn open(
        keyring: Arc<Keyring>,
        store: Arc<dyn DataStore>,
        net: Net,
        agents: &[Bytes],
        me: &crate::Me,
        expected: Vec<Name>,
        stop: CancellationToken,
    ) -> Result<Arc<Persons>, Refused> {
        settle(&store).await?;
        let mut treated: BTreeSet<Name> = expected.into_iter().collect();
        for (at, _) in store.scan_under(&record("treated"), 0) {
            let key = at.components().last().map(|c| c.value.clone());
            treated.extend(key.and_then(|k| Name::decode_from_tlv(k).ok()));
        }
        // As it was held last: what a newer one revokes is mended first.
        if let Some(kept) = store.get(&record("own")) {
            let of = |wires: &[Bytes]| by_person(wires).remove(&me.person).unwrap_or_default();
            let mut versions = of(&[kept]);
            if let Some(last) = versions.keys().next().copied() {
                versions.extend(of(agents).into_iter().filter(|(v, _)| *v < last));
                if let Err(why) = take(&keyring, &versions, None).await {
                    tracing::warn!(
                        why,
                        "the own trust context as it was held last is not taken"
                    );
                }
            }
        }
        let me_name = &me.person;
        let persons = Arc::new_cyclic(|weak| Persons {
            me: weak.clone(),
            own: me.person.clone(),
            key: me.key.clone(),
            treated: Mutex::new(treated),
            removed: Mutex::default(),
            back: Mutex::default(),
            comes: Notify::new(),
            keyring,
            store,
            net,
            agents: Mutex::default(),
            firsts: Mutex::default(),
            wanted: Mutex::default(),
            news: Notify::new(),
            moved: watch::Sender::new(0),
            stop,
        });
        persons.told(agents).await;
        let kept = persons.store.scan_under(&record("context"), 0);
        let kept: Vec<Bytes> = kept.into_iter().map(|(_, wire)| wire).collect();
        for (person, versions) in by_person(&kept) {
            let start = persons.store.get(&start_at(&person));
            let start = start.and_then(|v| Some(u64::from_be_bytes(v[..].try_into().ok()?)));
            if let Err(why) = take(&persons.keyring, &versions, start).await {
                tracing::warn!(%person, why, "a kept trust context is not taken; it is asked for again when it is needed");
            }
        }
        if persons.keyring.held(me_name).is_none() {
            return Err(refusal::agent_unfit(format_args!(
                "the agent gives no trust context of {me_name}, whose collections these are"
            )));
        }
        Ok(persons)
    }

    /// The agent keeps `wires` now.
    pub(crate) async fn told(&self, wires: &[Bytes]) {
        let all = by_person(wires);
        let firsts = (all.iter()).filter_map(|(person, v)| {
            let (_, data) = v.get(&1)?;
            Some((person.clone(), data.raw().clone()))
        });
        self.firsts.lock().extend(firsts);
        // The agent's versions of a person only go on, unless they said that another line is
        // theirs: what is held of the old one goes, whoever brought it.
        for (person, versions) in all.iter().filter(|(person, _)| **person != self.own) {
            let before = self.agents.lock().get(person).cloned().unwrap_or_default();
            let last = |wires: &[Bytes]| {
                let data = wires.last().and_then(|w| Data::decode(w.clone()).ok())?;
                Some((person_of(&data.name)?.1?, data.raw().clone()))
            };
            let now = versions.last_key_value();
            let replaced = last(&before)
                .zip(now)
                .is_some_and(|((v, wire), (n, (_, data)))| {
                    v > *n || (v == *n && wire != *data.raw())
                });
            if replaced {
                let kept = record("context");
                let kept = kept.append_component(NameComponent::generic(person.encode_to_tlv()));
                for (at, _) in self.store.scan_under(&kept, 0) {
                    self.store.remove(&at);
                }
                self.store.remove(&start_at(person));
                self.keyring.forget(person);
            }
        }
        *self.agents.lock() = (all.iter())
            .map(|(person, v)| {
                let wires = v.values().map(|(_, data)| data.raw().clone());
                (person.clone(), wires.collect())
            })
            .collect();
        for (person, versions) in all {
            let taken = match person == self.own {
                true => self.take_own(versions).await,
                false => take(&self.keyring, &versions, None).await,
            };
            if let Err(why) = taken {
                tracing::warn!(%person, why, "a trust context of the agent's is not taken");
            }
        }
        self.moved.send_modify(|n| *n += 1);
    }

    /// Take the newest of the own versions, unless it revokes a key whose loss is to be mended
    /// first ([`held_back`](Self::held_back)).
    async fn take_own(
        &self,
        versions: BTreeMap<u64, (Arc<SignedTrustContext>, Data)>,
    ) -> Result<(), String> {
        let Some((_, (newest, data))) = versions.last_key_value() else {
            return Ok(());
        };
        let (newest, wire) = (Arc::clone(newest), data.raw().clone());
        // With it the rules this device signed would go from the disk. Opened anew with another
        // key, it signs them anew first.
        if newest.is_revoked(&self.key)
            && let Some(held) = self.keyring.held(&self.own)
        {
            *self.removed.lock() = Some(NotTaken { held, newest, wire });
            self.comes.notify_one();
            return Ok(());
        }
        if !self.untreated(&newest).is_empty() {
            self.trusts_already(&newest);
            *self.back.lock() = Some((newest, wire));
            self.comes.notify_one();
            return Ok(());
        }
        take(&self.keyring, &versions, None).await?;
        if self.keyring.held(&self.own).map(|c| c.version()) == Some(newest.version()) {
            self.store.insert(record("own"), wire);
        }
        Ok(())
    }

    /// Whom `newer` trusts is trusted from now on, though what it revokes waits: after a recovery
    /// this device's own certificate rests on the new root alone, and what is mended is signed
    /// with that key.
    fn trusts_already(&self, newer: &SignedTrustContext) {
        let Some(held) = self.keyring.held(&self.own) else {
            return;
        };
        for anchor in newer.anchors().iter() {
            if !held.is_anchor(anchor.key()) && !held.is_revoked(anchor.key()) {
                held.add_anchor(anchor.value().clone());
            }
        }
    }

    /// The device keys of this person that `newer` revokes, whose loss is to be mended before it
    /// is taken.
    pub(crate) fn untreated(&self, newer: &SignedTrustContext) -> Vec<Name> {
        let Some(held) = self.keyring.held(&self.own) else {
            return Vec::new();
        };
        if newer.version() <= held.version() {
            return Vec::new();
        }
        let treated = self.treated.lock();
        let mut keys = newly_revoked(&self.own, &held, newer);
        keys.retain(|k| !treated.contains(k));
        keys
    }

    /// The version that says that this device is none of the person's any more.
    pub(crate) fn removed(&self) -> Option<NotTaken> {
        self.removed.lock().clone()
    }

    /// Which of the keys that the own version waiting revokes a recovery revoked.
    pub(crate) async fn revokers_of_held_back(&self) -> Revokers {
        let back = self.back.lock().clone();
        let held = self.keyring.held(&self.own);
        let (Some((newest, wire)), Some(held)) = (back, held) else {
            return Revokers::default();
        };
        self.revokers(&NotTaken { held, newest, wire }).await
    }

    /// By which version each key was revoked first: the ones between are asked for by name. A
    /// key counts as revoked by a recovery only if none is missing right before that one.
    pub(crate) async fn revokers(&self, of: &NotTaken) -> Revokers {
        let mut between = Between {
            from: From {
                net: &self.net,
                holder: None,
                person: &self.own,
                gave: false,
            },
            newest: (of.newest.version(), of.wire.clone()),
            until: tokio::time::Instant::now() + ndn_cert::MAX_CATCH_UP_TIME,
        };
        let versions = of.held.version() + 1..=of.newest.version();
        let mut out = Revokers::default();
        let walk = read_versions(&of.held, versions, &mut between);
        let steps = match self.stop.run_until_cancelled(walk).await {
            Some(Ok(walk)) => walk.steps,
            Some(Err(e)) => {
                tracing::debug!(why = %e, "the own trust contexts between aren't here");
                return out;
            }
            None => return out,
        };
        let mut before = &of.held;
        for step in &steps {
            let next = &step.context;
            if is_recovery(before, next) {
                let new = next.revocations().iter().map(key_name_of);
                let new: Vec<Name> = new.filter(|key| !before.is_revoked(key)).collect();
                if next.version() == before.version() + 1 {
                    out.recovery.extend(new.iter().cloned());
                }
                out.perhaps.extend(new);
            }
            before = next;
        }
        out
    }

    /// The own version that waits, if one does.
    pub(crate) fn held_back(&self) -> Option<Arc<SignedTrustContext>> {
        self.back.lock().as_ref().map(|(ctx, _)| Arc::clone(ctx))
    }

    /// `keys` are about to be revoked by somebody who has their loss mended first, or won't be.
    pub(crate) fn expects(&self, keys: &[Name], on: bool) {
        let mut treated = self.treated.lock();
        for key in keys {
            match on {
                true => treated.insert(key.clone()),
                false => self.store.get(&treated_at(key)).is_none() && treated.remove(key),
            };
        }
    }

    /// The loss of `keys` is mended, for good: what waited for that is taken.
    pub(crate) async fn treated(&self, keys: &[Name]) -> Result<(), Refused> {
        for key in keys {
            self.store.insert(treated_at(key), Bytes::from_static(&[1]));
        }
        crate::store::sync(&self.store).await?;
        self.expects(keys, true);
        let waits = self.back.lock().take();
        if let Some((_, wire)) = waits {
            let first = self.firsts.lock().get(&self.own).cloned();
            let wires: Vec<Bytes> = first.into_iter().chain([wire]).collect();
            let versions = by_person(&wires).remove(&self.own).unwrap_or_default();
            if let Err(why) = self.take_own(versions).await {
                tracing::warn!(why, "the own trust context is not taken");
            }
            self.moved.send_modify(|n| *n += 1);
        }
        Ok(())
    }

    /// Ticks when another version of somebody's context may be held.
    pub(crate) fn moved(&self) -> watch::Receiver<u64> {
        self.moved.subscribe()
    }

    /// Keep the versions that were just adopted.
    fn keep<'a>(&self, versions: impl Iterator<Item = (&'a Arc<SignedTrustContext>, &'a Data)>) {
        let at = |person: &Name, version: u64| {
            record("context")
                .append_component(NameComponent::generic(person.encode_to_tlv()))
                .append(version.to_be_bytes())
        };
        let mut ops = Vec::new();
        for (ctx, data) in versions {
            let person = ctx.namespace();
            // The first version, if the agent had it: before those that rest on it.
            if ops.is_empty()
                && let Some(first) = self.firsts.lock().get(person)
            {
                ops.push(StoreOp::Insert(at(person, 1), first.clone()));
            }
            ops.push(StoreOp::Insert(
                at(person, ctx.version()),
                data.raw().clone(),
            ));
            // Those before it lead to it, and say nothing of the kits.
            if ctx.starts_history() {
                let version = Bytes::copy_from_slice(&ctx.version().to_be_bytes());
                ops.push(StoreOp::Insert(start_at(person), version));
            }
        }
        self.store.apply(ops);
        self.moved.send_modify(|n| *n += 1);
    }

    /// The versions of `person`'s context kept here, the oldest first.
    pub(crate) fn versions(&self, person: &Name) -> Vec<Data> {
        let part = NameComponent::generic(person.encode_to_tlv());
        let kept = self
            .store
            .scan_under(&record("context").append_component(part), 0);
        let wires = kept.into_iter().map(|(_, wire)| wire);
        let first = self.firsts.lock().get(person).cloned();
        let all: Vec<Bytes> = first.into_iter().chain(wires).collect();
        let of = by_person(&all).remove(person).unwrap_or_default();
        of.into_values().map(|(_, data)| data).collect()
    }

    /// Hold `person`'s context no more, unless the agent or this service keeps it.
    pub(crate) async fn forget(&self, person: &Name) {
        let mut moved = self.moved();
        while self.of_agent(person) {
            if moved.changed().await.is_err() {
                return;
            }
        }
        if self.held(person).is_empty() {
            self.keyring.forget(person);
        }
    }

    /// Whether the agent keeps `person`'s context.
    pub(crate) fn of_agent(&self, person: &Name) -> bool {
        self.agents.lock().contains_key(person)
    }

    /// Returns once `version` of `person`'s context is held, or a newer one.
    pub(crate) async fn arrived(&self, person: &Name, version: u64) {
        let mut moved = self.moved();
        while !self.has(person, Some(version)) {
            if moved.changed().await.is_err() {
                return;
            }
        }
    }

    /// The newest version of `person`'s context, as the network gives it now; held from then on,
    /// unless a newer one is.
    pub(crate) async fn refresh(&self, person: &Name) -> Result<u64, Refused> {
        let mut from = From {
            net: &self.net,
            holder: None,
            person,
            gave: false,
        };
        if self.keyring.held(person).is_none() {
            let got = ndn_cert::adopt_by_name(&self.keyring, None, &mut from, person, None).await;
            let a = got.map_err(|e| refusal::not_fresh(person, e))?;
            let earlier = a.earlier.iter().map(|s| (&s.context, &s.data));
            self.keep(earlier.chain([(&a.context, &a.data)]));
            return Ok(a.context.version());
        }
        match ndn_cert::refresh_context(&self.keyring, None, &mut from, person).await {
            Ok(ContextRefresh::Current { version }) => Ok(version),
            Ok(ContextRefresh::UpstreamOlder { offered, .. }) => Ok(offered),
            Ok(ContextRefresh::Updated(u)) => {
                let walked = u.walked.iter().map(|s| (&s.context, &s.data));
                self.keep(walked.chain([(&u.context, &u.data)]));
                Ok(u.context.version())
            }
            Err(e) => Err(refusal::not_fresh(person, e)),
        }
    }

    /// Whether the version that is wanted of `person`'s context is held.
    fn has(&self, person: &Name, version: Option<u64>) -> bool {
        (self.keyring.held(person)).is_some_and(|h| version.is_none_or(|v| v <= h.version()))
    }

    /// Ask whoever may have `person`'s context, one after the other, then the network.
    pub(crate) async fn round(&self, person: &Name, sources: Vec<Name>) {
        for holder in sources.into_iter().map(Some).chain([None]) {
            let mut from = From {
                net: &self.net,
                holder,
                person,
                gave: false,
            };
            match ndn_cert::adopt_by_name(&self.keyring, None, &mut from, person, None).await {
                Ok(a) => {
                    let earlier = a.earlier.iter().map(|s| (&s.context, &s.data));
                    self.keep(earlier.chain([(&a.context, &a.data)]));
                    let wanted = (self.wanted.lock().get(person)).and_then(|(v, _)| *v);
                    if self.has(person, wanted) {
                        return;
                    }
                }
                Err(e) => tracing::debug!(%person, why = %e, "no trust context from there"),
            }
        }
    }

    /// Ask for `person`'s context until it is here.
    async fn fetch(self: Arc<Self>, person: Name) {
        let mut pause = PAUSE;
        loop {
            let news = self.news.notified();
            let wanted = self.wanted.lock().get(&person).cloned();
            let Some((version, sources)) = wanted else {
                return;
            };
            if !self.has(&person, version) {
                let round = self.round(&person, sources);
                if self.stop.run_until_cancelled(round).await.is_none() {
                    return;
                }
            }
            {
                let mut wanted = self.wanted.lock();
                let version = wanted.get(&person).and_then(|(v, _)| *v);
                if self.has(&person, version) {
                    wanted.remove(&person);
                    return;
                }
            }
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = news => {}
                () = tokio::time::sleep(pause) => pause = (pause * 2).min(PAUSE_MAX),
            }
        }
    }
}

impl Contexts for Persons {
    fn want(&self, name: &Name, sources: Vec<Name>) {
        let Some((person, version)) = person_of(name) else {
            return;
        };
        // Newer versions of those the agent keeps come from there.
        if self.has(&person, version) || self.of_agent(&person) {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        {
            let mut wanted = self.wanted.lock();
            if let Some((v, of)) = wanted.get_mut(&person) {
                *v = version.max(*v);
                if *of != sources {
                    *of = sources;
                    self.news.notify_waiters();
                }
                return;
            }
            wanted.insert(person.clone(), (version, sources));
        }
        tokio::spawn(me.fetch(person));
    }

    fn held(&self, person: &Name) -> Vec<Bytes> {
        if let Some(of) = self.agents.lock().get(person) {
            return of.clone();
        }
        let under =
            record("context").append_component(NameComponent::generic(person.encode_to_tlv()));
        let kept = self.store.scan_under(&under, 0);
        kept.into_iter().map(|(_, wire)| wire).collect()
    }
}

/// How often who gave something already is asked for one packet, and how long after a refusal
/// again: a forwarder holds back what is repeated at once.
const ASKS: usize = 4;
const AGAIN: Duration = Duration::from_millis(250);

/// `person`'s trust context as `holder` has it, or as the network gives it.
struct From<'a> {
    net: &'a Net,
    holder: Option<Name>,
    person: &'a Name,
    /// Whether it gave anything yet. It takes several packets: one that is lost on the way from
    /// somebody who is there is asked for again, or it all begins anew at the next round.
    gave: bool,
}

impl CaExchange for From<'_> {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let mut left = if self.gave { ASKS } else { 1 };
        loop {
            left -= 1;
            match self.ask(interest.clone()).await {
                Ok(data) => {
                    self.gave = true;
                    return Ok(data);
                }
                Err(e) if left == 0 => return Err(e),
                Err(_) => tokio::time::sleep(AGAIN).await,
            }
        }
    }
}

impl From<'_> {
    async fn ask(&self, interest: Bytes) -> Result<Data, CertError> {
        let failed = |e: &dyn std::fmt::Display| CertError::Transport(e.to_string());
        let ask = Interest::decode(interest).map_err(|e| failed(&e))?;
        let Some(holder) = &self.holder else {
            // The same octets sent again are a loop to a forwarder, by their nonce.
            let (s, mut again) = (ask.selectors(), InterestBuilder::new((*ask.name).clone()));
            again = again.lifetime(ask.lifetime().unwrap_or(ASK_FOR));
            if s.can_be_prefix {
                again = again.can_be_prefix();
            }
            if s.must_be_fresh {
                again = again.must_be_fresh();
            }
            let got = self.net.express(again.build()).await;
            return Data::decode(got.map_err(|e| failed(&e.why))?).map_err(|e| failed(&e));
        };
        let newest = self.person.clone().append_component(keyword());
        let by_name = (ask.name.components().last()).is_some_and(|c| c.as_version().is_some());
        let of = if by_name { &*ask.name } else { &newest };
        let copy = self.net.fetch_held(holder, of, None).await;
        let copy = Data::decode(copy.map_err(|e| failed(&e.why))?).map_err(|e| failed(&e))?;
        if by_name {
            return Ok(copy);
        }
        // Which version is the newest is asked under a name of its own; a digest signs the answer.
        let pointer = DataBuilder::new((*ask.name).clone(), &copy.name.encode_to_tlv());
        Data::decode(pointer.sign_digest_sha256()).map_err(|e| failed(&e))
    }
}
