//! The trust contexts the service judges by: those the agent keeps, and those of people who only
//! write in a followed collection. The latter are taken by name from their first version on, asked
//! first of whoever gave the notice, and kept as packets under
//! `/localhost/ndn-data/context/<person>/<version>`.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::{CaExchange, CertError, ContextRefresh};
use ndn_notice::Contexts;
use ndn_object::Net;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_refusal::Refused;
use ndn_security::self_certifying::{Genesis, self_certifying_digest};
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_security::{Keyring, SignedTrustContext};
use ndn_sync::{DataStore, StoreOp};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::refusal;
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
/// held.
async fn take(
    keyring: &Keyring,
    versions: &BTreeMap<u64, (Arc<SignedTrustContext>, Data)>,
) -> Result<(), String> {
    let Some((version, (newest, _))) = versions.last_key_value() else {
        return Ok(());
    };
    let person = newest.namespace();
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

/// At least which version is wanted, and who may have it.
type Wanted = (Option<u64>, Vec<Name>);

/// The contexts of the persons this service meets.
pub(crate) struct Persons {
    me: Weak<Persons>,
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
    /// context of `me`.
    pub(crate) async fn open(
        keyring: Arc<Keyring>,
        store: Arc<dyn DataStore>,
        net: Net,
        agents: &[Bytes],
        me: &Name,
        stop: CancellationToken,
    ) -> Result<Arc<Persons>, Refused> {
        let persons = Arc::new_cyclic(|weak| Persons {
            me: weak.clone(),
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
            if let Err(why) = take(&persons.keyring, &versions).await {
                tracing::warn!(%person, why, "a kept trust context is not taken; it is asked for again when it is needed");
            }
        }
        if persons.keyring.held(me).is_none() {
            return Err(refusal::agent_unfit(format_args!(
                "the agent gives no trust context of {me}, whose collections these are"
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
        *self.agents.lock() = (all.iter())
            .map(|(person, v)| {
                let wires = v.values().map(|(_, data)| data.raw().clone());
                (person.clone(), wires.collect())
            })
            .collect();
        for (person, versions) in all {
            if let Err(why) = take(&self.keyring, &versions).await {
                tracing::warn!(%person, why, "a trust context of the agent's is not taken");
            }
        }
        self.moved.send_modify(|n| *n += 1);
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
        }
        self.store.apply(ops);
        self.moved.send_modify(|n| *n += 1);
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
    async fn round(&self, person: &Name, sources: Vec<Name>) {
        for holder in sources.into_iter().map(Some).chain([None]) {
            let mut from = From {
                net: &self.net,
                holder,
                person,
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

/// `person`'s trust context as `holder` has it, or as the network gives it.
struct From<'a> {
    net: &'a Net,
    holder: Option<Name>,
    person: &'a Name,
}

impl CaExchange for From<'_> {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let failed = |e: &dyn std::fmt::Display| CertError::Transport(e.to_string());
        let Some(holder) = &self.holder else {
            let got = self.net.express(interest).await;
            return Data::decode(got.map_err(|e| failed(&e.why))?).map_err(|e| failed(&e));
        };
        let ask = Interest::decode(interest).map_err(|e| failed(&e))?;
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
