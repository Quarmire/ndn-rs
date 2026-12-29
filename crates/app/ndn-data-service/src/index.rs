//! The list of a person's collections, which their devices keep for each other so that each
//! collection appears on all of them (`docs/specs/data-service.md`, §7e). It is a private
//! collection itself; no program names it, and no guest device follows it.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::Opened;
use ndn_cert::{Role, roles};
use ndn_channel::Core as _;
use ndn_data_client::Sharing;
use ndn_notice::Changed;
use ndn_object::{ObjectRoot, VersionName, envelope};
use ndn_packet::fields::{FieldError, Fields, write_flag, write_name, write_names, write_number};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{PolicyId, Verdict};
use ndn_refusal::Refused;
use ndn_security::FOLLOWED_GROUPS_MAX;
use ndn_tlv::TlvWriter;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::apps::Caller;
use crate::duties::Pace;
use crate::feed::Changes;
use crate::make::id_of;
use crate::refusal;
use crate::service::Parts;
use crate::store::record;

/// How long a device that has something to enter waits for another's list before it makes one.
const COMES_WITHIN: Duration = Duration::from_secs(10);
/// How long after a try that failed the next is made: at first, and at most.
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(600);
/// How long after an entry was written it is written again if it doesn't count: at first, and at
/// most.
const AGAIN: Duration = Duration::from_secs(60);
const AGAIN_MAX: Duration = Duration::from_secs(3_600);

fn root_of(person: &Name) -> ObjectRoot {
    ObjectRoot::derived(person, b"ndn-data/index/1")
}

/// Whether `p` is where a person's devices list their collections. No program names it.
pub(crate) fn is_index(p: &PolicyId) -> bool {
    let first = p.pid.components().first();
    first.is_some_and(|c| c.value[..] == root_of(&p.owner).0)
}

/// Where `device` enters `p`: each at a path of its own, so that what one entered is mended like
/// anything else it wrote once it is removed, whatever others enter.
fn path_of(p: &PolicyId, device: &Name) -> Name {
    use std::fmt::Write as _;
    let mut digest = Sha256::new();
    digest.update(p.prefix().encode_to_tlv());
    digest.update(device.encode_to_tlv());
    let digest = digest.finalize();
    let hex = digest[..16].iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    });
    Name::root().append(hex)
}

const COLLECTION: u64 = 0x81;
const FROM: u64 = 0x83;
const TURN: u64 = 0x85;
const LEFT: u64 = 0x87;
/// So many entries one may rest on: more than the person has devices.
const FROM_MAX: usize = 32;

/// Whether the person has a collection or left it: the greatest said by any device holds. Each
/// time it is joined after it was left, the turn rises by one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Word {
    turn: u64,
    left: bool,
}

/// Where the last word said on this device about `p` is.
fn word_at(p: &PolicyId) -> Name {
    record("word").append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

impl Word {
    fn write(self, w: &mut TlvWriter) {
        write_number(w, TURN, self.turn);
        write_flag(w, LEFT, self.left);
    }

    fn read(f: &mut Fields) -> Result<Word, FieldError> {
        Ok(Word {
            turn: f.number(TURN)?,
            left: f.flag(LEFT)?,
        })
    }

    fn decode(kept: Bytes) -> Result<Word, FieldError> {
        let mut f = Fields::read(kept)?;
        let word = Word::read(&mut f)?;
        f.end(TURN..=LEFT)?;
        Ok(word)
    }
}

/// What a value in the list says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    p: PolicyId,
    word: Word,
    /// The versions this device found it by, each resting on the ones before; none, if it made or
    /// joined the collection. The entry counts only while all of them do: writing again what
    /// another device entered doesn't vouch for it.
    from: Vec<Name>,
}

impl Entry {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        write_name(&mut w, COLLECTION, &self.p.prefix());
        write_names(&mut w, FROM, &self.from);
        self.word.write(&mut w);
        w.finish()
    }

    /// `None` for what is no entry.
    fn decode(value: Bytes) -> Option<Entry> {
        let mut f = Fields::read(value).ok()?;
        let p = PolicyId::of_prefix(&f.name(COLLECTION).ok()?)?;
        let from: Vec<Name> = f.names(FROM).ok()?;
        let word = Word::read(&mut f).ok()?;
        f.end(COLLECTION..=LEFT).ok()?;
        let is = !is_index(&p) && from.len() <= FROM_MAX;
        is.then_some(Entry { p, word, from })
    }
}

/// A version of the list that was opened: that never changes, only whether it counts.
struct Read {
    entry: Option<Entry>,
    /// The list of readers it is sealed for.
    acl: Option<Name>,
}

/// How a collection is entered.
#[derive(Clone, Debug, Default)]
struct Stands {
    word: Word,
    /// Some entry is sealed for everybody who can read the list now: also a device that was
    /// paired after the person's key changed.
    open: bool,
    /// What it is entered from when this device writes it again: the shortest way it knows.
    from: Option<Vec<Name>>,
}

fn sooner(a: Option<Instant>, b: Instant) -> Option<Instant> {
    Some(a.map_or(b, |a| a.min(b)))
}

/// Why a collection is kept here, as this run knows it.
#[derive(Default)]
pub(crate) struct Reasons {
    /// Made on this device.
    made: Mutex<BTreeSet<PolicyId>>,
    /// Asked for on this device in this run, whether anybody let the person in or not.
    asked: Mutex<BTreeSet<PolicyId>>,
    /// What was said on this device of those that were left or joined again.
    words: Mutex<BTreeMap<PolicyId, Word>>,
    /// Whose collections are being joined.
    joining: Mutex<Vec<Name>>,
    /// Named by the person's list, as far as that can be read.
    listed: Mutex<Option<BTreeMap<PolicyId, Stands>>>,
    /// Every version of the list that was opened.
    read: Mutex<HashMap<Name, Read>>,
}

impl Reasons {
    pub(crate) fn made(&self, p: &PolicyId) {
        self.made.lock().insert(p.clone());
    }

    pub(crate) fn asked(&self, p: &PolicyId) {
        self.asked.lock().insert(p.clone());
    }

    /// The word that holds of `p`, if any was said.
    fn word(&self, p: &PolicyId) -> Option<Word> {
        let listed = self.listed.lock();
        let listed = listed.as_ref().and_then(|all| all.get(p)).map(|s| s.word);
        listed.max(self.words.lock().get(p).copied())
    }

    /// Whether the person left `p`, on this device or another.
    pub(crate) fn is_left(&self, p: &PolicyId) -> bool {
        self.word(p).is_some_and(|w| w.left)
    }

    /// A collection of `owner`'s is being joined until what is returned is dropped.
    pub(crate) fn joins<'a>(&'a self, owner: &Name) -> impl Drop + use<'a> {
        struct Joining<'a>(&'a Mutex<Vec<Name>>, Name);
        impl Drop for Joining<'_> {
            fn drop(&mut self) {
                let mut all = self.0.lock();
                if let Some(i) = all.iter().position(|o| *o == self.1) {
                    all.swap_remove(i);
                }
            }
        }
        self.joining.lock().push(owner.clone());
        Joining(&self.joining, owner.clone())
    }

    pub(crate) fn is_joining(&self, p: &PolicyId) -> bool {
        self.joining.lock().contains(&p.owner)
    }

    /// Those only the person's list names, not this device.
    pub(crate) fn only_listed(&self) -> BTreeSet<PolicyId> {
        let mut all = self.listed();
        let (made, asked) = (self.made.lock(), self.asked.lock());
        all.retain(|p| !made.contains(p) && !asked.contains(p));
        all
    }

    fn listed(&self) -> BTreeSet<PolicyId> {
        let listed = self.listed.lock();
        let all = listed.iter().flatten();
        all.filter(|(_, s)| !s.word.left)
            .map(|(p, _)| p.clone())
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn lists(&self, p: &PolicyId) -> bool {
        self.listed
            .lock()
            .as_ref()
            .is_some_and(|all| all.get(p).is_some_and(|s| !s.word.left))
    }
}

/// What one run of the service knows of the list.
#[derive(Default)]
struct Keeping {
    /// The epoch at which it was read.
    read: Option<u64>,
    /// When this device makes a list, if none came.
    makes: Option<Instant>,
    /// The next try after one that failed.
    tried: Option<Pace>,
    /// When an entry of this device's may be written again.
    again: BTreeMap<(PolicyId, Word), Pace>,
}

impl Parts {
    /// This person's list, if this device keeps it: a guest device or a relay isn't told what
    /// the person has.
    pub(crate) fn index(&self) -> Option<PolicyId> {
        let (me, device) = (&self.me.person, &self.me.device);
        let role = roles::parse_device_identity(me, device)?.role;
        let own = matches!(role, Role::Admin | Role::Member);
        own.then(|| id_of(me, root_of(me).0, Sharing::Private))
    }

    /// Follow every collection the list names, and enter there every one this person made or was
    /// let into; for ever.
    pub(crate) async fn keep_index(me: Weak<Parts>, changes: Changes) {
        let mut keeping = Keeping::default();
        let (index, mut ticks, mut rounds) = {
            let Some(me) = me.upgrade() else { return };
            let Some(index) = me.index() else { return };
            (index, changes.ticks(), me.rounds.subscribe())
        };
        loop {
            let next = {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                rounds.borrow_and_update();
                let changed = match changes.take() {
                    Changed::All => true,
                    Changed::These(these) => these.iter().any(|(p, _)| *p == index),
                };
                keeping.see(&me, &index, changed).await
            };
            let next = async {
                match next {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = ticks.changed() => if r.is_err() { return },
                r = rounds.changed() => if r.is_err() { return },
                () = next => {}
            }
        }
    }

    /// What this device enters: [those](Self::to_enter), and what it said of any.
    fn to_say(&self) -> BTreeMap<PolicyId, Word> {
        let words = self.reasons.words.lock().clone();
        let mut all: BTreeMap<PolicyId, Word> = (self.to_enter().into_iter())
            .map(|p| (p, Word::default()))
            .collect();
        for (p, word) in words {
            if word.left || all.contains_key(&p) {
                all.insert(p, word);
            }
        }
        all
    }

    /// The collections this device made or joined itself. Of no other it can tell whether the
    /// person wanted it: who has a stolen device can write a collection's rules so that they name
    /// the person, or join one there.
    fn to_enter(&self) -> BTreeSet<PolicyId> {
        let mut all = self.reasons.made.lock().clone();
        all.extend(self.joined_here());
        all.retain(|p| !is_index(p) && !self.is_unfinished(p));
        all
    }

    pub(crate) fn joined_here(&self) -> BTreeSet<PolicyId> {
        let all = self.joins().map(|j| j.joined()).unwrap_or_default();
        all.into_iter().map(|j| j.joined.collection).collect()
    }

    /// Find those this device made in earlier runs: their first rules are its own. That it
    /// changed the rules of one says nothing.
    pub(crate) fn find_made(&self) {
        for (at, kept) in self.ds.scan_under(&record("word"), 0) {
            let last = at.components().last();
            let name = last.and_then(|c| Name::decode_from_tlv(c.value.clone()).ok());
            match (
                name.as_ref().and_then(PolicyId::of_prefix),
                Word::decode(kept),
            ) {
                (Some(p), Ok(word)) => _ = self.reasons.words.lock().insert(p, word),
                _ => tracing::warn!(%at, "a damaged record of what was left is passed over"),
            }
        }
        for p in self.policy.policies() {
            if p.owner != self.me.person {
                continue;
            }
            let first = |v: &VersionName| {
                let wire = self.objects.store().fetch(v.name()).ok().flatten();
                let read = wire.and_then(|wire| envelope(&wire).ok());
                read.is_some_and(|e| e.parents.is_empty())
            };
            let mut rules = self.policy.versions(&p, Some(&p.pid)).into_iter();
            if rules.any(|(v, s)| v.keyword() == b"pol" && s.device == self.me.device && first(&v))
            {
                self.reasons.made(&p);
            }
        }
    }

    /// Whether anything but its being here is a reason to keep `p`: the person's list names it, or
    /// this device made it, joined it or was asked for it. While the list can't be read, that it
    /// is here is one.
    pub(crate) fn is_wanted(&self, p: &PolicyId, joined: &BTreeSet<PolicyId>) -> bool {
        let of = |all: &Mutex<BTreeSet<PolicyId>>| all.lock().contains(p);
        if self.reasons.is_left(p) {
            return false;
        }
        let listed = self.reasons.listed.lock();
        is_index(p)
            || (listed.as_ref()).is_none_or(|all| all.get(p).is_some_and(|s| !s.word.left))
            || of(&self.reasons.made)
            || of(&self.reasons.asked)
            || joined.contains(p)
    }

    fn says(&self, p: &PolicyId, word: Word) {
        let mut w = TlvWriter::new();
        word.write(&mut w);
        self.ds.insert(word_at(p), w.finish());
        self.reasons.words.lock().insert(p.clone(), word);
    }

    /// The person wants `p`, also if they had left it.
    pub(crate) fn wants_again(&self, p: &PolicyId) {
        if let Some(word) = self.reasons.word(p).filter(|w| w.left) {
            let turn = word.turn.saturating_add(1);
            self.says(p, Word { turn, left: false });
        }
    }

    /// This person has `p`, another's, no more, on any device. What was read or written here
    /// stays.
    pub(crate) async fn leave(&self, p: &PolicyId) -> Result<(), Refused> {
        if p.owner == self.me.person {
            return Err(match is_index(p) {
                true => refusal::not_a_collection(),
                false => refusal::own_collection(),
            });
        }
        if !self.kept().contains(p) && !self.joined_here().contains(p) {
            return Err(refusal::not_a_collection());
        }
        // How often it was joined again: a word below that would count nowhere.
        self.read_index().await?;
        let turn = self.reasons.word(p).unwrap_or_default().turn;
        self.says(p, Word { turn, left: true });
        self.reasons.asked.lock().remove(p);
        self.joins()?.leave(p).await?;
        self.synced().await?;
        self.leave_unwanted().await?;
        self.follow_waiting().await;
        // The list says so next.
        self.feed.turn();
        Ok(())
    }

    /// Those of `all` that are [wanted](Self::is_wanted), in the order in which they get a place:
    /// the list, the person's own, those joined or asked for here, those whose rules name the
    /// person, the others, and last those that are no more than a name.
    pub(crate) async fn ranked(&self, all: Vec<PolicyId>) -> Vec<PolicyId> {
        let (joined, names) = (self.joined_here(), self.only_named());
        let mut out = Vec::with_capacity(all.len());
        for p in all.into_iter().filter(|p| self.is_wanted(p, &joined)) {
            let rank = if is_index(&p) {
                0
            } else if names.contains(&p) {
                5
            } else if p.owner == self.me.person {
                1
            } else if joined.contains(&p) || self.reasons.asked.lock().contains(&p) {
                2
            } else if self.listed(&p).await.contains(&self.me.person) {
                3
            } else {
                4
            };
            out.push((rank, p));
        }
        out.sort();
        out.into_iter().map(|(_, p)| p).collect()
    }

    /// The collections entered in `index`: by any version there that counts, whatever was written
    /// over it or removed it. So nobody takes one away, and what a stolen device entered goes when
    /// what it signed counts no more.
    async fn entries(&self, index: &PolicyId) -> Result<BTreeMap<PolicyId, Stands>, Refused> {
        let heads = self.policy.policy_heads(index).await?;
        if heads.is_empty() {
            return Err(refusal::on_hold());
        }
        let now: BTreeSet<Name> = heads.iter().filter_map(|h| self.policy.acl_of(h)).collect();
        // If the list opens, whatever of it doesn't now never will here.
        self.access.agreed(index).await?;
        // Whether each that counts is this device's own.
        let mut count = BTreeMap::new();
        for (v, signer) in self.policy.versions(index, None) {
            // However they came into the rules, nobody else's counts.
            if v.keyword() != b"obj"
                || v.writer() != self.me.person
                || !matches!(self.policy.judge(&v).await, Verdict::Valid)
            {
                continue;
            }
            if !self.reasons.read.lock().contains_key(v.name())
                && let Some(read) = self.reads(&v).await
            {
                self.reasons.read.lock().insert(v.name().clone(), read);
            }
            let own = signer.key_digest == self.objects.key_digest();
            count.insert(v.name().clone(), own);
        }
        let read = self.reasons.read.lock();
        let mut all: BTreeMap<PolicyId, Stands> = BTreeMap::new();
        for (v, own) in &count {
            let Some(Read {
                entry: Some(entry),
                acl,
            }) = read.get(v)
            else {
                continue;
            };
            if !entry.from.iter().all(|v| count.contains_key(v))
                || (entry.word.left && entry.p.owner == self.me.person)
            {
                continue;
            }
            let stands = all.entry(entry.p.clone()).or_default();
            match entry.word.cmp(&stands.word) {
                Ordering::Less => continue,
                Ordering::Equal => {}
                Ordering::Greater => {
                    *stands = Stands {
                        word: entry.word,
                        ..Stands::default()
                    }
                }
            }
            stands.open |= acl.as_ref().is_some_and(|acl| now.contains(acl));
            let mut from = entry.from.clone();
            // What this device wrote it need not find again.
            if !own {
                from.push(v.clone());
            }
            if stands.from.as_ref().is_none_or(|f| from.len() < f.len()) {
                stands.from = Some(from);
            }
        }
        Ok(all)
    }

    /// The version `v` of the list, if it can be opened.
    async fn reads(&self, v: &VersionName) -> Option<Read> {
        let Ok(Opened::Value(value)) = self.access.open_value(v).await else {
            return None;
        };
        let wire = self.objects.store().fetch(v.name()).ok()??;
        Some(Read {
            entry: Entry::decode(value),
            acl: envelope(&wire).ok()?.acl,
        })
    }

    /// The collections of others the list names, if it can be read.
    pub(crate) async fn others_listed(&self) -> BTreeSet<PolicyId> {
        let Some(index) = self.index() else {
            return BTreeSet::new();
        };
        let mut all = self.entries(&index).await.unwrap_or_default();
        all.retain(|p, stands| p.owner != self.me.person && !stands.word.left);
        all.into_keys().collect()
    }

    /// Read the list, if it is here and can be: what isn't wanted any more is known then.
    pub(crate) async fn read_index(&self) -> Result<(), Refused> {
        let Some(index) = self.index() else {
            return Ok(());
        };
        if self.policy.policies().contains(&index) {
            let entered = self.entries(&index).await?;
            *self.reasons.listed.lock() = Some(entered);
        }
        Ok(())
    }

    /// Whether this device can open what is sealed for its person.
    async fn has_own_key(&self) -> bool {
        if self.access.own_current().await.is_err() {
            self.fetch_key(&self.me.person).await;
        }
        let Ok(key) = self.access.own_current().await else {
            return false;
        };
        let tags = self.agent.tags(&key.public).await;
        tags.is_ok_and(|tags| !tags.is_empty())
    }

    async fn enter(self: &Arc<Self>, index: &PolicyId, entry: &Entry) -> Result<(), Refused> {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id)
            .map_err(|e| refusal::store_failed("the system's random source failed", e))?;
        let (who, path) = (&Caller::Service, path_of(&entry.p, &self.me.device));
        self.put(who, index, &path, &entry.encode(), &id, false)
            .await?;
        Ok(())
    }
}

impl Keeping {
    /// After a try that failed. When the next is made.
    fn failed(&mut self, what: &str, why: &str) -> Option<Instant> {
        tracing::debug!(why, "{what}; it is tried again");
        let first = Pace::first(RETRY);
        let next = self.tried.unwrap_or(first).later(RETRY_MAX);
        self.tried = Some(next);
        Some(next.next)
    }

    /// Do what is to be done now. When to look again, if nothing moves before.
    async fn see(&mut self, me: &Arc<Parts>, index: &PolicyId, changed: bool) -> Option<Instant> {
        if changed {
            self.read = None;
        }
        let made = me.policy.policies().contains(index);
        if made && let Err(e) = self.read(me, index).await {
            // What is missing of it ticks when it comes.
            tracing::debug!(why = %e.why, "the list of collections can't be read yet");
            return None;
        }
        if let Some(tried) = &self.tried
            && Instant::now() < tried.next
        {
            return Some(tried.next);
        }
        let mine = me.to_say();
        if !made {
            if mine.is_empty() {
                return None;
            }
            let at = *(self.makes).get_or_insert_with(|| Instant::now() + COMES_WITHIN);
            if Instant::now() < at {
                return Some(at);
            }
            // A device that was just paired gets the person's key later.
            if !me.has_own_key().await {
                return self.failed("no list of collections is made", "the key isn't here");
            }
            let root = root_of(&me.me.person).0;
            if let Err(e) = me.create(root, Sharing::Private).await {
                return self.failed("the list of collections isn't made", &e.why);
            }
        }
        let now = Instant::now();
        let mut next = None;
        let mut missing = Vec::new();
        let mut shut = me.reasons.listed.lock().clone().unwrap_or_default();
        let mut wanted: Vec<Entry> = Vec::new();
        for (p, word) in mine {
            let there = shut.get(&p);
            let word = match there {
                // Another device said more of it.
                Some(s) if s.word > word && s.word.left => continue,
                Some(s) => s.word.max(word),
                None => word,
            };
            if there.is_none_or(|s| s.word < word || !s.open) {
                let entry = Entry {
                    p: p.clone(),
                    word,
                    from: vec![],
                };
                wanted.push(entry);
            }
            shut.remove(&p);
        }
        shut.retain(|_, stands| !stands.open);
        // The others stay in the list as long as they can be read, which a device paired later
        // can't do.
        for (p, stands) in shut {
            let word = stands.word;
            let from = stands.from.unwrap_or_default();
            if from.len() > FROM_MAX {
                continue;
            }
            // Another's device is let do it first.
            if !from.is_empty() {
                let pace = || Pace::first(AGAIN).later(AGAIN_MAX);
                self.again.entry((p.clone(), word)).or_insert_with(pace);
            }
            wanted.push(Entry { p, word, from });
        }
        for entry in wanted {
            let at = (entry.p.clone(), entry.word);
            match self.again.get(&at).filter(|a| now < a.next) {
                Some(again) => next = sooner(next, again.next),
                None => missing.push(entry),
            }
        }
        if missing.is_empty() {
            self.tried = None;
            return next;
        }
        // Lists made apart become one, and one that names somebody goes, before more is sealed.
        if me.is_torn(index).await
            && let Err(e) = Arc::clone(me).mend_list(index).await
        {
            return self.failed("the list of collections isn't mended", &e.why);
        }
        for entry in missing {
            if let Err(e) = me.enter(index, &entry).await {
                return self.failed("a collection isn't entered", &e.why);
            }
            let at = (entry.p, entry.word);
            let pace = self.again.get(&at).copied();
            let pace = pace.unwrap_or(Pace::first(AGAIN)).later(AGAIN_MAX);
            self.again.insert(at, pace);
        }
        self.tried = None;
        // It is read again once it ticks.
        next
    }

    /// Read what is entered, if it may be other than it was, follow what is new, and leave what
    /// nothing names any more.
    async fn read(&mut self, me: &Parts, index: &PolicyId) -> Result<(), Refused> {
        let epoch = me.feed.local().epoch_of(index)();
        if self.read == Some(epoch) {
            return Ok(());
        }
        me.read_index().await?;
        let left = me.leave_unwanted().await?;
        let entered = me.reasons.listed();
        me.follow_new(&entered).await;
        if left {
            // Others may have waited for the places.
            me.follow_waiting().await;
        }
        self.read = Some(epoch);
        Ok(())
    }
}

impl Parts {
    /// Follow those of `entered` that aren't kept here yet. Of more than the links can name so
    /// many wait: a stolen device could enter names without end.
    async fn follow_new(&self, entered: &BTreeSet<PolicyId>) {
        let kept: BTreeSet<PolicyId> = self.kept().into_iter().collect();
        let mut new: Vec<PolicyId> = entered.difference(&kept).cloned().collect();
        new.sort_by_key(|p| p.owner != self.me.person);
        new.truncate((2 * FOLLOWED_GROUPS_MAX).saturating_sub(kept.len()));
        if !new.is_empty() {
            self.follow_all(new).await;
        }
    }
}
