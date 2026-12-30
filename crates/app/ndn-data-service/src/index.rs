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

/// A word, and what it rests on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Said {
    word: Word,
    /// The versions of the list by which its turn is what it is, and by which this device found
    /// the collection, each resting on the ones before; none, if it made or joined it. The word
    /// counts only while all of them do: writing again what another device entered, or answering
    /// it, doesn't vouch for it.
    from: Vec<Name>,
}

/// Where it says that this device made `p`.
pub(crate) fn made_at(p: &PolicyId) -> Name {
    record("made").append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

/// Where the last word said on this device about `p` is.
fn word_at(p: &PolicyId) -> Name {
    record("word").append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

impl Said {
    fn write(&self, w: &mut TlvWriter) {
        write_names(w, FROM, &self.from);
        write_number(w, TURN, self.word.turn);
        write_flag(w, LEFT, self.word.left);
    }

    fn read(f: &mut Fields) -> Result<Said, FieldError> {
        Ok(Said {
            from: f.names(FROM)?,
            word: Word {
                turn: f.number(TURN)?,
                left: f.flag(LEFT)?,
            },
        })
    }

    fn decode(kept: Bytes) -> Result<Said, FieldError> {
        let mut f = Fields::read(kept)?;
        let said = Said::read(&mut f)?;
        f.end(FROM..=LEFT)?;
        Ok(said)
    }
}

/// What a value in the list says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    p: PolicyId,
    said: Said,
}

impl Entry {
    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        write_name(&mut w, COLLECTION, &self.p.prefix());
        self.said.write(&mut w);
        w.finish()
    }

    /// `None` for what is no entry.
    fn decode(value: Bytes) -> Option<Entry> {
        let mut f = Fields::read(value).ok()?;
        let p = PolicyId::of_prefix(&f.name(COLLECTION).ok()?)?;
        let said = Said::read(&mut f).ok()?;
        f.end(COLLECTION..=LEFT).ok()?;
        let is = !is_index(&p) && said.from.len() <= FROM_MAX;
        is.then_some(Entry { p, said })
    }
}

/// A version of the list: that never changes, only whether it counts.
struct Read {
    /// What it says, once it was opened: no entry at all, if the inner one is `None`.
    entry: Option<Option<Entry>>,
    /// The list of readers it is sealed for.
    acl: Option<Name>,
    /// Those it was written over.
    parents: Vec<Name>,
}

/// How a collection is entered.
#[derive(Clone, Debug, Default)]
struct Stands {
    word: Word,
    /// What an entry rests on by which this device writes it again, or answers it: the shortest
    /// way it knows.
    from: Option<Vec<Name>>,
    /// Some entry is sealed for everybody who can read the list now: also a device that was
    /// paired after the person's key changed.
    open: bool,
}

/// What the list says.
struct Entered {
    of: BTreeMap<PolicyId, Stands>,
    /// The versions that count, each by itself, and those of removed devices that were signed
    /// anew, each by the one that counts in its place.
    count: BTreeMap<Name, Name>,
    /// Those of which that can't be told yet.
    unproven: BTreeSet<Name>,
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
    words: Mutex<BTreeMap<PolicyId, Said>>,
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
        listed.max(self.words.lock().get(p).map(|s| s.word))
    }

    /// The same with what an answer to it rests on.
    fn said(&self, p: &PolicyId) -> Said {
        let mut said = self.words.lock().get(p).cloned();
        let listed = self.listed.lock();
        if let Some(s) = listed.as_ref().and_then(|all| all.get(p))
            && Some(s.word) > said.as_ref().map(|s| s.word)
        {
            said = Some(Said {
                word: s.word,
                from: s.from.clone().unwrap_or_default(),
            });
        }
        said.unwrap_or_default()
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
                let next = me.list_the_unlisted().await;
                let then = keeping.see(&me, &index, changed).await;
                next.into_iter().chain(then).min()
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
    fn to_say(&self) -> BTreeMap<PolicyId, Said> {
        let words = self.reasons.words.lock().clone();
        let mut all: BTreeMap<PolicyId, Said> = (self.to_enter().into_iter())
            .map(|p| (p, Said::default()))
            .collect();
        for (p, said) in words {
            if said.word.left || all.contains_key(&p) {
                all.insert(p, said);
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

    /// Find those this device made in earlier runs, whatever its key and name were then: after a
    /// recovery they are others, and what it signed before is gone. That it changed the rules of
    /// one says nothing.
    pub(crate) fn find_made(&self) {
        for (at, kept) in self.ds.scan_under(&record("word"), 0) {
            let last = at.components().last();
            let name = last.and_then(|c| Name::decode_from_tlv(c.value.clone()).ok());
            match (
                name.as_ref().and_then(PolicyId::of_prefix),
                Said::decode(kept),
            ) {
                (Some(p), Ok(word)) => _ = self.reasons.words.lock().insert(p, word),
                _ => tracing::warn!(%at, "a damaged record of what was left is passed over"),
            }
        }
        for p in self.policy.policies() {
            if p.owner == self.me.person && self.ds.get(&made_at(&p)).is_some() {
                self.reasons.made(&p);
            }
        }
    }

    /// Why nothing is done with `p`, which isn't kept here. That there is none is said only once
    /// the person's list was read, if there is one, and no revocation waits for what it tears:
    /// whoever asked forgets it then. Nor is it said of one the list names, or of one of the
    /// person's own that a device of theirs made and hasn't entered there, as far as is known.
    pub(crate) async fn unknown(&self, p: &PolicyId) -> Refused {
        let read = self.reasons.listed.lock().is_some();
        let index = self.index();
        let none = index.is_none_or(|p| !self.policy.policies().contains(&p));
        let known = (read || none) && self.persons.held_back().is_none();
        match known && !self.reasons.listed().contains(p) && !self.is_made(p).await {
            true => refusal::not_a_collection(),
            false => refusal::not_all_read(),
        }
    }

    /// Whether the first of the rules of `p`, this person's, is here and counts, or can't be told
    /// yet, as just after a start. That a device changed them later says nothing: a stolen one may
    /// have made it.
    async fn is_made(&self, p: &PolicyId) -> bool {
        if p.owner != self.me.person {
            return false;
        }
        for (v, _) in self.policy.versions(p, Some(&p.pid)) {
            let wire = self.objects.store().fetch(v.name()).ok().flatten();
            let first =
                (wire.and_then(|w| envelope(&w).ok())).is_some_and(|e| e.parents.is_empty());
            if first && !matches!(self.policy.judge(&v).await, Verdict::Refused(_)) {
                return true;
            }
        }
        false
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

    fn says(&self, p: &PolicyId, said: Said) {
        let mut w = TlvWriter::new();
        said.write(&mut w);
        self.ds.insert(word_at(p), w.finish());
        self.reasons.words.lock().insert(p.clone(), said);
    }

    /// The person wants `p`, also if they had left it.
    pub(crate) async fn wants_again(&self, p: &PolicyId) {
        let Said { word, from } = self.reasons.said(p);
        if word.left {
            let turn = word.turn.saturating_add(1);
            let word = Word { turn, left: false };
            self.says(p, Said { word, from });
            self.rest_what_was_left().await;
        }
    }

    /// The person left `p`, at the turn that holds now.
    fn says_left(&self, p: &PolicyId, now: Said) {
        let turn = now.word.turn;
        let from = match turn {
            0 => Vec::new(),
            _ => now.from,
        };
        let word = Word { turn, left: true };
        self.says(p, Said { word, from });
    }

    /// No link goes by a join of what was left on another device.
    async fn rest_what_was_left(&self) {
        if let Ok(joins) = self.joins() {
            let mut all = self.joined_here();
            all.retain(|p| self.reasons.is_left(p));
            joins.rests(all).await;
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
            return Err(self.unknown(p).await);
        }
        // How often it was joined again: a word below that would count nowhere.
        self.read_index().await?;
        self.says_left(p, self.reasons.said(p));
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
    async fn entries(&self, index: &PolicyId) -> Result<Entered, Refused> {
        let heads = self.policy.policy_heads(index).await?;
        if heads.is_empty() {
            return Err(refusal::on_hold());
        }
        let now: BTreeSet<Name> = heads.iter().filter_map(|h| self.policy.acl_of(h)).collect();
        // If the list opens, whatever of it doesn't now never will here.
        self.access.agreed(index).await?;
        // Whether each that counts is this device's own.
        let mut valid = BTreeMap::new();
        let mut unproven = BTreeSet::new();
        for (v, signer) in self.policy.versions(index, None) {
            // However they came into the rules, nobody else's counts.
            if v.keyword() != b"obj" || v.writer() != self.me.person {
                continue;
            }
            let is = self.policy.judge(&v).await;
            if matches!(is, Verdict::Unproven { .. }) {
                unproven.insert(v.name().clone());
            }
            if matches!(is, Verdict::Valid) {
                self.reads(&v).await;
                let own = signer.key_digest == self.objects.key_digest();
                valid.insert(v.name().clone(), own);
            }
        }
        let count = self.counting(index, valid.keys()).await;
        let read = self.reasons.read.lock();
        let mut all: BTreeMap<PolicyId, Stands> = BTreeMap::new();
        for (v, own) in &valid {
            let Some(Read {
                entry: Some(Some(Entry { p, said })),
                acl,
                ..
            }) = read.get(v)
            else {
                continue;
            };
            if said.word.left && p.owner == self.me.person {
                continue;
            }
            let from: Option<Vec<Name>> = said.from.iter().map(|v| count.get(v).cloned()).collect();
            let Some(mut from) = from else { continue };
            // That one version stands for another only who opens both can tell.
            let plain = from == said.from;
            let stands = all.entry(p.clone()).or_default();
            match said.word.cmp(&stands.word) {
                Ordering::Less => continue,
                Ordering::Equal => {}
                Ordering::Greater => {
                    *stands = Stands {
                        word: said.word,
                        ..Stands::default()
                    }
                }
            }
            stands.open |= plain && acl.as_ref().is_some_and(|acl| now.contains(acl));
            // What this device wrote it need not find again.
            if !own {
                from.push(v.clone());
            }
            if stands.from.as_ref().is_none_or(|f| from.len() < f.len()) {
                stands.from = Some(from);
            }
        }
        Ok(Entered {
            of: all,
            count,
            unproven,
        })
    }

    /// What counts in the list, given what is `valid`. A device that stays signs anew what one
    /// that is removed wrote before it was lost, over that and with its value: what rests on the
    /// old version rests on the new one. With any other value it is a word of its own.
    async fn counting(
        &self,
        index: &PolicyId,
        valid: impl Iterator<Item = &Name>,
    ) -> BTreeMap<Name, Name> {
        let mut count: BTreeMap<Name, Name> = valid.map(|v| (v.clone(), v.clone())).collect();
        let mut new: Vec<(Name, Name)> = count.clone().into_iter().collect();
        while let Some((v, by)) = new.pop() {
            let parents = match self.reasons.read.lock().get(&v) {
                Some(read) => read.parents.clone(),
                None => continue,
            };
            for old in parents {
                if count.contains_key(&old) || !self.policy.is_of(index, &old) {
                    continue;
                }
                let Ok(of) = VersionName::parse(old.clone()) else {
                    continue;
                };
                self.reads(&of).await;
                let same = {
                    let read = self.reasons.read.lock();
                    let entry = |v: &Name| read.get(v).and_then(|r| r.entry.as_ref());
                    entry(&v).is_some_and(|e| e.is_some() && entry(&old) == Some(e))
                };
                if same {
                    count.insert(old.clone(), by.clone());
                    new.push((old, by.clone()));
                }
            }
        }
        count
    }

    /// Read the version `v` of the list, unless that was done, and open it if it can be.
    async fn reads(&self, v: &VersionName) {
        let known = self
            .reasons
            .read
            .lock()
            .get(v.name())
            .map(|r| r.entry.is_some());
        if known == Some(true) {
            return;
        }
        let wire = self.objects.store().fetch(v.name()).ok().flatten();
        let Some(envelope) = wire.and_then(|w| envelope(&w).ok()) else {
            return;
        };
        let entry = match self.access.open_value(v).await {
            Ok(Opened::Value(value)) => Some(Entry::decode(value)),
            _ => None,
        };
        let read = Read {
            entry,
            acl: envelope.acl,
            parents: envelope.parents,
        };
        self.reasons.read.lock().insert(v.name().clone(), read);
    }

    /// Say anew what this device said resting on what counts no more, as things stand now.
    fn say_what_fell(&self, now: &Entered) {
        let words = self.reasons.words.lock().clone();
        for (p, said) in words {
            let from = said.from.iter().map(|v| now.count.get(v).cloned());
            if let Some(from) = from.collect::<Option<Vec<Name>>>() {
                if from != said.from {
                    let word = said.word;
                    self.says(&p, Said { word, from });
                }
                continue;
            }
            if said.from.iter().any(|v| now.unproven.contains(v)) {
                continue;
            }
            self.ds.remove(&word_at(&p));
            self.reasons.words.lock().remove(&p);
            if said.word.left {
                self.says_left(&p, self.reasons.said(&p));
            }
        }
    }

    /// The collections of others the list names, if it can be read.
    pub(crate) async fn others_listed(&self) -> BTreeSet<PolicyId> {
        let Some(index) = self.index() else {
            return BTreeSet::new();
        };
        let mut all = self.entries(&index).await.map(|e| e.of).unwrap_or_default();
        all.retain(|p, stands| p.owner != self.me.person && !stands.word.left);
        all.into_keys().collect()
    }

    /// Read the list, if it is here and can be: what isn't wanted any more is known then.
    pub(crate) async fn read_index(&self) -> Result<(), Refused> {
        let Some(index) = self.index() else {
            return Ok(());
        };
        if self.policy.policies().contains(&index) {
            let mut entered = self.entries(&index).await?;
            *self.reasons.listed.lock() = Some(std::mem::take(&mut entered.of));
            self.say_what_fell(&entered);
            self.rest_what_was_left().await;
        }
        Ok(())
    }

    /// Whether this device can open what is sealed for its person.
    async fn has_own_key(&self) -> bool {
        self.has_key_certificate().await;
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
        for (p, said) in mine {
            let there = shut.get(&p);
            let said = match there {
                // Another device said more of it.
                Some(s) if s.word > said.word && s.word.left => continue,
                Some(s) if s.word > said.word => Said {
                    word: s.word,
                    from: s.from.clone().unwrap_or_default(),
                },
                _ => said,
            };
            if there.is_none_or(|s| s.word < said.word || !s.open) {
                wanted.push(Entry { p: p.clone(), said });
            }
            shut.remove(&p);
        }
        shut.retain(|_, stands| !stands.open);
        // The others stay in the list as long as they can be read, which a device paired later
        // can't do.
        for (p, stands) in shut {
            let word = stands.word;
            let from = stands.from.unwrap_or_default();
            // Another's device is let do it first.
            if !from.is_empty() {
                let pace = || Pace::first(AGAIN).later(AGAIN_MAX);
                self.again.entry((p.clone(), word)).or_insert_with(pace);
            }
            let said = Said { word, from };
            wanted.push(Entry { p, said });
        }
        // No device would read it.
        wanted.retain(|e| e.said.from.len() <= FROM_MAX);
        for entry in wanted {
            let at = (entry.p.clone(), entry.said.word);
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
            let at = (entry.p, entry.said.word);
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
