//! The owner's lists (L1–L7, `let_go`).

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use ndn_object::{Draft, KIND_ACL, KIND_KEY, ObjectRoot, Oid, Value, VersionName, is_for_few};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{CutBound, Fetching, FromPos, PolicyBody, PolicyId, Readmit, Removal, Verdict};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{
    ContentKey, PersonEncKey, RecipientKey, SignedTrustContext, is_enc_key_name, reader_tag_for,
};
use ndn_signer::OpenedKey;

use crate::Older;
use crate::keys::{KeyAnswer, Reader};
use crate::wire::{
    Acl, From, ListName, ReaderEntry, ReaderList, encode_wrapped, lid_of, list_prefix,
};
use crate::{Access, Got, is, refusal};

/// The most history packets one call wraps (L4).
pub(crate) const HISTORY_MAX: usize = 4096;
/// The most list versions L5 walks to tell a list's additions (P1's 64 steps).
const SUPERSEDE_STEPS: usize = 64;
/// L7's bounded freshness: a listed person's context is refreshed at least this often (ms),
/// off the seal path, by whoever runs [`Access::refresh_targets`].
pub const REFRESH: u64 = 600_000;

/// What a list change made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changed {
    /// The list version.
    pub version: VersionName,
    /// The policy version naming it as `P_ACL`.
    pub policy: VersionName,
    /// Readers with no packet yet, and why (L3); "confirm" entries (`AskOwner` 67) for
    /// additions only some merged list carried (L5, RK5); list versions no key here opens
    /// (`UseOtherDevice` 1, L4).
    pub pending: Vec<(Name, Refused)>,
    /// History packets left for `wrap_pending` (L4).
    pub history_pending: u32,
    /// Readers `change_list` lists though a current list had dropped them: show the owner
    /// before anyone relies on the new list.
    pub added_again: Vec<Name>,
}

/// What [`Access::let_go`] signed.
#[derive(Clone, Debug)]
pub enum LetGo {
    /// The collection has a list: the removal and a list version without the person.
    Listed(Changed),
    /// It has none: the policy version carrying the removal, alone.
    Plain(VersionName),
}

impl LetGo {
    /// The policy version carrying the removal.
    pub fn policy(&self) -> &VersionName {
        match self {
            LetGo::Listed(c) => &c.policy,
            LetGo::Plain(v) => v,
        }
    }
}

/// L5: the readers of `p`'s current lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Readers {
    /// Listed by every list the in-force heads name (their intersection).
    pub agreed: Vec<Reader>,
    /// Added by only some of them: for the person to confirm (never counted as readers).
    pub confirm: Vec<Reader>,
    /// Named by some current list, and in neither of the others: dropped by one of them, or
    /// added further back than its last step.
    pub elsewhere: Vec<Reader>,
}

/// Whom [`Access::admit`] lets in, and as what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub person: Name,
    /// A writer; else a reader, which only a collection with a list has.
    pub write: bool,
    /// The removals of them it may lift, by `rid`: no other.
    pub readmit: Vec<[u8; 16]>,
}

/// What [`Access::admit`] came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// The version that lists the person.
    pub policy: VersionName,
    /// Whom the new list leaves without a packet, and why, as in [`Changed::pending`]: also
    /// readers there were before, whose key was not known here. Empty when nothing was signed.
    pub pending: Vec<(Name, Refused)>,
    /// History packets left for `wrap_pending`.
    pub history_pending: u32,
}

impl Admitted {
    /// A version alone: no list was made.
    fn at(policy: VersionName) -> Self {
        Admitted {
            policy,
            pending: Vec::new(),
            history_pending: 0,
        }
    }
}

/// What a person let in is offered of what was written before (`A_FROM`): what stands now.
const ADMIT_FROM: From = From::Current;

/// One reader's packet to write: the person, its tag and key.
struct Packet {
    person: Name,
    tag: [u8; 16],
    public: [u8; 32],
}

/// A list version to write: its readers' entries and packets, its fresh CK and tag key.
pub(crate) struct Plan {
    pub entries: Vec<ReaderEntry>,
    packets: Vec<Packet>,
    pub pending: Vec<(Name, Refused)>,
    own: PersonEncKey,
    t: RecipientKey,
    ck: OpenedKey,
}

fn generic(b: &[u8]) -> NameComponent {
    NameComponent::generic(Bytes::copy_from_slice(b))
}

impl Access {
    /// `p` is this device's person's (else `AskOwner` 65).
    pub(crate) fn owner_only(&self, p: &PolicyId) -> Result<(), Refused> {
        if &p.owner != self.person() {
            return Err(refusal::not_owner(format_args!(
                "{} owns the policy {}, not {}",
                p.owner,
                p.pid,
                self.person()
            )));
        }
        Ok(())
    }

    /// This person's current key (L1, L2). `Ok` proves that this device holds the private half of
    /// the encryption key its person's held context lists, that neither the key nor its
    /// certificate is revoked there, and that the certificate is valid now; else `RetryLater` 2.
    pub async fn own_current(&self) -> Result<PersonEncKey, Refused> {
        let me = self.person().clone();
        let k = match self.keys.current(&me).await {
            KeyAnswer::Key(k) => k,
            KeyAnswer::Unproven(w) => {
                return Err(refusal::grant_missing(format_args!(
                    "this person's current key is not resolved here (want {})",
                    w.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            KeyAnswer::Refused(e) => {
                return Err(refusal::grant_missing(format_args!(
                    "this person's current key does not resolve ({})",
                    e.why
                )));
            }
        };
        if !self.holds_key(&k.public).await? {
            return Err(refusal::grant_missing(format_args!(
                "{} is listed and not held on this device",
                k.key
            )));
        }
        Ok(k)
    }

    /// L2's readers: one packet per reader whose key resolves, the rest pending (L3).
    pub(crate) async fn plan(
        &self,
        readers: &[Reader],
        own: PersonEncKey,
    ) -> Result<Plan, Refused> {
        let me = self.person().clone();
        let mut by: BTreeMap<Name, From> = BTreeMap::new();
        for r in readers {
            if r.person == me {
                return Err(refusal::malformed(
                    "the list's owner is never one of its readers; it reads through its own packet",
                ));
            }
            by.insert(r.person.clone(), r.from);
        }
        let t = RecipientKey::generate();
        let ck = OpenedKey::new(ContentKey::generate());
        let mut entries = Vec::with_capacity(by.len());
        let mut packets = Vec::with_capacity(by.len() + 1);
        let mut pending = Vec::new();
        for (person, from) in by {
            let listed = || {
                self.keys
                    .held(&person)
                    .and_then(|c| c.person_enc_listing().ok())
                    .map(|l| l.key)
                    .unwrap_or_else(Name::root)
            };
            match self.keys.current(&person).await {
                KeyAnswer::Key(k) => match reader_tag_for(t.expose(), &k.public) {
                    Ok(tag) => {
                        entries.push(ReaderEntry {
                            person: person.clone(),
                            key: k.key.clone(),
                            from,
                            unknown: Vec::new(),
                        });
                        packets.push(Packet {
                            person,
                            tag,
                            public: k.public,
                        });
                    }
                    Err(e) => {
                        entries.push(ReaderEntry {
                            person: person.clone(),
                            key: k.key.clone(),
                            from,
                            unknown: Vec::new(),
                        });
                        pending.push((person, e));
                    }
                },
                KeyAnswer::Unproven(w) => {
                    entries.push(ReaderEntry {
                        person: person.clone(),
                        key: listed(),
                        from,
                        unknown: Vec::new(),
                    });
                    pending.push((person, refusal::not_held(&w)));
                }
                KeyAnswer::Refused(e) => {
                    entries.push(ReaderEntry {
                        person: person.clone(),
                        key: listed(),
                        from,
                        unknown: Vec::new(),
                    });
                    pending.push((person, e));
                }
            }
        }
        Ok(Plan {
            entries,
            packets,
            pending,
            own,
            t,
            ck,
        })
    }

    /// Write list version `A` of `p` (parents `parents`, `O_POLICY` = `pv`) and its packets;
    /// readers whose wrap fails join `pending`. Returns `A` and the plan's CK; everything put
    /// joins `made`.
    pub(crate) async fn write_version(
        &self,
        p: &PolicyId,
        pv: &VersionName,
        parents: Vec<VersionName>,
        mut plan: Plan,
        made: &mut Vec<VersionName>,
    ) -> Result<(VersionName, Plan), Refused> {
        let lid = lid_of(p);
        let me = self.person().clone();
        let rl = ReaderList {
            t: plan.t.clone(),
            own_key: plan.own.key.clone(),
            readers: plan.entries.clone(),
        };
        let acl = Acl::seal(&plan.ck, &list_prefix(&me, &lid), &rl)?;
        drop(rl);
        let claim = self.claim(&pv.pid()).await?;
        let a = self
            .put(vec![Draft {
                oid: Some(Oid {
                    root: lid,
                    readable: Vec::new(),
                }),
                kind: KIND_ACL,
                parents,
                policy: Some(pv.clone()),
                claim: claim.clone(),
                value: Value::Plain(acl.encode()),
                path: None,
            }])
            .await?
            .remove(0);
        made.push(a.clone());
        let list = ListName::parse(a.name())?;
        // The packets: O's first (its failure fails the change), then the readers'.
        let mut drafts = Vec::with_capacity(plan.packets.len() + 1);
        let own_tag = reader_tag_for(plan.t.expose(), &plan.own.public)?;
        let w = plan
            .ck
            .wrap_to(&plan.own.public, &list.key_prefix(&own_tag).encode_to_tlv())?;
        drafts.push(key_draft(&list, lid, &own_tag, &w, pv, &claim));
        for pk in &plan.packets {
            match plan
                .ck
                .wrap_to(&pk.public, &list.key_prefix(&pk.tag).encode_to_tlv())
            {
                Ok(w) => drafts.push(key_draft(&list, lid, &pk.tag, &w, pv, &claim)),
                Err(e) => plan.pending.push((pk.person.clone(), e)),
            }
        }
        made.extend(self.put(drafts).await?);
        Ok((a, plan))
    }

    /// No call gives a key while `p` is on hold: a removal the revoked device made is out of
    /// force, and what restates it isn't here yet (`RetryLater` 70).
    pub(crate) async fn no_hold(&self, p: &PolicyId) -> Result<(), Refused> {
        if self.policy.on_hold(p).await? {
            return Err(refusal::on_hold(&p.pid));
        }
        Ok(())
    }

    /// L1: a new list for `p` (it has none), then the policy change naming it.
    pub async fn create_list(
        &self,
        p: &PolicyId,
        readers: Vec<Reader>,
    ) -> Result<Changed, Refused> {
        self.owner_only(p)?;
        let _turn = self.turn.lock().await;
        self.no_hold(p).await?;
        let heads = self.base(p).await?;
        if heads.iter().any(|(_, b)| b.acl.is_some()) {
            return Err(refusal::malformed(format_args!(
                "the policy {} already has an access list; call change_list",
                p.pid
            )));
        }
        self.none_removed(p, &readers).await?;
        let own = self.own_current().await?;
        // A head that may not be merged yet may name a list all the same.
        let added_again = self.added_again(p, &readers).await?;
        let changed = self
            .change_with(p, &heads, &readers, own, Vec::new(), Vec::new(), |_| Ok(()))
            .await?;
        Ok(Changed {
            added_again,
            ..changed
        })
    }

    /// No reader of a new list is named by a head's removal that no readmit lifts (`AskOwner`
    /// 69): who was let go gets a key again only once the owner lets them back.
    async fn none_removed(&self, p: &PolicyId, readers: &[Reader]) -> Result<(), Refused> {
        let removed = self.policy.removed(p).await?;
        match readers.iter().find(|r| removed.contains(&r.person)) {
            Some(r) => Err(refusal::was_let_go(&r.person)),
            None => Ok(()),
        }
    }

    /// Those of `readers` a current list of `p` lacks though another current one, or one it
    /// supersedes, listed them.
    async fn added_again(&self, p: &PolicyId, readers: &[Reader]) -> Result<Vec<Name>, Refused> {
        let mut now: Vec<BTreeSet<Name>> = Vec::new();
        let mut ever: BTreeSet<Name> = BTreeSet::new();
        for acl in Access::acls(&self.heads(p).await?).into_iter().flatten() {
            let a = ListName::parse(&acl)?;
            if let Ok(Got::Yes((_, _, rl))) =
                self.open_list(&a, |_| refusal::grant_missing("")).await
            {
                let of: BTreeSet<Name> = rl.readers.iter().map(|e| e.person.clone()).collect();
                ever.extend(of.iter().cloned());
                ever.extend(self.superseded_readers(&a).await?);
                now.push(of);
            }
        }
        Ok((readers.iter().map(|r| &r.person))
            .filter(|r| ever.contains(*r) && now.iter().any(|of| !of.contains(*r)))
            .cloned()
            .collect())
    }

    /// L2: a new list version of `p` with exactly `readers`, a fresh CK and tag key. Refused for
    /// a reader somebody let go (`AskOwner` 69); one only another list dropped is taken, and
    /// named in [`Changed::added_again`].
    pub async fn change_list(
        &self,
        p: &PolicyId,
        readers: Vec<Reader>,
    ) -> Result<Changed, Refused> {
        self.owner_only(p)?;
        let _turn = self.turn.lock().await;
        self.no_hold(p).await?;
        let heads = self.base(p).await?;
        self.none_removed(p, &readers).await?;
        let own = self.own_current().await?;
        let parents = self.open_heads_lists(&heads).await?;
        let added_again = self.added_again(p, &readers).await?;
        let changed = self
            .change_with(p, &heads, &readers, own, parents, Vec::new(), |_| Ok(()))
            .await?;
        Ok(Changed {
            added_again,
            ..changed
        })
    }

    /// `let_go`: one policy change carrying `person`'s removal, and a list without them if a
    /// version it builds on names one. If none does, the collection stays open: the removal is
    /// signed alone, without a list, a key or this person's encryption key.
    ///
    /// First the host looks at what is still owed of the collection (ndn-notice's
    /// `Status::owed`), which this device can't know of, and calls `Policy::removal_cut` with
    /// this `bound`; it shows the owner its `left_out` and `dropped`: those versions are lost to
    /// everyone; and it calls this at once, without waiting in between. `leave_out`: the ones of
    /// `left_out` the owner agreed to lose. A standing
    /// removal is never cut again, so while any other is left out nothing is signed
    /// (`RetryLater` 69). What is `dropped` is only reported: a writer with more streams than
    /// a cut has room for could otherwise never be removed.
    ///
    /// While `p` is on hold nothing is signed (`RetryLater` 70).
    ///
    /// The list names nobody a head's removal names or a head's list lacks, also of a head that
    /// may not be merged: whoever was let go there gets no new key. Every reader some head's
    /// list names and the new one doesn't, but for those the new version leaves removed, is in
    /// `Changed::pending` (`AskOwner` 67), for the next `change_list`.
    pub async fn let_go(
        &self,
        p: &PolicyId,
        person: &Name,
        bound: CutBound,
        leave_out: &[Name],
    ) -> Result<LetGo, Refused> {
        self.owner_only(p)?;
        let _turn = self.turn.lock().await;
        self.no_hold(p).await?;
        let cut = self.policy.removal_cut(p, person, bound).await?;
        let lost: Vec<&Name> = (cut.left_out.iter())
            .filter(|n| !leave_out.contains(n))
            .collect();
        if !lost.is_empty() {
            return Err(refusal::left_out(person, &lost));
        }
        let mut rid = [0u8; 16];
        getrandom::getrandom(&mut rid)
            .map_err(|e| refusal::local(format_args!("the system random source failed ({e})")))?;
        let removal = Removal {
            person: person.clone(),
            rid,
            cuts: cut.cuts,
        };
        let edit = move |b: &mut PolicyBody| {
            // A removed person is no writer of the version that removes them.
            b.writers.retain(|w| *w != removal.person);
            b.removes.push(removal);
            b.removes
                .sort_by(|x, y| (&x.person, x.rid).cmp(&(&y.person, y.rid)));
            Ok(())
        };
        let heads = self.base(p).await?;
        if heads.iter().all(|(_, b)| b.acl.is_none()) {
            if is_for_few(&p.pid) {
                return Err(refusal::no_list_yet(&p.pid));
            }
            let (_, mut body) = self.policy.merge_base(p).await?;
            edit(&mut body)?;
            let v = self.change(p, body, &[]).await?;
            return Ok(LetGo::Plain(v));
        }
        let own = self.own_current().await?;
        let parents = self.open_heads_lists(&heads).await?;
        let mut readers = self.readers_of(&heads).await?.agreed;
        let (everywhere, mut told) = self.heads_readers(p, &heads).await?;
        readers.retain(|r| &r.person != person && everywhere.contains(&r.person));
        let (all, (_, body)) = (self.heads(p).await?, self.policy.merge_base(p).await?);
        told.retain(|x| {
            let stays = readers.iter().any(|r| r.person == *x);
            x != person && !stays && !left_removed(&all, &body, x)
        });
        let mut changed = self
            .change_with(p, &heads, &readers, own, parents, Vec::new(), edit)
            .await?;
        let confirm = told.into_iter().map(|x| {
            let why = refusal::confirm(&x);
            (x, why)
        });
        changed.pending.extend(confirm);
        Ok(LetGo::Listed(changed))
    }

    /// The mirror of [`let_go`](Self::let_go): the version of `p` that lists `a`'s person, as a
    /// writer or a reader, signed only if one it builds on doesn't list them yet or gives them
    /// no packet for the key they have now. So it may be called again and again.
    ///
    /// Heads the owner's devices made apart become one by it, as long as each side changed the
    /// list once since a list both had ([`mergeable`](Self::mergeable)): whom either added stays,
    /// whom either dropped stays out. A deeper split is a person's to settle (`RetryLater` 65).
    ///
    /// Whom a head's removal names comes back only if [`Admission::readmit`] names every such
    /// removal (else `AskOwner` 69), and from above everything of theirs known here. Before
    /// anything is signed: on hold `RetryLater` 70, nothing to build on 68, their key or a list
    /// not held here 67, a reader of a collection without a list `FixRequest` 66.
    ///
    /// Once the policy version is signed the answer is `Ok`; whoever lacks a key is in
    /// [`Admitted::pending`], the person themselves too: another call gives them one to the new
    /// list, [`wrap_pending`](Self::wrap_pending) what is missing of the history.
    pub async fn admit(&self, p: &PolicyId, a: &Admission) -> Result<Admitted, Refused> {
        self.owner_only(p)?;
        let _turn = self.turn.lock().await;
        self.no_hold(p).await?;
        let base = self.base(p).await?;
        let plain = base.iter().all(|(_, b)| b.acl.is_none());
        if plain && is_for_few(&p.pid) {
            return Err(refusal::no_list_yet(&p.pid));
        }
        if plain && !a.write {
            return Err(refusal::no_readers_here(&p.pid));
        }
        if self.is_in(&base, a).await?
            && let Some((v, _)) = base.first()
        {
            return Ok(Admitted::at(v.clone()));
        }
        let (_, merged) = self.policy.merge_base(p).await?;
        for (_, b) in self.heads(p).await? {
            for e in standing(&b, &a.person) {
                if !a.readmit.contains(&e.rid) {
                    return Err(refusal::was_let_go(&a.person));
                }
                // Only a version that carries the removal can lift it.
                if !(merged.removes.iter()).any(|x| x.person == e.person && x.rid == e.rid) {
                    return Err(refusal::removal_not_mergeable(&a.person, &p.pid));
                }
            }
        }
        // What the policy change would be refused for is known before a list is signed.
        let mut body = merged;
        self.let_in(p, a, &mut body)?;
        PolicyBody::decode(&body.encode(), p)?;
        if plain {
            return Ok(Admitted::at(self.change(p, body, &[]).await?));
        }
        let mut readers = self.kept_readers(p, &base).await?;
        // Whom one head removes and another has back stays: the new version lifts it for both.
        let heads = self.heads(p).await?;
        readers.retain(|r| !left_removed(&heads, &body, &r.person));
        if !readers.iter().any(|r| r.person == a.person) {
            readers.push(Reader {
                person: a.person.clone(),
                from: ADMIT_FROM,
            });
        }
        match self.keys.current(&a.person).await {
            KeyAnswer::Key(_) => {}
            KeyAnswer::Unproven(want) => return Err(refusal::not_held(&want)),
            KeyAnswer::Refused(e) => return Err(refusal::no_key_yet(&a.person, &e.why)),
        }
        let own = self.own_current().await?;
        let parents = self.open_heads_lists(&base).await?;
        let edit = |b: &mut PolicyBody| self.let_in(p, a, b);
        let changed = self
            .change_with(p, &base, &readers, own, parents, Vec::new(), edit)
            .await?;
        Ok(Admitted {
            policy: changed.policy,
            pending: changed.pending,
            history_pending: changed.history_pending,
        })
    }

    /// Whether every version of `base` lets `a`'s person in as `a` says: none removes them, each
    /// lists them as a writer if they are to be one, and all name one list that names them and
    /// gives a packet for the key they have now, or none names a list.
    async fn is_in(
        &self,
        base: &[(VersionName, PolicyBody)],
        a: &Admission,
    ) -> Result<bool, Refused> {
        let lets = |b: &PolicyBody| {
            standing(b, &a.person).next().is_none() && (!a.write || b.writers.contains(&a.person))
        };
        if !base.iter().all(|(_, b)| lets(b)) {
            return Ok(false);
        }
        let list = match Access::acls(base).as_slice() {
            [None] => return Ok(true),
            [Some(l)] => ListName::parse(l)?,
            _ => return Ok(false),
        };
        // What doesn't open here is looked at again where a list is to be made.
        let Ok(Got::Yes((_, _, rl))) = self.open_list(&list, |_| refusal::grant_missing("")).await
        else {
            return Ok(false);
        };
        let KeyAnswer::Key(k) = self.keys.current(&a.person).await else {
            return Ok(false);
        };
        let tag = reader_tag_for(rl.t.expose(), &k.public)?;
        Ok(rl.readers.iter().any(|e| e.person == a.person)
            && !self.objects.store().held(&list.key_prefix(&tag)).is_empty())
    }

    /// Let `a`'s person into `b`: every standing removal of them is lifted, for each stream of
    /// theirs held here or named by its cut from one above the highest position in either. A
    /// stream left out would be lifted from 1, and with it what they wrote while they were
    /// out. A removal lifted already keeps its `FROM`: raised, it would refuse for good what
    /// they wrote since.
    fn let_in(&self, p: &PolicyId, a: &Admission, b: &mut PolicyBody) -> Result<(), Refused> {
        let lift: Vec<Removal> = standing(b, &a.person).cloned().collect();
        if !lift.is_empty() {
            let held: BTreeMap<_, u64> = (self.policy.positions(p, &a.person).into_iter())
                .map(|(s, at)| ((s.key_digest, s.lane), at))
                .collect();
            for e in lift {
                if !a.readmit.contains(&e.rid) {
                    return Err(refusal::was_let_go(&a.person));
                }
                let mut top = held.clone();
                for c in &e.cuts {
                    let at = top.entry((c.stream.key_digest, c.stream.lane)).or_default();
                    *at = c.runs.iter().map(|(_, to)| *to).fold(*at, u64::max);
                }
                let from = (top.into_iter())
                    .map(|((key_digest, lane), at)| FromPos {
                        key_digest,
                        lane,
                        wseq: at.saturating_add(1),
                    })
                    .collect();
                b.readmits.push(Readmit {
                    person: e.person,
                    rid: e.rid,
                    from,
                });
            }
            b.readmits
                .sort_by(|x, y| (&x.person, x.rid).cmp(&(&y.person, y.rid)));
        }
        if a.write && !b.writers.contains(&a.person) {
            b.writers.push(a.person.clone());
            b.writers.sort();
        }
        Ok(())
    }

    /// Whether [`admit`](Self::admit) could make one list of those the heads of `p` name: else
    /// `RetryLater` 65 for a split a person must settle with `change_list`
    /// ([`readers`](Self::readers) shows whom), 67 for a list still to be fetched or made, 68
    /// when no version may be merged yet.
    pub async fn mergeable(&self, p: &PolicyId) -> Result<(), Refused> {
        let base = self.base(p).await?;
        if base.iter().any(|(_, b)| b.acl.is_some()) {
            self.kept_readers(p, &base).await?;
        } else if is_for_few(&p.pid) {
            return Err(refusal::no_list_yet(&p.pid));
        }
        Ok(())
    }

    /// The readers a new list over those `base` names keeps without asking anyone. One list, the
    /// others being what it was made from: its own. Several: each must have been made from the
    /// same ones, so that whom each side added and dropped can be read off exactly; then those
    /// all name, and those one added. [First](Self::is_first) lists are all the same one, from
    /// which every other was made: beside others they say nothing.
    async fn kept_readers(
        &self,
        p: &PolicyId,
        base: &[(VersionName, PolicyBody)],
    ) -> Result<Vec<Reader>, Refused> {
        let split = |why: &str| {
            let own = p.owner == *self.person();
            Err(refusal::lists_disagree(
                format_args!("the policy {}: {why}", p.pid),
                own,
            ))
        };
        let acls = Access::acls(base);
        if acls.contains(&None) {
            return split("one of its heads names a list and another none");
        }
        let mut made: Vec<(Name, BTreeSet<Name>)> = Vec::new();
        for a in acls.into_iter().flatten() {
            let Some(env) = self.envelope_of(&a)? else {
                return Err(refusal::not_held(&[a]));
            };
            made.push((a, env.parents.into_iter().collect()));
        }
        let mut tops: Vec<(Name, BTreeSet<Name>)> = (made.iter())
            .filter(|(a, _)| !made.iter().any(|(_, from)| from.contains(a)))
            .cloned()
            .collect();
        if tops.len() > 1 {
            for (a, mut from) in std::mem::take(&mut tops) {
                if self.is_first(&a).await? {
                    continue;
                }
                for x in from.clone() {
                    if self.is_first(&x).await? {
                        from.remove(&x);
                    }
                }
                tops.push((a, from));
            }
            if tops.is_empty() {
                return Ok(Vec::new());
            }
        }
        if tops.iter().any(|(_, from)| *from != tops[0].1) {
            return split("its heads name lists that were not made from the same one");
        }
        let mut sets = Vec::with_capacity(tops.len());
        let mut added = BTreeSet::new();
        for (a, _) in &tops {
            self.opened(a).await?;
            match self
                .list_readers(&ListName::parse(a)?, |_| refusal::grant_missing(""))
                .await?
            {
                Got::Yes((set, add)) => {
                    sets.push(set);
                    added.extend(add);
                }
                Got::Want(want) => return Err(refusal::not_held(&want)),
            }
        }
        if tops.len() > 1 {
            for from in &tops[0].1 {
                let emptied = self.opened(from).await?.readers.is_empty();
                let older = self
                    .envelope_of(from)?
                    .is_some_and(|e| !e.parents.is_empty());
                // A list of nobody made from others stands for them: whom one side added again
                // and whom the other dropped look alike.
                if emptied && older {
                    return split("its heads name lists made from one that names nobody");
                }
            }
        }
        let r = intersect(&sets, &added);
        Ok([r.agreed, r.confirm].concat())
    }

    /// Whether the list `a` was made from none and names nobody: what a collection for few begins
    /// with. Two devices may each make one, before either has the other's.
    pub async fn is_first(&self, a: &Name) -> Result<bool, Refused> {
        let Some(env) = self.envelope_of(a)? else {
            return Err(refusal::not_held(std::slice::from_ref(a)));
        };
        Ok(env.parents.is_empty() && self.opened(a).await?.readers.is_empty())
    }

    /// The reader list of the list version `a`, or `RetryLater` 67.
    async fn opened(&self, a: &Name) -> Result<ReaderList, Refused> {
        let none = |_: &[[u8; 16]]| refusal::not_opened(a, "no key packet of this person is held");
        match self.open_list(&ListName::parse(a)?, none).await {
            Ok(Got::Yes((_, _, rl))) => Ok(rl),
            Ok(Got::Want(want)) => Err(refusal::not_held(&want)),
            Err(e) if matches!(e.reason.next(), NextStep::RetryLater | NextStep::FixLocal) => {
                Err(e)
            }
            Err(e) => Err(refusal::not_opened(a, &e.why)),
        }
    }

    /// Whom every list the heads of `p` name lists, without those a head removes and doesn't
    /// lift; and whom any of them or of `base`'s lists, removed or not. The readers of a list
    /// that does not open here are not known, so they are nobody.
    async fn heads_readers(
        &self,
        p: &PolicyId,
        base: &[(VersionName, PolicyBody)],
    ) -> Result<(BTreeSet<Name>, BTreeSet<Name>), Refused> {
        let of_heads = Access::acls(&self.heads(p).await?);
        let mut of_base = Access::acls(base);
        of_base.retain(|a| !of_heads.contains(a));
        let mut every: Option<BTreeSet<Name>> = None;
        let mut any: BTreeSet<Name> = BTreeSet::new();
        let count = of_heads.len();
        for (i, acl) in of_heads.into_iter().chain(of_base).enumerate() {
            let of: BTreeSet<Name> = match acl.map(|a| ListName::parse(&a)).transpose()? {
                None => BTreeSet::new(),
                Some(a) => match self.open_list(&a, |_| refusal::grant_missing("")).await {
                    Ok(Got::Yes((_, _, rl))) => {
                        rl.readers.iter().map(|e| e.person.clone()).collect()
                    }
                    Ok(Got::Want(_)) | Err(_) => BTreeSet::new(),
                },
            };
            any.extend(of.iter().cloned());
            if i < count {
                every = Some(match every {
                    None => of,
                    Some(all) => all.intersection(&of).cloned().collect(),
                });
            }
        }
        let removed = self.policy.removed(p).await?;
        let mut every = every.unwrap_or_default();
        every.retain(|r| !removed.contains(r));
        Ok((every, any))
    }

    /// Open this person's packet under every `P_ACL` the heads name (L2: a device that has
    /// not adopted its person's newest key never wraps a new CK); the list versions are the
    /// new version's parents.
    pub(crate) async fn open_heads_lists(
        &self,
        heads: &[(VersionName, PolicyBody)],
    ) -> Result<Vec<VersionName>, Refused> {
        let mut parents = Vec::new();
        for acl in Access::acls(heads).into_iter().flatten() {
            let a = ListName::parse(&acl)?;
            match self
                .open_list(&a, |_| {
                    refusal::grant_missing(format_args!(
                        "no packet of this person under {acl} is held here"
                    ))
                })
                .await
            {
                Ok(Got::Yes(_)) => {}
                Ok(Got::Want(w)) => {
                    return Err(refusal::grant_missing(format_args!(
                        "{acl} cannot be opened yet (want {})",
                        w.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                Err(e) if e.reason.next() == NextStep::RetryLater => return Err(e),
                Err(e) => {
                    return Err(refusal::grant_missing(format_args!(
                        "{acl} does not open here ({})",
                        e.why
                    )));
                }
            }
            parents.push(VersionName::parse(acl)?);
        }
        Ok(parents)
    }

    /// L2's body: the list version, its packets, the policy change setting `P_ACL` (with `edit`
    /// applied to the merged body), and then history (L4). What goes wrong with the history is
    /// told in `pending`, as the change is made by then. `made`: list versions put for it
    /// before.
    ///
    /// Only a `p` whose id says from its first rules on that it is for few gets a list
    /// (`FixRequest` 66): what others took for public they may have written in clear.
    ///
    /// The list, its packets and the policy version are synced and told of together, the
    /// history after them: so nobody gets a key the policy doesn't give them, on whatever a
    /// power loss leaves.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn change_with(
        &self,
        p: &PolicyId,
        heads: &[(VersionName, PolicyBody)],
        readers: &[Reader],
        own: PersonEncKey,
        parents: Vec<VersionName>,
        mut made: Vec<VersionName>,
        edit: impl FnOnce(&mut PolicyBody) -> Result<(), Refused>,
    ) -> Result<Changed, Refused> {
        if !is_for_few(&p.pid) {
            return Err(refusal::for_everybody(&p.pid));
        }
        let pv = heads
            .first()
            .map(|(h, _)| h.clone())
            .ok_or_else(|| refusal::not_held(std::slice::from_ref(&p.owner)))?;
        // A2's gate: with nothing that may be merged nothing is signed.
        if self.policy.merge_base(p).await?.0.is_empty() {
            return Err(refusal::refresh_first(&p.pid));
        }
        let plan = self.plan(readers, own).await?;
        // Whoever only some head's list names lacks what was sealed beside it.
        let (previous, _) = self.heads_readers(p, heads).await?;
        let (a, plan) = self.write_version(p, &pv, parents, plan, &mut made).await?;
        let list = ListName::parse(a.name())?;
        let mut pending = plan.pending.clone();
        // After the packets, so P_ACL never names a list whose packets are unsigned.
        let policy = self.name_list(p, &a, readers, &made, edit).await?;
        // L4: history for readers newly added with Current or History. After the policy change:
        // these packets are of lists that stand already, so before it they would give the lists'
        // keys to somebody nobody has let in.
        let mut budget = HISTORY_MAX;
        let mut history_pending = 0u32;
        let mut stopped: Option<Refused> = None;
        let mut history = Vec::new();
        match self.wrap_own(p, &policy, &list, &mut budget).await {
            Ok((made, left)) => {
                history = made;
                history_pending += left;
            }
            Err(why) => {
                pending.push((p.owner.clone(), why.clone()));
                stopped = Some(why);
            }
        }
        for e in &plan.entries {
            if e.from == From::Now || previous.contains(&e.person) || e.key.is_empty() {
                continue;
            }
            let r = match &stopped {
                Some(e) => Err(e.clone()),
                None => {
                    let told = (&mut budget, &mut pending, &mut history);
                    self.wrap_history(p, &policy, &list, e, told).await
                }
            };
            match r {
                Ok(left) => history_pending += left,
                Err(why) => {
                    pending.push((e.person.clone(), why.clone()));
                    stopped = Some(why);
                }
            }
        }
        if let Err(why) = self.show(&history).await {
            pending.push((a.name().clone(), why));
        }
        Ok(Changed {
            version: a,
            policy,
            pending,
            history_pending,
            added_again: Vec::new(),
        })
    }

    /// The version of `p` that names the list `a` of `readers`, over the merged body as `edit`
    /// leaves it. `RetryLater` 68, nothing signed, when a head or that body removes one of them
    /// and the body doesn't lift it: the removal came after the list was begun.
    pub(crate) async fn name_list(
        &self,
        p: &PolicyId,
        a: &VersionName,
        readers: &[Reader],
        made: &[VersionName],
        edit: impl FnOnce(&mut PolicyBody) -> Result<(), Refused>,
    ) -> Result<VersionName, Refused> {
        let heads = self.heads(p).await?;
        let (_, mut body) = self.policy.merge_base(p).await?;
        body.acl = Some(a.name().clone());
        edit(&mut body)?;
        let gone = (readers.iter().map(|r| &r.person)).find(|x| left_removed(&heads, &body, x));
        if let Some(x) = gone {
            return Err(refusal::let_go_meanwhile(x, &p.pid));
        }
        self.change(p, body, made).await
    }

    /// H1's heads among `p`'s held data versions: `Valid`, and no `Valid` held version of the
    /// same object names it as `O_PARENT` (never the capped `Heads::all`).
    pub(crate) async fn data_heads(
        &self,
        p: &PolicyId,
    ) -> Result<Vec<(VersionName, ndn_object::Envelope)>, Refused> {
        let mut valid = Vec::new();
        for v in self.policy.held_data(p).await? {
            if self.policy.judge(&v).await == Verdict::Valid
                && let Some(env) = self.envelope_of(v.name())?
            {
                valid.push((v, env));
            }
        }
        let named: BTreeSet<Name> = valid
            .iter()
            .flat_map(|(_, e)| e.parents.iter().cloned())
            .collect();
        Ok(valid
            .into_iter()
            .filter(|(v, _)| !named.contains(v.name()))
            .collect())
    }

    /// The earlier list versions a reader added with `e.from` receives (L4): `Current`, the
    /// `ACL_REF`s of the valid data heads held under `p`; `History`, every earlier version of
    /// the list held here. `list` itself is never among them.
    pub(crate) async fn history_of(
        &self,
        p: &PolicyId,
        list: &ListName,
        from: From,
    ) -> Result<Vec<ListName>, Refused> {
        let mut out: BTreeSet<ListName> = BTreeSet::new();
        match from {
            From::Now => {}
            From::Current => {
                for (v, env) in self.data_heads(p).await? {
                    let _ = v;
                    if let Some(acl) = env.acl
                        && let Ok(a) = ListName::parse(&acl)
                    {
                        out.insert(a);
                    }
                }
            }
            From::History => {
                for full in self.objects.store().held(&list.prefix()) {
                    let bare =
                        Name::from_components(full.components()[..full.len() - 1].iter().cloned());
                    if let Ok(a) = ListName::parse(&bare) {
                        out.insert(a);
                    }
                }
            }
        }
        out.remove(list);
        Ok(out.into_iter().filter(|a| a.lid == list.lid).collect())
    }

    /// Wrap the CKs of `e`'s history versions to their key (≤ the budget); returns the count
    /// left. None for whom a head removes by now: they are named in `pending`. What is put
    /// joins the last, for [`show`](Self::show).
    async fn wrap_history(
        &self,
        p: &PolicyId,
        pv: &VersionName,
        list: &ListName,
        e: &ReaderEntry,
        (budget, pending, made): (&mut usize, &mut Vec<(Name, Refused)>, &mut Vec<VersionName>),
    ) -> Result<u32, Refused> {
        let public = match self.keys.current(&e.person).await {
            KeyAnswer::Key(k) if k.key == e.key => k.public,
            _ => return Ok(0),
        };
        if self.policy.removed(p).await?.contains(&e.person) {
            pending.push((e.person.clone(), refusal::was_let_go(&e.person)));
            return Ok(0);
        }
        let claim = self.claim(&pv.pid()).await?;
        let mut drafts = Vec::new();
        let mut left = 0u32;
        for old in self.history_of(p, list, e.from).await? {
            let got = self.open_list(&old, |_| no_packet(&old)).await;
            let (ck, _, rl) = match got {
                Ok(Got::Yes(x)) => x,
                Ok(Got::Want(w)) => {
                    pending.push((old.name(), refusal::not_held(&w)));
                    continue;
                }
                Err(err) => {
                    pending.push((old.name(), err));
                    continue;
                }
            };
            let tag = reader_tag_for(rl.t.expose(), &public)?;
            if !self.objects.store().held(&old.key_prefix(&tag)).is_empty() {
                continue;
            }
            if *budget == 0 {
                left += 1;
                continue;
            }
            let w = ck.wrap_to(&public, &old.key_prefix(&tag).encode_to_tlv())?;
            drafts.push(key_draft(&old, old.lid, &tag, &w, pv, &claim));
            *budget -= 1;
        }
        made.extend(self.put(drafts).await?);
        Ok(left)
    }

    /// The X25519 public keys of this person's that every earlier list version may be given to, each
    /// while it is their current one: those that the host knows to have come of what the person did
    /// on this device. Whoever can sign the person's trust context can list a key of their own
    /// there, and certify one under the same name.
    pub fn gives_older_to(&self, keys: BTreeSet<[u8; 32]>) {
        *self.older_to.lock() = keys;
    }

    /// How many of the things that stand in this person's own `p` don't open here, as they lie
    /// under a list version made for a key this device never had.
    pub async fn shut(&self, p: &PolicyId) -> Result<usize, Refused> {
        self.owner_only(p)?;
        let context = self.keys.held(&p.owner);
        let list = ListName {
            owner: p.owner.clone(),
            lid: lid_of(p),
            vd: [0; 32],
        };
        if context.is_none_or(|c| !revokes_enc_key(&c, &p.owner)) {
            return Ok(0);
        }
        self.forget_shut().await?;
        let mut shut = BTreeSet::new();
        for old in self.history_of(p, &list, From::History).await? {
            let with = self.objects.store().held(&old.keys_prefix()).len();
            let known = self.looked.lock().get(&old).copied();
            match known {
                Some(None) => continue,
                Some(Some(before)) if before == with => {
                    shut.insert(old.name());
                    continue;
                }
                _ => {}
            }
            match self.open_list(&old, |_| no_packet(&old)).await {
                Ok(Got::Yes(_)) => {
                    self.looked.lock().insert(old, None);
                }
                Err(e) if is(&e, NextStep::UseOtherDevice, 1) => {
                    shut.insert(old.name());
                    self.looked.lock().insert(old, Some(with));
                }
                // On its way, or damaged.
                Ok(Got::Want(_)) | Err(_) => {}
            }
        }
        if shut.is_empty() {
            return Ok(0);
        }
        let heads = self.data_heads(p).await?;
        let of: BTreeSet<Name> = (heads.into_iter())
            .filter(|(_, e)| e.acl.as_ref().is_some_and(|a| shut.contains(a)))
            .map(|(v, _)| v.pid())
            .collect();
        Ok(of.len())
    }

    /// Whether something that stands in this person's own `p` lies under a list version made for
    /// one of their earlier keys `keys`, and so doesn't open on a device that has their current
    /// key and none of `keys`.
    pub async fn lies_under(&self, p: &PolicyId, keys: &BTreeSet<Name>) -> Result<bool, Refused> {
        self.owner_only(p)?;
        let KeyAnswer::Key(own) = self.keys.current(&p.owner).await else {
            return Ok(false);
        };
        let stand = (self.data_heads(p).await?.into_iter()).filter_map(|(_, e)| e.acl);
        for acl in stand.collect::<BTreeSet<Name>>() {
            let list = ListName::parse(&acl)?;
            let Ok(Got::Yes((_, _, rl))) = self.open_list(&list, |_| no_packet(&list)).await else {
                continue;
            };
            let tag = reader_tag_for(rl.t.expose(), &own.public)?;
            if keys.contains(&rl.own_key)
                && self.objects.store().held(&list.key_prefix(&tag)).is_empty()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Wrap the CK of every earlier list version made for a key of this person's that is revoked
    /// now to their current key, where that has none (≤ the budget), if the host lets that key
    /// have them ([`gives_older_to`](Self::gives_older_to)): a device that got the
    /// current key alone has no other way to what lies under them. One made for a key that isn't
    /// revoked may be of a revocation under way, which leaves the current key out. What is put,
    /// for [`show`](Self::show), and the count left.
    async fn wrap_own(
        &self,
        p: &PolicyId,
        pv: &VersionName,
        list: &ListName,
        budget: &mut usize,
    ) -> Result<(Vec<VersionName>, u32), Refused> {
        let context = (self.keys.held(&p.owner)).filter(|c| revokes_enc_key(c, &p.owner));
        let (Some(context), KeyAnswer::Key(own)) = (context, self.keys.current(&p.owner).await)
        else {
            return Ok((Vec::new(), 0));
        };
        if !self.older_to.lock().contains(&own.public) {
            return Ok((Vec::new(), 0));
        }
        self.forget_shut().await?;
        let mut wrapped = Vec::new();
        let mut left = 0;
        for old in self.history_of(p, list, From::History).await? {
            let at = (old.clone(), own.key.clone());
            let has = |tag: &[u8; 16]| !self.objects.store().held(&old.key_prefix(tag)).is_empty();
            let packets = || self.objects.store().held(&old.keys_prefix()).len();
            let known = self.older.lock().get(&at).copied();
            match known {
                Some(Older::Kept) => continue,
                Some(Older::Tag(tag)) if has(&tag) => continue,
                Some(Older::Shut(with)) if with == packets() => continue,
                _ => {}
            }
            let with = packets();
            // What only another device can open, that one gives.
            let Ok(Got::Yes((ck, _, rl))) = self.open_list(&old, |_| no_packet(&old)).await else {
                self.older.lock().insert(at, Older::Shut(with));
                continue;
            };
            if !context.is_revoked(&rl.own_key) {
                self.older.lock().insert(at, Older::Kept);
                continue;
            }
            let tag = reader_tag_for(rl.t.expose(), &own.public)?;
            self.older.lock().insert(at, Older::Tag(tag));
            if has(&tag) {
                continue;
            }
            if *budget == 0 {
                left += 1;
                continue;
            }
            let w = ck.wrap_to(&own.public, &old.key_prefix(&tag).encode_to_tlv())?;
            wrapped.push((old, tag, w));
            *budget -= 1;
        }
        if wrapped.is_empty() {
            return Ok((Vec::new(), left));
        }
        let claim = self.claim(&pv.pid()).await?;
        let drafts = (wrapped.iter())
            .map(|(old, tag, w)| key_draft(old, old.lid, tag, w, pv, &claim))
            .collect();
        Ok((self.put(drafts).await?, left))
    }

    /// Record that `person`'s context was fetched with MustBeFresh, beginning at `began`
    /// ([`ndn_policy::Policy::fetching`], taken before it), and `version` is the version it
    /// answered. When that is the version held, `wrap_pending` may wrap to the key it lists
    /// for [`REFRESH`] from `began` (L3, "refreshed first"); a failed or older answer
    /// records nothing. In memory only. Whether it was recorded.
    pub fn refreshed(&self, person: &Name, began: &Fetching, version: u64) -> bool {
        if self.keys.held(person).map(|c| c.version()) != Some(version) {
            return false;
        }
        let mut at = self.refreshed.lock();
        let at = at.entry(person.clone()).or_default();
        *at = (*at).max(began.ms);
        true
    }

    /// Whether `person`'s context was refreshed within [`REFRESH`].
    fn fresh(&self, person: &Name) -> bool {
        let now = self.now();
        self.refreshed
            .lock()
            .get(person)
            .is_some_and(|t| now.saturating_sub(*t) <= REFRESH)
    }

    /// L3, L4: wrap the current list's CK to listed readers that lack a packet, only to the
    /// key Name the version records while it is still their current, unrevoked key in a
    /// context the caller refreshed within [`REFRESH`] ([`Access::refreshed`]); then the
    /// history packets left.
    pub async fn wrap_pending(&self, p: &PolicyId) -> Result<Changed, Refused> {
        self.owner_only(p)?;
        let _turn = self.turn.lock().await;
        self.no_hold(p).await?;
        let heads = self.heads(p).await?;
        let acls = Access::acls(&heads);
        let a = match acls.as_slice() {
            [Some(a)] => a.clone(),
            [None] | [] => return Err(refusal::no_list(format_args!("{}", p.pid))),
            _ => {
                return Err(refusal::lists_disagree(
                    format_args!("the heads of {} name different lists", p.pid),
                    true,
                ));
            }
        };
        let pv = heads[0].0.clone();
        let list = ListName::parse(&a)?;
        let (ck, _, rl) = match self
            .open_list(&list, |_| {
                refusal::grant_missing(format_args!("no packet of this person under {a}"))
            })
            .await?
        {
            Got::Yes(x) => x,
            Got::Want(w) => return Err(refusal::not_held(&w)),
        };
        let claim = self.claim(&pv.pid()).await?;
        let removed = self.policy.removed(p).await?;
        let (gone, listed): (Vec<_>, Vec<_>) =
            (rl.readers.iter()).partition(|e| removed.contains(&e.person));
        let mut pending: Vec<(Name, Refused)> = gone
            .iter()
            .map(|e| (e.person.clone(), refusal::was_let_go(&e.person)))
            .collect();
        let mut drafts = Vec::new();
        for e in &listed {
            let current = match self.keys.current(&e.person).await {
                KeyAnswer::Key(k) => k,
                KeyAnswer::Unproven(w) => {
                    pending.push((e.person.clone(), refusal::not_held(&w)));
                    continue;
                }
                KeyAnswer::Refused(err) => {
                    pending.push((e.person.clone(), err));
                    continue;
                }
            };
            if e.key.is_empty() || current.key != e.key {
                pending.push((
                    e.person.clone(),
                    refusal::confirm_key(&e.person, &e.key, &current.key),
                ));
                continue;
            }
            let tag = match reader_tag_for(rl.t.expose(), &current.public) {
                Ok(t) => t,
                Err(err) => {
                    pending.push((e.person.clone(), err));
                    continue;
                }
            };
            if !self.objects.store().held(&list.key_prefix(&tag)).is_empty() {
                continue;
            }
            // L3 "refreshed first": wrap only to a key from a context refreshed recently.
            if !self.fresh(&e.person) {
                pending.push((e.person.clone(), refusal::not_refreshed(&e.person)));
                continue;
            }
            match ck.wrap_to(&current.public, &list.key_prefix(&tag).encode_to_tlv()) {
                Ok(w) => drafts.push(key_draft(&list, list.lid, &tag, &w, &pv, &claim)),
                Err(err) => pending.push((e.person.clone(), err)),
            }
        }
        drop(ck);
        let mut made = self.put(drafts).await?;
        let mut budget = HISTORY_MAX;
        let (own, mut history_pending) = self.wrap_own(p, &pv, &list, &mut budget).await?;
        made.extend(own);
        for e in listed {
            if e.from == From::Now || e.key.is_empty() {
                continue;
            }
            if !self.fresh(&e.person) {
                if !pending.iter().any(|(p, _)| *p == e.person) {
                    pending.push((e.person.clone(), refusal::not_refreshed(&e.person)));
                }
                continue;
            }
            let told = (&mut budget, &mut pending, &mut made);
            history_pending += self.wrap_history(p, &pv, &list, e, told).await?;
        }
        self.show(&made).await?;
        Ok(Changed {
            version: VersionName::parse(a)?,
            policy: pv,
            pending,
            history_pending,
            added_again: Vec::new(),
        })
    }

    /// L5: the intersection of the readers every current list names; additions only some name
    /// (to confirm): a reader one list adds over its own `O_PARENT` lists; and everybody else
    /// some list names, whom a concurrent change dropped, or who was added further back. A list
    /// this device cannot open is an error (fail closed).
    pub async fn readers(&self, p: &PolicyId) -> Result<Readers, Refused> {
        self.readers_of(&self.heads(p).await?).await
    }

    /// What [`Self::readers`] of `p` still lacks here: the Names to fetch before each list the
    /// heads name can be read. Empty when no fetch is known to help.
    pub async fn readers_want(&self, p: &PolicyId) -> Result<Vec<Name>, Refused> {
        let mut want = Vec::new();
        for acl in Access::acls(&self.heads(p).await?).into_iter().flatten() {
            let a = ListName::parse(&acl)?;
            if let Ok(Got::Want(w)) = self.open_list(&a, |_| refusal::grant_missing("")).await {
                want.extend(w);
            }
        }
        want.sort();
        want.dedup();
        Ok(want)
    }

    /// Whom the one list of `p` names without a recorded key: theirs didn't resolve when it was
    /// made, [`wrap_pending`](Self::wrap_pending) gives them none, and only another list does.
    /// Nobody while the heads name several lists or none. Whom a head lets go isn't named.
    pub async fn keyless(&self, p: &PolicyId) -> Result<Vec<Name>, Refused> {
        let acls = Access::acls(&self.heads(p).await?);
        let [Some(acl)] = acls.as_slice() else {
            return Ok(Vec::new());
        };
        let a = ListName::parse(acl)?;
        let no_packet =
            |_: &_| refusal::grant_missing(format_args!("no packet of this person under {acl}"));
        let rl = match self.open_list(&a, no_packet).await? {
            Got::Yes((_, _, rl)) => rl,
            Got::Want(w) => return Err(refusal::not_held(&w)),
        };
        let removed = self.policy.removed(p).await?;
        Ok((rl.readers.into_iter())
            .filter(|e| e.key.is_empty() && !removed.contains(&e.person))
            .map(|e| e.person)
            .collect())
    }

    /// Whom the one list of `p` names and gives nothing yet, as far as it can be told here: their
    /// key isn't known, or [`wrap_pending`](Self::wrap_pending) has a packet to make for them.
    /// Not who has another key than the version records: only another list serves them. Nobody
    /// while the heads name several lists or none, and nobody a head lets go.
    pub async fn unserved(&self, p: &PolicyId) -> Result<Vec<Name>, Refused> {
        let acls = Access::acls(&self.heads(p).await?);
        let [Some(acl)] = acls.as_slice() else {
            return Ok(Vec::new());
        };
        let a = ListName::parse(acl)?;
        let no_packet =
            |_: &_| refusal::grant_missing(format_args!("no packet of this person under {acl}"));
        let rl = match self.open_list(&a, no_packet).await? {
            Got::Yes((_, _, rl)) => rl,
            Got::Want(w) => return Err(refusal::not_held(&w)),
        };
        let removed = self.policy.removed(p).await?;
        let mut out = Vec::new();
        for e in rl.readers {
            let served = match self.keys.current(&e.person).await {
                _ if e.key.is_empty() => false,
                KeyAnswer::Key(k) if k.key == e.key => {
                    let tag = reader_tag_for(rl.t.expose(), &k.public)?;
                    !self.objects.store().held(&a.key_prefix(&tag)).is_empty()
                }
                KeyAnswer::Key(_) => true,
                KeyAnswer::Unproven(_) | KeyAnswer::Refused(_) => false,
            };
            if !served && !removed.contains(&e.person) {
                out.push(e.person);
            }
        }
        Ok(out)
    }

    /// [`Self::readers`] over the lists `heads` name. A list that names nobody and was made from
    /// none lets nobody go: beside others it says nothing.
    async fn readers_of(&self, heads: &[(VersionName, PolicyBody)]) -> Result<Readers, Refused> {
        let mut sets: Vec<BTreeMap<Name, From>> = Vec::new();
        let mut added: BTreeSet<Name> = BTreeSet::new();
        for acl in Access::acls(heads) {
            let Some(acl) = acl else {
                sets.push(BTreeMap::new());
                continue;
            };
            let a = ListName::parse(&acl)?;
            match self
                .list_readers(&a, |_| {
                    refusal::seal_not_a_reader(format_args!("no packet of yours under {acl}"))
                })
                .await?
            {
                Got::Yes((set, _))
                    if set.is_empty()
                        && (self.envelope_of(&a.name())?).is_some_and(|e| e.parents.is_empty()) => {
                }
                Got::Yes((set, add)) => {
                    sets.push(set);
                    added.extend(add);
                }
                Got::Want(w) => return Err(refusal::not_held(&w)),
            }
        }
        Ok(intersect(&sets, &added))
    }

    /// List version `a`'s readers, and those of them no list version it supersedes lists
    /// (its additions): its `O_PARENT`s, and through a parent with an empty reader list (an
    /// RK5 link) that one's, ≤ 64 versions. A parent that does not open here lists no one.
    pub(crate) async fn list_readers(
        &self,
        a: &ListName,
        none: impl FnOnce(&[[u8; 16]]) -> Refused,
    ) -> Result<Got<(BTreeMap<Name, From>, BTreeSet<Name>)>, Refused> {
        let set: BTreeMap<Name, From> = match self.open_list(a, none).await? {
            Got::Yes((_, _, rl)) => rl
                .readers
                .iter()
                .map(|e| (e.person.clone(), e.from))
                .collect(),
            Got::Want(w) => return Ok(Got::Want(w)),
        };
        let before = self.superseded_readers(a).await?;
        let added = set
            .keys()
            .filter(|p| !before.contains(*p))
            .cloned()
            .collect();
        Ok(Got::Yes((set, added)))
    }

    /// The readers of the list versions `a` supersedes, as [`Self::list_readers`] walks them.
    async fn superseded_readers(&self, a: &ListName) -> Result<BTreeSet<Name>, Refused> {
        let mut before: BTreeSet<Name> = BTreeSet::new();
        let mut queue: Vec<Name> = self
            .envelope_of(&a.name())?
            .map(|e| e.parents)
            .unwrap_or_default();
        let mut seen: BTreeSet<Name> = BTreeSet::new();
        while let Some(q) = queue.pop() {
            if seen.len() >= SUPERSEDE_STEPS || !seen.insert(q.clone()) {
                continue;
            }
            let Ok(ql) = ListName::parse(&q) else {
                continue;
            };
            if let Ok(Got::Yes((_, _, rl))) =
                self.open_list(&ql, |_| refusal::grant_missing("")).await
            {
                if rl.readers.is_empty() {
                    if let Some(env) = self.envelope_of(&q)? {
                        queue.extend(env.parents);
                    }
                } else {
                    before.extend(rl.readers.iter().map(|e| e.person.clone()));
                }
            }
        }
        Ok(before)
    }

    /// L7: whether `p`'s current list is stale (any current list, when heads disagree).
    pub async fn stale(&self, p: &PolicyId) -> Result<bool, Refused> {
        Ok(!self.stale_by(p).await?.is_empty())
    }

    /// L7: whose revocations made `p`'s current lists stale; nobody's while none is.
    pub async fn stale_by(&self, p: &PolicyId) -> Result<BTreeSet<Name>, Refused> {
        let heads = self.heads(p).await?;
        let mut by = BTreeSet::new();
        for acl in Access::acls(&heads).into_iter().flatten() {
            let a = ListName::parse(&acl)?;
            match self.list_stale_by(&a).await? {
                Got::Yes(some) => by.extend(some),
                Got::Want(w) => return Err(refusal::not_held(&w)),
            }
        }
        Ok(by)
    }

    /// L7 for one list version: its signer is revoked (by any source; that is `O`'s doing), or
    /// a key Name its `A_READERS` records (`O`'s or a reader's) is revoked in that person's
    /// newest held context. Name comparisons only.
    pub(crate) async fn list_stale_by(&self, a: &ListName) -> Result<Got<BTreeSet<Name>>, Refused> {
        let v = VersionName::parse(a.name())?;
        let mut by = BTreeSet::new();
        if let Verdict::Refused(e) = self.policy.judge(&v).await
            && is(&e, NextStep::AskOwner, 38)
        {
            by.insert(a.owner.clone());
        }
        let opened = self
            .open_list(a, |_| {
                refusal::seal_not_a_reader(format_args!("no packet of yours under {}", a.name()))
            })
            .await;
        let rl = match opened {
            Ok(Got::Yes((_, _, rl))) => rl,
            // A revoked signer's list is stale, whether it opens here or not.
            _ if !by.is_empty() => return Ok(Got::Yes(by)),
            Ok(Got::Want(w)) => return Ok(Got::Want(w)),
            Err(e) => return Err(e),
        };
        by.extend(self.stale_names(&a.owner, &rl).cloned());
        Ok(Got::Yes(by))
    }

    /// Whose key Names, as `rl` records them, are revoked in their newest held contexts.
    pub(crate) fn stale_names<'a>(
        &'a self,
        owner: &'a Name,
        rl: &'a ReaderList,
    ) -> impl Iterator<Item = &'a Name> {
        let own = std::iter::once((owner, &rl.own_key));
        let of = own.chain(rl.readers.iter().map(|e| (&e.person, &e.key)));
        of.filter(|(person, key)| {
            !key.is_empty() && self.keys.held(person).is_some_and(|c| c.is_revoked(key))
        })
        .map(|(person, _)| person)
    }

    /// The persons whose contexts L7's bounded freshness refreshes at least once per
    /// [`REFRESH`]: `O` and every reader listed with a key Name in the
    /// current lists this device opens, each once across all lists.
    pub async fn refresh_targets(&self) -> Result<Vec<Name>, Refused> {
        let mut out = BTreeSet::new();
        for p in self.policy.policies() {
            let Ok(heads) = self.heads(&p).await else {
                continue;
            };
            for acl in Access::acls(&heads).into_iter().flatten() {
                let Ok(a) = ListName::parse(&acl) else {
                    continue;
                };
                if let Ok(Got::Yes((_, _, rl))) =
                    self.open_list(&a, |_| refusal::grant_missing("")).await
                {
                    out.insert(a.owner.clone());
                    out.extend(
                        rl.readers
                            .iter()
                            .filter(|e| !e.key.is_empty())
                            .map(|e| e.person.clone()),
                    );
                }
            }
        }
        out.remove(self.person());
        Ok(out.into_iter().collect())
    }

    /// L6: the prefixes this device registers: `/<O>/32=key/<lid>` and `/<O>/32=acl/<lid>`
    /// of each list of each policy its person owns or writes under. Not of those it only
    /// reads: answering for a list would show that this person reads it.
    pub async fn serve_prefixes(&self) -> Result<Vec<Name>, Refused> {
        let me = self.person().clone();
        let mut out = BTreeSet::new();
        for p in self.policy.policies() {
            let Ok(heads) = self.heads(&p).await else {
                continue;
            };
            if heads.iter().all(|(_, b)| b.acl.is_none()) {
                continue;
            }
            let mine = p.owner == me
                || self
                    .policy
                    .members(&p)
                    .await
                    .is_ok_and(|m| m.writers.contains(&me));
            if mine {
                let lid = lid_of(&p);
                out.insert(crate::wire::key_list_prefix(&p.owner, &lid));
                out.insert(list_prefix(&p.owner, &lid));
            }
        }
        Ok(out.into_iter().collect())
    }
}

/// The removals of `person` that `b` carries and does not lift.
fn standing<'a>(b: &'a PolicyBody, person: &'a Name) -> impl Iterator<Item = &'a Removal> {
    (b.removes.iter()).filter(move |e| e.person == *person && !b.lifts(e))
}

/// Whether a version of `body` over `heads` leaves `person` removed, by an entry of its own or of
/// a head that it doesn't lift.
fn left_removed(heads: &[(VersionName, PolicyBody)], body: &PolicyBody, person: &Name) -> bool {
    (heads.iter().map(|(_, b)| b).chain([body]))
        .any(|b| standing(b, person).any(|e| !body.lifts(e)))
}

/// L5's intersection, the additions (`added`) not in it, to confirm, and everybody else.
pub(crate) fn intersect(sets: &[BTreeMap<Name, From>], added: &BTreeSet<Name>) -> Readers {
    let Some(first) = sets.first() else {
        return Readers::default();
    };
    let mut agreed = Vec::new();
    let mut all: BTreeMap<Name, From> = BTreeMap::new();
    for s in sets {
        for (p, f) in s {
            all.entry(p.clone()).or_insert(*f);
        }
    }
    for (p, f) in first {
        if sets.iter().all(|s| s.contains_key(p)) {
            agreed.push(Reader {
                person: p.clone(),
                from: *f,
            });
        }
    }
    let (confirm, elsewhere) = all
        .into_iter()
        .filter(|(p, _)| !sets.iter().all(|s| s.contains_key(p)))
        .map(|(person, from)| Reader { person, from })
        .partition(|r| added.contains(&r.person));
    Readers {
        agreed,
        confirm,
        elsewhere,
    }
}

/// Whether `context` revokes an encryption key of `owner`'s.
fn revokes_enc_key(context: &SignedTrustContext, owner: &Name) -> bool {
    let mut revoked = context.revocations().iter();
    revoked.any(|key| is_enc_key_name(owner, key))
}

/// No packet of this person's keys held here is under `old`.
fn no_packet(old: &ListName) -> Refused {
    refusal::other_device(format_args!(
        "no person key held on this device opens {}",
        old.name()
    ))
}

/// A key packet draft at `/<O>/32=key/<lid>/<A vd>/<B>`.
pub(crate) fn key_draft(
    list: &ListName,
    lid: ObjectRoot,
    tag: &[u8; 16],
    wrapped: &[u8; 92],
    pv: &VersionName,
    claim: &ndn_signer::Claim,
) -> Draft {
    Draft {
        oid: Some(Oid {
            root: lid,
            readable: vec![generic(&list.vd), generic(tag)],
        }),
        kind: KIND_KEY,
        parents: Vec::new(),
        policy: Some(pv.clone()),
        claim: claim.clone(),
        value: Value::Plain(encode_wrapped(wrapped)),
        path: None,
    }
}
