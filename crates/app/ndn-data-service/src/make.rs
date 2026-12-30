//! Making a collection, who is in it, and letting somebody go
//! (`docs/specs/data-service.md`, Making; Letting go).

use std::collections::BTreeSet;
use std::time::Duration;

use bytes::Bytes;
use ndn_access::Reader;
use ndn_data_client::{LetGo, Lost, Members, Sharing};
use ndn_join::{Code, Offer};
use ndn_notice::group_of;
use ndn_object::{ObjectRoot, Oid, PRIVATE, SHARED, is_for_few};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{CutBound, PolicyBody, PolicyId, RemovalCut};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::StreamKey;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::index::made_at;
use crate::refusal;
use crate::service::Parts;
use crate::store::{self, record};

/// How long a device that didn't make a collection waits for its list before it gives it one.
const LISTED_WITHIN: Duration = Duration::from_secs(60);

fn is_private(p: &PolicyId) -> bool {
    let last = p.pid.components().last();
    is_for_few(&p.pid) && last.is_some_and(|c| c.value[..] == *PRIVATE)
}

/// What the collection of `owner`'s with this root is called.
pub(crate) fn id_of(owner: &Name, root: [u8; 16], sharing: Sharing) -> PolicyId {
    let pid = oid_of(root, sharing).pid();
    let owner = owner.clone();
    PolicyId { owner, pid }
}

fn oid_of(root: [u8; 16], sharing: Sharing) -> Oid {
    let word = match sharing {
        Sharing::Public => None,
        Sharing::Private => Some(PRIVATE),
        _ => Some(SHARED),
    };
    let word = word.map(|w| NameComponent::generic(Bytes::from_static(w)));
    Oid {
        root: ObjectRoot(root),
        readable: word.into_iter().collect(),
    }
}

/// `/localhost/ndn-data/making/<pid>`: this collection lacks its list still.
fn making(p: &PolicyId) -> Name {
    record("making").append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

fn is(e: &Refused, class: NextStep, n: u8) -> bool {
    e.reason == Reason::new(class, n)
}

/// What `cut` and `owed` would lose, and how many.
fn lost(cut: &RemovalCut, owed: usize) -> (Lost, u32) {
    let mut names: Vec<Bytes> = cut.left_out.iter().map(Name::encode_to_tlv).collect();
    let mut streams: Vec<Vec<u8>> = (cut.dropped.iter())
        .map(|s| {
            let lane = s.lane.to_be_bytes();
            [&s.key_digest[..], &lane, &s.pid.encode_to_tlv()].concat()
        })
        .collect();
    names.sort();
    streams.sort();
    let mut all = Sha256::new();
    // Of what never came nobody knows more than that there is something.
    all.update([u8::from(owed > 0)]);
    for of in names
        .iter()
        .map(|n| &n[..])
        .chain(streams.iter().map(|s| &s[..]))
    {
        all.update((of.len() as u64).to_be_bytes());
        all.update(of);
    }
    let count = names.len() + streams.len() + owed;
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    (Lost(all.finalize().into()), count)
}

impl Parts {
    /// The collection of this person's with this root, made if it isn't there: the same root
    /// gives the same one again.
    pub(crate) async fn create(
        &self,
        root: [u8; 16],
        sharing: Sharing,
    ) -> Result<PolicyId, Refused> {
        let p = id_of(&self.me.person, root, sharing);
        let _one = self.making.lock().await;
        if self.policy.policies().contains(&p) {
            self.finish(&p).await?;
        } else {
            self.has_room(&group_of(&p)).await?;
            if sharing != Sharing::Public {
                self.ds.insert(making(&p), Bytes::from_static(&[1]));
            }
            self.ds.insert(made_at(&p), Bytes::from_static(&[1]));
            store::sync(&self.ds).await?;
            let claim = self.claim(&p).await?;
            let body = PolicyBody {
                scope: vec![Name::root()],
                ..PolicyBody::default()
            };
            self.policy
                .create(&claim, oid_of(root, sharing), body)
                .await?;
            self.reasons.made(&p);
            self.finish(&p).await?;
        }
        if !self.is_followed(&p) {
            self.follow_all(vec![p.clone()]).await;
        }
        Ok(p)
    }

    /// Whether `p` lacks the list it was made for.
    pub(crate) fn is_unfinished(&self, p: &PolicyId) -> bool {
        self.ds.get(&making(p)).is_some()
    }

    /// Whether `p` is for few and none of its rules in force names a list: another device makes
    /// it, and nothing can be sealed.
    async fn lacks_list(&self, p: &PolicyId) -> bool {
        is_for_few(&p.pid)
            && (self.policy.policy_heads(p).await).is_ok_and(|heads| {
                !heads.is_empty() && heads.iter().all(|v| self.policy.acl_of(v).is_none())
            })
    }

    /// Learn which collections lack their list, and give one to those of this person's that
    /// another device made and whose list didn't come: that device may be gone. Lists made apart
    /// become one. When to look again.
    pub(crate) async fn list_the_unlisted(&self) -> Option<Instant> {
        let mut without = BTreeSet::new();
        for p in self.policy.policies() {
            if self.lacks_list(&p).await {
                without.insert(p);
            }
        }
        self.unlisted.lock().retain(|p, _| without.contains(p));
        let mut next: Option<Instant> = None;
        for p in without {
            let now = Instant::now();
            let mut at = *(self.unlisted.lock().entry(p.clone())).or_insert(now + LISTED_WITHIN);
            // The one that makes it here is told to again at each round.
            if p.owner != self.me.person || self.is_unfinished(&p) {
                continue;
            }
            if at <= now {
                let _one = self.making.lock().await;
                // Rules of another device are built on by what the person's context says since.
                if let Err(e) = self.refresh(&self.me.person).await {
                    tracing::debug!(why = %e.why, "the person's own context is not fetched fresh");
                }
                match self.list_first(&p).await {
                    Ok(()) => continue,
                    Err(e) => {
                        tracing::warn!(collection = %p.prefix(), why = %e.why, "it has no list");
                        at = Instant::now() + LISTED_WITHIN;
                        self.unlisted.lock().insert(p, at);
                    }
                }
            }
            next = Some(next.map_or(at, |n| n.min(at)));
        }
        next
    }

    /// Give `p` the list it was made for, if it lacks that still: until then nothing can be
    /// written in it.
    async fn finish(&self, p: &PolicyId) -> Result<(), Refused> {
        let at = making(p);
        if self.ds.get(&at).is_none() {
            return Ok(());
        }
        self.list_first(p).await?;
        self.ds.remove(&at);
        Ok(())
    }

    async fn list_first(&self, p: &PolicyId) -> Result<(), Refused> {
        let heads = self.policy.policy_heads(p).await?;
        if !heads.iter().any(|v| self.policy.acl_of(v).is_some()) {
            // Of a new store it isn't here yet.
            if self.access.own_current().await.is_err() {
                self.fetch_key(&self.me.person).await;
            }
            self.access.create_list(p, Vec::new()).await?;
        }
        Ok(())
    }

    /// Finish what an earlier run was making. Those that can't be yet are nobody's to use.
    pub(crate) async fn finish_all(&self) -> BTreeSet<PolicyId> {
        let _one = self.making.lock().await;
        let held = self.policy.policies();
        let mut unfinished = BTreeSet::new();
        for (at, _) in self.ds.scan_under(&record("making"), 0) {
            let name = at.components().last();
            let name = name.and_then(|c| Name::decode_from_tlv(c.value.clone()).ok());
            let p = name.and_then(|n| PolicyId::of_prefix(&n));
            let Some(p) = p.filter(|p| held.contains(p)) else {
                // It ended before the first version.
                self.ds.remove(&at);
                continue;
            };
            if let Err(e) = self.finish(&p).await {
                tracing::warn!(collection = %p.prefix(), why = %e.why, "it is not finished yet");
                unfinished.insert(p);
            }
        }
        unfinished
    }

    pub(crate) async fn sharing(&self, p: &PolicyId) -> Result<Sharing, Refused> {
        if is_private(p) {
            return Ok(Sharing::Private);
        }
        if is_for_few(&p.pid) {
            return Ok(Sharing::Shared);
        }
        let heads = self.policy.policy_heads(p).await?;
        if heads.is_empty() {
            return Err(refusal::on_hold());
        }
        Ok(
            match heads.iter().any(|v| self.policy.acl_of(v).is_some()) {
                true => Sharing::Shared,
                false => Sharing::Public,
            },
        )
    }

    pub(crate) async fn invite(&self, p: &PolicyId, offer: Offer) -> Result<Code, Refused> {
        if is_private(p) {
            return Err(refusal::private());
        }
        self.joins()?.invite(p, offer).await
    }

    pub(crate) async fn members(&self, p: &PolicyId) -> Result<Members, Refused> {
        use ndn_channel::Core as _;
        let (parties, _) = self.feed.local().parties(p).await?;
        let mut heads = self.policy.policy_heads(p).await?;
        heads.sort();
        let version = heads.first().ok_or_else(refusal::on_hold)?;
        Ok(Members::new(
            p.owner.clone(),
            parties.writers.into_iter().collect(),
            parties.readers.into_iter().collect(),
            self.split(p).await?.is_none(),
            version.name().clone(),
        ))
    }

    /// Whether the version `seen` of `p`'s rules is in force and has `person` in it.
    async fn has(&self, p: &PolicyId, seen: &Name, person: &Name) -> Result<bool, Refused> {
        let heads = self.policy.policy_heads(p).await?;
        let Some(head) = heads.iter().find(|v| v.name() == seen) else {
            return Ok(false);
        };
        if self.policy.body(head).await?.writers.contains(person) {
            return Ok(true);
        }
        let of = |all: &[Reader]| all.iter().any(|r| r.person == *person);
        let readers = self.access.readers(p).await?;
        Ok(of(&readers.agreed) || of(&readers.confirm) || of(&readers.elsewhere))
    }

    /// `person` is in `p` no more. `seen`: the version of the rules that had them in, as
    /// [`members`](Self::members) gave it; `agreed`: what may be lost.
    pub(crate) async fn let_go(
        &self,
        p: &PolicyId,
        person: &Name,
        seen: Option<&Name>,
        agreed: Option<Lost>,
    ) -> Result<LetGo, Refused> {
        if p.owner != self.me.person {
            return Err(refusal::owner_only());
        }
        if self.policy.removed(p).await?.contains(person) {
            // Asked twice, or by somebody who saw them let in again since?
            let again = match seen {
                Some(seen) => self.has(p, seen, person).await?,
                None => false,
            };
            if !again {
                return Ok(LetGo::Done);
            }
        }
        // What another device of this person's signed is built on once their context is known to
        // be the newest; without the network it is done beside that.
        let heads = self.policy.policy_heads(p).await?;
        let (base, _) = self.policy.merge_base(p).await?;
        if heads.iter().any(|h| !base.contains(h))
            && let Err(e) = self.refresh(&p.owner).await
        {
            tracing::debug!(why = %e.why, "somebody is let go beside another device's rules");
        }
        // Everything of theirs that is here stays; of who wrote nothing, nothing does.
        let mut upto: Vec<(StreamKey, u64)> =
            self.policy.positions(p, person).into_iter().collect();
        if upto.is_empty() {
            let none = StreamKey {
                key_digest: [0; 32],
                pid: p.pid.clone(),
                lane: 0,
            };
            upto.push((none, 0));
        }
        let bound = CutBound {
            held_before_ms: None,
            upto,
        };
        let cut = async || self.policy.removal_cut(p, person, bound.clone()).await;
        let owed = self.notices.status(p).owed;
        let now = cut().await?;
        let (what, count) = lost(&now, owed);
        if count > 0 && agreed != Some(what) {
            return Ok(LetGo::WouldLose { lost: what, count });
        }
        let gone = self.access.let_go(p, person, bound.clone(), &now.left_out);
        match gone.await {
            Ok(_) => {
                self.signed_so_far(p).await;
                Ok(LetGo::Done)
            }
            // Something came in between.
            Err(e) if is(&e, NextStep::RetryLater, 69) => {
                let (lost, count) = lost(&cut().await?, self.notices.status(p).owed);
                Ok(LetGo::WouldLose { lost, count })
            }
            Err(e) => Err(e),
        }
    }

    fn is_followed(&self, p: &PolicyId) -> bool {
        self.followed().contains(p)
    }
}
