//! Making a collection, who is in it, and letting somebody go
//! (`docs/specs/data-service.md`, Making; Letting go).

use std::collections::BTreeSet;

use bytes::Bytes;
use ndn_access::Reader;
use ndn_notice::group_of;
use ndn_object::{ObjectRoot, Oid};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{CutBound, PolicyBody, PolicyId, RemovalCut};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::StreamKey;
use sha2::{Digest, Sha256};

use crate::refusal;
use crate::service::{Parts, room};
use crate::store::{self, record};

/// Who a collection is for. Its name says when it is private, and its rules whether anybody may
/// read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    /// This person alone, for good.
    Private,
    /// Whom the person lets in.
    Shared,
    /// Everybody reads.
    Public,
}

/// Who is in a collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Members {
    pub owner: Name,
    /// The owner among them.
    pub writers: Vec<Name>,
    /// Who only reads; nobody is named where everybody may.
    pub readers: Vec<Name>,
    /// Whether every list names the same people; else a person has to settle it.
    pub settled: bool,
    /// The version of the rules that says so, for [`Service::let_go`](crate::Service::let_go).
    pub version: Name,
}

/// What is lost to everybody when somebody is let go, as it was shown: the very same is agreed
/// to by giving this back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost(pub [u8; 32]);

/// What came of letting somebody go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LetGo {
    /// They are in it no more.
    Done,
    /// They still are: so many things they wrote would be lost, and are to be agreed to first.
    WouldLose { lost: Lost, count: u32 },
}

/// What a private collection's name ends with, behind its root.
const PRIVATE: &[u8] = b"private";

pub(crate) fn is_private(p: &PolicyId) -> bool {
    let below = p.pid.components().get(1..).and_then(<[_]>::last);
    below.is_some_and(|c| c.value[..] == *PRIVATE)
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
        let private = sharing == Sharing::Private;
        let readable = private.then(|| NameComponent::generic(Bytes::from_static(PRIVATE)));
        let oid = Oid {
            root: ObjectRoot(root),
            readable: readable.into_iter().collect(),
        };
        let p = PolicyId {
            owner: self.me.person.clone(),
            pid: oid.pid(),
        };
        let _one = self.making.lock().await;
        if self.policy.policies().contains(&p) {
            self.finish(&p).await?;
        } else {
            room(&self.carried.lock().await.0, &group_of(&p))?;
            if sharing != Sharing::Public {
                self.ds.insert(making(&p), Bytes::from_static(&[1]));
                store::sync(&self.ds).await?;
            }
            let claim = self.claim(&p).await?;
            let body = PolicyBody {
                scope: vec![Name::root()],
                ..PolicyBody::default()
            };
            self.policy.create(&claim, oid, body).await?;
            self.finish(&p).await?;
        }
        if !self.is_followed(&p) {
            self.follow_all(vec![p.clone()]).await;
        }
        // Somebody who wants it for few must not get one that everybody reads.
        let is = self.sharing(&p).await?;
        if is != sharing {
            return Err(refusal::made_otherwise());
        }
        Ok(p)
    }

    /// Whether `p` lacks the list it was made for.
    pub(crate) fn is_unfinished(&self, p: &PolicyId) -> bool {
        self.ds.get(&making(p)).is_some()
    }

    /// Give `p` the list it was made for, if it lacks that still: until then anybody could read
    /// what is written in it.
    async fn finish(&self, p: &PolicyId) -> Result<(), Refused> {
        let at = making(p);
        if self.ds.get(&at).is_none() {
            return Ok(());
        }
        let heads = self.policy.policy_heads(p).await?;
        if !heads.iter().any(|v| self.policy.acl_of(v).is_some()) {
            // Of a new store it isn't here yet.
            if self.access.own_current().await.is_err() {
                self.fetch_key(&self.me.person).await;
            }
            self.access.create_list(p, Vec::new()).await?;
        }
        self.ds.remove(&at);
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
        let heads = self.policy.policy_heads(p).await?;
        Ok(
            match heads.iter().any(|v| self.policy.acl_of(v).is_some()) {
                true => Sharing::Shared,
                false => Sharing::Public,
            },
        )
    }

    pub(crate) async fn members(&self, p: &PolicyId) -> Result<Members, Refused> {
        use ndn_channel::Core as _;
        let (parties, _) = self.feed.local().parties(p).await?;
        let mut heads = self.policy.policy_heads(p).await?;
        heads.sort();
        let version = heads.first().ok_or_else(refusal::on_hold)?;
        Ok(Members {
            owner: p.owner.clone(),
            writers: parties.writers.into_iter().collect(),
            readers: parties.readers.into_iter().collect(),
            settled: self.split(p).await?.is_none(),
            version: version.name().clone(),
        })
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
