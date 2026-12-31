//! `Policy`: the only admission path on a device running `ndn-policy` (step 2 before
//! storage), the held-version index, policy authority (A1–A5) and the owner's verbs
//! (`create`, `change`, `ratify`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{
    Draft, KIND_ACL, KIND_DATA_MIN, KIND_KEY, KIND_POL, ObjectRoot, Objects, Oid, Value,
    VersionName, envelope, is_value, pieces_base,
};
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_refusal::Refused;
use ndn_security::{RecordBound, signed_region_digest};
use ndn_signer::{Claim, StreamKey};
use ndn_sync::{DataStore, StoreOp};
use parking_lot::{Mutex, MutexGuard};
use sha2::{Digest, Sha256};

use crate::changes::{self, Needs};
use crate::judge::{Pass, locator};
use crate::lineage::{beyond, carries, keeps_removals, restates, supersedes, union};
use crate::records::{R, W, key, scan, signer_r, signer_w, stream_r, stream_w};
use crate::refusal::{self, lagging};
use crate::revocation::{Revocation, RevocationSource};
use crate::trust::{Signer, Trust, TrustVerdict};
use crate::waits::{Need, Waiter, Waits};
use crate::wire::{CHECKPOINTS_MAX, Checkpoint, PolicyBody, PolicyId};

/// The most parents of one version.
const PARENTS: usize = ndn_object::PARENTS_MAX;

/// The bounds of one device (A4, §4.1 step 1, C3, H5). Tests shrink them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Caps {
    /// Full `pol` envelopes of unrevoked keys per (`O`, `pid`).
    pub envelopes_per_policy: usize,
    /// Tombstones per (`O`, revoked key), for each of `pol`, `acl` and `key` apart.
    pub tombs_per_key: usize,
    /// Verified Names per (`O`, revoked key), for each of `pol`, `acl` and `key` apart.
    pub verified_per_key: usize,
    /// Names pinned for pending judges.
    pub pins: usize,
    /// The pending set: copies and octets per device.
    pub pending: usize,
    pub pending_bytes: usize,
    /// … and per `W` and per face.
    pub pending_per_source: usize,
    pub pending_bytes_per_source: usize,
    /// Unheld links per (cut, tip) before a walk asks for nothing more.
    pub budget: usize,
    /// Held steps per `judge` call.
    pub steps: usize,
    /// (`PolicyId`, oid) pairs queued for `take_changed` (C1).
    pub changed: usize,
    /// Versions looked at for whose word one is (BY5).
    pub said_steps: usize,
}

impl Default for Caps {
    fn default() -> Self {
        Caps::DEFAULT
    }
}

impl Caps {
    pub(crate) const DEFAULT: Caps = Caps {
        envelopes_per_policy: 65_536,
        tombs_per_key: 65_536,
        verified_per_key: 4_096,
        pins: 4_096,
        pending: 4_096,
        pending_bytes: 64 << 20,
        pending_per_source: 256,
        pending_bytes_per_source: 4 << 20,
        budget: 256,
        steps: 65_536,
        changed: 4_096,
        said_steps: 4_096,
    };
}

/// The evidence ring's bound, and the alert queue's.
const EVIDENCE_MAX: usize = 64;
const ALERTS_MAX: usize = 64;

/// What `admit` came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// Authenticated and stored (as `Objects::admit` said).
    Stored(ndn_object::Admitted),
    /// A revoked key's `pol`, `acl` or `key` version, kept as a tombstone (A4).
    Tombstoned(VersionName),
    /// Past the tombstone cap: authenticated, only its Name kept (A4).
    Verified(VersionName),
    /// Step 2 is `Unproven`, or refused only by this device's lagging context: kept in the
    /// pending set until these are held or the context moves.
    Pending { want: Vec<Name> },
}

/// What the caller should look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyAlert {
    Equivocation {
        stream: StreamKey,
        wseq: u64,
        names: [Name; 2],
    },
    BadChain {
        name: Name,
    },
    /// Root device only: an in-force version with an ancestor signed by a checkpointed key
    /// outside `Kpre` (A2).
    Tainted {
        policy: PolicyId,
        version: Name,
    },
}

/// The members of a policy (S5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Members {
    pub writers: Vec<Name>,
    pub removed: Vec<Name>,
}

/// What the newest rules of a policy that fell with a removed or lost device say of this device's
/// own person, when they lie over the rules currently in force.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FallenAccess {
    /// They did not remove this person, and named them as a writer.
    pub writer: bool,
    /// They did not remove this person, and named a readers' list.
    pub reader: bool,
}

/// What a fallen `pol` version said of this device's own person before its body went: kept in its
/// tombstone so a member isn't told "ask the owner" while an older version is in force again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fallen {
    pub writer: bool,
    pub removed: bool,
    pub reader: bool,
}

impl Fallen {
    fn of(b: &PolicyBody, me: &Name) -> Fallen {
        let removed = b.removes.iter().any(|e| e.person == *me && !b.lifts(e));
        let writer = !removed && b.writers.iter().any(|w| w == me);
        let reader = !removed && b.acl.is_some();
        Fallen {
            writer,
            removed,
            reader,
        }
    }

    fn bits(self) -> u64 {
        u64::from(self.writer) | (u64::from(self.removed) << 1) | (u64::from(self.reader) << 2)
    }

    fn from_bits(bits: u64) -> Fallen {
        Fallen {
            writer: bits & 1 != 0,
            removed: bits & 2 != 0,
            reader: bits & 4 != 0,
        }
    }
}

/// [`Policy::may_announce`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MayAnnounce {
    Yes,
    No,
    /// Who else than the owner may is not known: the policy is on hold, or no version of it is
    /// in force here.
    NotYet,
}

/// A root-report entry: `version` carries `carries` because of a version signed by a
/// checkpointed key outside `Kpre` among its held ancestors (A2, R3l).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tainted {
    pub policy: PolicyId,
    pub version: Name,
    pub carries: PolicyBody,
}

/// Content of a revoked key's version a checkpoint does not carry; `None`: only a
/// tombstone is held ("content unavailable").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotAdopted {
    pub version: Name,
    pub content: Option<PolicyBody>,
}

/// What `ratify` signed and reports (D3.9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ratified {
    pub checkpoints: Vec<VersionName>,
    pub not_adopted: Vec<NotAdopted>,
    pub tainted: Vec<Tainted>,
    pub record_full: Vec<[u8; 32]>,
}

/// A held version's body.
#[derive(Clone, Debug)]
pub(crate) enum Body {
    /// A data-kind version, or an `acl`, `key` or `cap` one (no `POLICY`).
    Plain,
    Full(Arc<PolicyBody>),
    /// A revoked key's `pol`, `acl` or `key` envelope reduced to its header (A4).
    Tomb,
    /// A `pol` value in pieces not held here.
    Unread,
}

/// What step 2 last said of a held `pol` version.
#[derive(Clone, Debug)]
pub(crate) enum Authentic {
    Passed,
    /// Nothing certifies its key any more, which is revoked: a version that passed, or is such a
    /// one itself, names it, and its Name fixes what it says. It is never in force; only data
    /// that names it is judged by it (D3.10).
    Named,
    /// Refused; the certificate to ask for when only that may mend it.
    Refused(Refused, Option<Name>),
    /// Not decided: what it waits for.
    Unproven(Vec<Name>),
}

/// Why a `pol` version is not in force.
#[derive(Clone, Debug)]
pub(crate) enum Unmet {
    Refused(Refused),
    Unproven(Vec<Name>),
}

impl From<Refused> for Unmet {
    fn from(e: Refused) -> Self {
        Unmet::Refused(e)
    }
}

/// One held version (every authenticated copy at its Name is by one key).
#[derive(Clone, Debug)]
pub(crate) struct Ver {
    pub v: VersionName,
    pub kind: u64,
    pub parents: Vec<Name>,
    pub policy: Option<Name>,
    pub stream: StreamKey,
    pub wseq: u64,
    pub wprev: Option<Name>,
    pub signer: Signer,
    /// (implicit digest, signed-region digest) per authenticated copy.
    pub copies: Vec<([u8; 32], [u8; 32])>,
    pub at: u64,
    pub body: Body,
    /// A data-kind version's `ACL_REF` (sealed; `None`: plain), or a `pol` version's
    /// `P_ACL`, kept in its tombstone (J1 reads it).
    pub acl: Option<Name>,
    /// What a tombstoned `pol` version said of this device's own person.
    pub fallen: Fallen,
    /// SHA-256 of its value when that is in pieces, which their names carry.
    pub payload: Option<[u8; 32]>,
    /// Step 2 as last re-run, and the trust generation it ran at.
    pub auth: Authentic,
    pub auth_gen: u64,
    /// Admission's step 2 of the copy stored last, for the judge to reuse (§13.3a
    /// change 3). In memory only: never in the index record.
    pub step2: Option<Step2>,
}

/// What a step 2 that authenticated a copy read before it ran (§13.3a change 3).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Step2Read {
    /// `Trust::generation` of the signer digest in `O_WSEQ`.
    pub trust_gen: u64,
    /// `Trust::recheck_at` of that digest: the signer's next validity edge.
    pub until: Option<u64>,
}

/// A copy's step 2 passed at admission: its implicit digest and what that step 2 read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Step2 {
    pub copy: [u8; 32],
    pub read: Step2Read,
}

impl Step2 {
    /// Whether step 2 of `wire`, judged now at the signer's trust generation `trust_gen`,
    /// is this one's: the same copy, the generation unmoved, the validity edge not reached.
    pub(crate) fn holds_for(&self, wire: &Bytes, trust_gen: u64, now: u64) -> bool {
        self.read.trust_gen == trust_gen
            && self.read.until.is_none_or(|u| now < u)
            && Data::decode(wire.clone()).is_ok_and(|d| d.implicit_digest() == self.copy)
    }
}

impl Ver {
    /// The version `env`, signed by `signer`, with one copy of it.
    fn of(
        env: &ndn_object::Envelope,
        signer: Signer,
        copy: ([u8; 32], [u8; 32]),
        at: u64,
        body: Body,
        acl: Option<Name>,
    ) -> Ver {
        // An acl, key, cap or data version belongs to the policy its O_POLICY names.
        let policy = env.policy.clone().filter(|_| env.kind != KIND_POL);
        let pid = policy
            .as_ref()
            .and_then(|p| VersionName::parse(p.clone()).ok())
            .map_or_else(|| env.name.pid(), |p| p.pid());
        Ver {
            v: env.name.clone(),
            kind: env.kind,
            parents: env.parents.clone(),
            policy,
            stream: StreamKey {
                key_digest: signer.key_digest,
                pid,
                lane: env.lane,
            },
            wseq: env.seq,
            wprev: env.wprev.clone(),
            signer,
            copies: vec![copy],
            at,
            body,
            acl,
            fallen: Fallen::default(),
            payload: env.blob.map(|(_, digest)| digest),
            auth: Authentic::Passed,
            auth_gen: 0,
            step2: None,
        }
    }

    /// The policy a version belongs to: its own for `pol`, else its `Pv`'s.
    pub(crate) fn policy_id(&self) -> Option<PolicyId> {
        if self.kind == KIND_POL {
            return Some(PolicyId::of(&self.v));
        }
        let pv = VersionName::parse(self.policy.clone()?).ok()?;
        Some(PolicyId::of(&pv))
    }

    fn record(&self) -> Bytes {
        let mut w = W::new()
            .name(1, self.v.name())
            .u64(2, self.kind)
            .u64(5, self.wseq)
            .u64(6, self.at);
        for p in &self.parents {
            w = w.name(3, p);
        }
        if let Some(p) = &self.policy {
            w = w.name(4, p);
        }
        if let Some(p) = &self.wprev {
            w = w.name(7, p);
        }
        if let Some(a) = &self.acl {
            w = w.name(12, a);
        }
        w = w.bytes(13, self.payload.as_ref().map_or(&[], |d| &d[..]));
        w = stream_w(w, 8, &self.stream);
        w = signer_w(w, &self.signer);
        for (i, s) in &self.copies {
            let mut c = i.to_vec();
            c.extend_from_slice(s);
            w = w.bytes(9, &c);
        }
        w = match &self.body {
            Body::Plain => w.bytes(10, &[0]),
            Body::Full(b) => w.bytes(10, &[1]).bytes(11, &b.encode()),
            Body::Tomb => w.bytes(10, &[2]),
            Body::Unread => w.bytes(10, &[3]),
        };
        if self.fallen.bits() != 0 {
            w = w.u64(16, self.fallen.bits());
        }
        match self.auth {
            Authentic::Named => w.u64(15, 1),
            _ => w,
        }
        .finish()
    }

    /// The version `v` records, and whether it says if the value is in pieces.
    fn from_record(name: &Name, v: &Bytes) -> Result<(Ver, bool), Refused> {
        let r = R::of(v, name)?;
        let bad = || refusal::local(format_args!("the index record of {name} is damaged"));
        let vn = VersionName::parse(r.name(1).ok_or_else(bad)?).map_err(|_| bad())?;
        let body = match r.one(10).and_then(|b| b.first().copied()) {
            Some(0) => Body::Plain,
            Some(1) => Body::Full(Arc::new(
                PolicyBody::decode(r.one(11).ok_or_else(bad)?, &PolicyId::of(&vn))
                    .map_err(|_| bad())?,
            )),
            Some(2) => Body::Tomb,
            Some(3) => Body::Unread,
            _ => return Err(bad()),
        };
        let ver = Ver {
            kind: r.u64(2).ok_or_else(bad)?,
            parents: r.names(3),
            policy: r.name(4),
            wseq: r.u64(5).ok_or_else(bad)?,
            at: r.u64(6).ok_or_else(bad)?,
            wprev: r.name(7),
            stream: stream_r(&r, 8).ok_or_else(bad)?,
            signer: signer_r(&r).ok_or_else(bad)?,
            copies: r
                .all(9)
                .filter(|c| c.len() == 64)
                .map(|c| {
                    let mut a = [0u8; 32];
                    let mut b = [0u8; 32];
                    a.copy_from_slice(&c[..32]);
                    b.copy_from_slice(&c[32..]);
                    (a, b)
                })
                .collect(),
            body,
            acl: r.name(12),
            fallen: r.u64(16).map_or_else(Fallen::default, Fallen::from_bits),
            payload: r.d32(13),
            v: vn,
            auth: match r.one(15) {
                Some(_) => Authentic::Named,
                None => Authentic::Passed,
            },
            auth_gen: 0,
            step2: None,
        };
        Ok((ver, r.one(13).is_some()))
    }
}

/// What A4's caps count apart: (`O`, revoked key, kind).
pub(crate) type TombKey = (Name, [u8; 32], u64);

/// The A4 kind a version Name's keyword gives (`acl`, `key`; anything else `pol`).
pub(crate) fn kind_of(n: &Name) -> u64 {
    match VersionName::parse(n.clone())
        .as_ref()
        .map(VersionName::keyword)
    {
        Ok(b"acl") => KIND_ACL,
        Ok(b"key") => KIND_KEY,
        _ => KIND_POL,
    }
}

/// The kinds A4 reduces to tombstones and verified Names: `pol`, `acl` and `key`.
pub(crate) fn a4_kind(kind: u64) -> bool {
    (KIND_POL..=KIND_KEY).contains(&kind)
}

/// A verified Name (past the tombstone cap): authenticated as its signer, nothing else.
#[derive(Clone, Debug)]
pub(crate) struct Verified {
    pub signer: Signer,
    pub owner: Name,
    pub kind: u64,
    pub at: u64,
}

/// A copy waiting for step 2, or for a cut's walk to reach it (C5).
#[derive(Clone, Debug)]
pub(crate) struct Pending {
    pub wire: Bytes,
    pub name: Name,
    pub w: Name,
    pub face: Option<u64>,
    /// The Names to fetch for it.
    pub want: Vec<Name>,
    /// Names whose arrival decides it too, which are not asked for.
    pub also: Vec<Name>,
    /// It waits for its writer's context: `want` follows what the policies say.
    pub lagging: bool,
    /// Its walk took its last step: the next `refresh` goes on.
    pub capped: bool,
    /// It waits for the end of its policy's hold.
    pub held: bool,
    pub claimed: [u8; 32],
    pub trust_gen: u64,
    pub policy: Option<PolicyId>,
}

impl Pending {
    pub(crate) fn waits_for(&self, n: &Name) -> bool {
        self.want.contains(n) || self.also.contains(n)
    }
}

/// What a pending copy waits for.
#[derive(Default)]
struct Awaits {
    want: Vec<Name>,
    also: Vec<Name>,
    lagging: bool,
    capped: bool,
    held: bool,
}

/// A version this device stored and has not indexed: step 2 has not passed.
#[derive(Clone, Debug)]
pub(crate) struct Unindexed {
    /// Its admission sequence, or less (`u64::MAX`: `refresh` has not come to it).
    pub seq: u64,
    pub key: [u8; 32],
    pub policy: Option<PolicyId>,
}

/// The moment a fetch of an owner's trust context began (A2's gate): what was admitted
/// before it, a checkpoint in that context's reach would have shown.
#[derive(Clone, Copy, Debug)]
pub struct Fetching {
    /// The policy clock (ms) then.
    pub ms: u64,
    at: u64,
}

/// A pending-set quota: which copies it counts, and its count and octet bounds.
type Quota<'a> = (&'a dyn Fn(&Pending) -> bool, usize, usize);

/// Per policy: what A1–A3 and the hold came to (A5).
#[derive(Clone, Debug, Default)]
pub(crate) struct Auth {
    /// Per signing key: its trust and source generations when last computed.
    pub fp: BTreeMap<[u8; 32], Vec<u64>>,
    /// Per signing key: the trust generation step 2 last ran at for its versions, and the
    /// key's next validity edge (ms) then, past which step 2 runs again (A5).
    pub trust_gen: BTreeMap<[u8; 32], (u64, Option<u64>)>,
    /// Per signing key: why its versions are out of force (revoked, or a source unreadable).
    pub revoked: HashMap<[u8; 32], Option<Refused>>,
    pub st7: HashMap<Name, Result<(), Unmet>>,
    pub inforce: BTreeSet<Name>,
    pub heads: Option<Vec<VersionName>>,
    /// The manifest Names not yet held (the hold), when one applies.
    pub hold: Option<Vec<Name>>,
    /// The sources' manifest generations the hold was computed at.
    pub hold_fp: Vec<u64>,
    /// The verified set moved since the hold was computed.
    pub hold_stale: bool,
    pub epoch: u64,
    /// Versions admitted since the last computation.
    pub dirty: Vec<Name>,
    /// Whether A1–A3 ran in full once (the index alone is rebuilt on open).
    pub computed: bool,
}

/// The held `pol` (or `acl` and `key`) versions of one policy signed by one key (A4, A5).
#[derive(Clone, Debug)]
pub(crate) struct PolKey {
    pub signer: Signer,
    pub names: BTreeSet<Name>,
    /// Those with a body (full or unread), counted against the envelope cap.
    pub full: usize,
}

/// A ratify run of the policy `p`: its keys and its `Kpre`, for the root report.
#[derive(Clone, Debug)]
pub(crate) struct Run {
    pub p: PolicyId,
    pub keys: BTreeSet<[u8; 32]>,
    pub kpre: HashSet<Name>,
}

impl Run {
    /// Whether the held version `q` was signed by a key of this run and not taken over by it.
    fn left_out(&self, q: &Ver) -> bool {
        self.keys.contains(&q.signer.key_digest)
            && !self.kpre.contains(q.v.name())
            && q.policy_id().as_ref() == Some(&self.p)
    }
}

/// A cached verdict and what it depends on.
#[derive(Clone, Debug)]
pub(crate) struct Cached {
    pub verdict: crate::Verdict,
    pub fp: Vec<u64>,
    pub awaits: Vec<Name>,
    pub until: Option<u64>,
    /// The version's stream generation (`State::stream_gen`): C2/C3 read only that stream.
    pub stream_gen: u64,
}

#[derive(Default)]
pub(crate) struct State {
    pub vers: HashMap<Name, Ver>,
    pub pols: HashMap<PolicyId, BTreeSet<Name>>,
    /// Per policy, its held `pol` versions by signing key.
    pub pol_keys: HashMap<PolicyId, BTreeMap<[u8; 32], PolKey>>,
    pub children: HashMap<Name, BTreeSet<Name>>,
    pub wprev_of: HashMap<Name, BTreeSet<Name>>,
    pub streams: HashMap<StreamKey, BTreeMap<u64, BTreeSet<Name>>>,
    /// Bumped on every version or copy indexed into, or removed from, the stream.
    pub stream_gen: HashMap<StreamKey, u64>,
    /// Data-kind versions per oid (root ‖ readable), for `heads`.
    pub oids: HashMap<Name, BTreeSet<Name>>,
    pub verified: HashMap<Name, Verified>,
    pub vset: HashMap<TombKey, VecDeque<Name>>,
    pub tombs: HashMap<TombKey, usize>,
    /// The tombstones `tombs` counts, with their (owner, key, kind) (durable `tomb` records).
    pub counted: HashMap<Name, TombKey>,
    /// Per policy, its held `acl` and `key` versions by signing key (A4).
    pub lists: HashMap<PolicyId, BTreeMap<[u8; 32], PolKey>>,
    /// Per list version, the held key packets naming it by `<A vd>` (A4's references).
    pub packets: HashMap<Name, BTreeSet<Name>>,
    /// Per policy and base of piece names, how many versions have their value there.
    pub pieces: HashMap<(PolicyId, Name), usize>,
    pub auth: HashMap<PolicyId, Auth>,
    pub cache: HashMap<Name, Cached>,
    pub chain: HashMap<Name, BTreeSet<[u8; 32]>>,
    /// Per (cut, tip): the links asked, and the link the walk stopped at once the budget was spent.
    pub budget: HashMap<[u8; 32], (BTreeSet<Name>, Option<Name>)>,
    pub pins: VecDeque<Name>,
    pub pending: VecDeque<Pending>,
    /// The Names a pending copy waits for that this device stored itself since the last
    /// `refresh`: `admit` wakes a copy at once, this waits for it.
    pub landed: HashSet<Name>,
    pub evidence: VecDeque<(Name, Refused)>,
    pub alerts: VecDeque<PolicyAlert>,
    pub held_ended: HashSet<([u8; 32], PolicyId)>,
    pub flags: HashMap<Name, BTreeSet<[u8; 32]>>,
    pub tainted: BTreeMap<Name, PolicyId>,
    pub runs: Vec<Run>,
    /// Per key, the policies a `ratify` run naming it is done for (the `done` records).
    pub done: HashMap<[u8; 32], HashSet<PolicyId>>,
    /// Keys whose run's key packets RK4 re-signed (the `rsd` records): the root's kept
    /// `acl` and `key` bodies of such a key go.
    pub reissued: HashSet<[u8; 32]>,
    pub at: u64,
    /// Per owner whose context was fetched fresh (A2): versions admitted up to here may be
    /// merged, while the context held is at least of this version (durable `gate` records).
    pub gate: HashMap<Name, (u64, u64)>,
    /// The next admission sequence `refresh` reads, and the one saved for the next open.
    pub cursor: u64,
    pub saved: u64,
    /// The lowest sequence of a version that could not be read: the next open looks again.
    pub unread: Option<u64>,
    pub caps: Caps,
    pub walk_steps: u64,
    /// The valid set per (`PolicyId`, oid) (H5).
    pub heads: HashMap<(PolicyId, Name), crate::heads::HeadSet>,
    /// Whose word the versions that say another one again are.
    pub said: crate::said_again::Answers,
    /// `take_changed`'s queue (C1).
    pub changed: changes::Queue,
    /// Per policy, what [`Policy::authority`] gives out.
    pub authority: HashMap<PolicyId, Arc<std::sync::atomic::AtomicU64>>,
    /// Told of each move of an authority and of each change.
    pub ticks: tokio::sync::watch::Sender<u64>,
    /// Per policy, and per signing key, the held versions that are not `pol` ones, and those
    /// stored and not indexed (C2).
    pub members: HashMap<PolicyId, BTreeSet<Name>>,
    pub by_key: HashMap<[u8; 32], BTreeSet<Name>>,
    /// Per rules version, how many held data versions were written by it.
    pub written_by: HashMap<Name, usize>,
    /// Rules that something named which was dropped or counts no more, until looked at.
    pub unnamed: BTreeSet<Name>,
    /// Per policy, by key Name: who signed its held versions, and how many.
    pub signers: HashMap<PolicyId, BTreeMap<Name, (Signer, usize)>>,
    pub unindexed: HashMap<Name, Unindexed>,
    /// The versions the next `refresh` judges, whatever moved; `pol` ones: their step 2.
    pub due: BTreeSet<Name>,
    pub auth_due: BTreeSet<Name>,
    /// The epoch and the key generations the held versions were judged at.
    pub seen: HashMap<PolicyId, u64>,
    pub keys: HashMap<[u8; 32], changes::KeyWatch>,
    /// What versions wait for.
    pub waits: Waits,
    /// Versions, not `pol`, that count; those refused for ever; those refused only because
    /// their key's certificate ended (with the end, ms).
    pub valid: HashSet<Name>,
    pub finals: HashSet<Name>,
    pub lapsed: HashMap<Name, u64>,
    /// Keys whose last certificate ended (ms), as step 2 last said (C5).
    pub ended: HashMap<[u8; 32], u64>,
    /// Per tip, the lowest link its walk reached (C3).
    pub front: HashMap<[u8; 32], Name>,
    /// ph4: every rank digest equal.
    #[cfg(test)]
    pub tie: bool,
    /// Full authority recomputations so far (tests).
    #[cfg(test)]
    pub full_recomputes: u64,
    /// `judge_in` calls so far (tests).
    #[cfg(test)]
    pub judgements: u64,
    #[cfg(test)]
    pub auth_checks: u64,
    #[cfg(test)]
    pub auth_visits: u64,
}

/// Per key digest: the trust generation its record was read at, and the bare Names it holds
/// from before the key's mark.
type PreBound = HashMap<[u8; 32], (u64, HashSet<Name>)>;

pub(crate) struct Inner {
    pub objects: Arc<Objects>,
    pub records: Arc<dyn DataStore>,
    pub trust: Arc<dyn Trust>,
    pub sources: Vec<Arc<dyn RevocationSource>>,
    pub st: Mutex<State>,
    /// `Policy::pre_bound`'s memo.
    pub pre_bound: Mutex<PreBound>,
}

/// Writer authority over one device's `Objects` (`docs/specs/policy.md`).
pub struct Policy {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy").finish_non_exhaustive()
    }
}

/// The oid a `pid` names: its 16-octet root, then readable components.
pub(crate) fn oid_of(pid: &Name) -> Result<Oid, Refused> {
    let c = pid.components();
    let root = c
        .first()
        .filter(|r| r.value.len() == 16)
        .ok_or_else(|| refusal::malformed("a pid begins with a 16-octet root"))?;
    let mut b = [0u8; 16];
    b.copy_from_slice(&root.value);
    Ok(Oid {
        root: ObjectRoot(b),
        readable: c[1..].to_vec(),
    })
}

/// Whether `n` is of a trust context (a version, or its metadata).
fn is_context(n: &Name) -> bool {
    n.components().iter().any(|c| {
        c.typ == tlv_type::KEYWORD
            && c.value.as_ref() == ndn_security::trust_context::TRUST_CONTEXT_KEYWORD
    })
}

/// A version Name without a trailing implicit digest.
pub(crate) fn bare(n: &Name) -> Name {
    match n.components().last() {
        Some(c) if c.typ == tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(n.components()[..n.len() - 1].iter().cloned())
        }
        _ => n.clone(),
    }
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

impl Policy {
    /// Open the policy layer over `objects` (opened with `Objects::open_unreplayed`), its
    /// local `records`, step 2's `trust` and the revocation sources. Every version the
    /// ledger recorded and the store lost is admitted again here, through [`admit`]
    /// (L7), and every one stored but not indexed yet is indexed: once this returns the
    /// device knows what it signed, however it ended. So `trust` must find the
    /// certificates of its own key by now; what can't be authenticated waits for `refresh`.
    ///
    /// [`admit`]: Policy::admit
    pub async fn open(
        objects: Arc<Objects>,
        records: Arc<dyn DataStore>,
        trust: Arc<dyn Trust>,
        revocations: Vec<Arc<dyn RevocationSource>>,
    ) -> Result<Self, Refused> {
        let mut st = State {
            caps: Caps::DEFAULT,
            ..State::default()
        };
        let ds = &*records;
        for (name, v) in scan(ds, "idx")? {
            let (mut ver, knows) = Ver::from_record(&name, &v)?;
            // A record that doesn't say is completed from the envelope, once.
            if !knows && let Ok(wire) = objects.store().fetch(&name) {
                let env = wire.and_then(|w| envelope(&w).ok());
                ver.payload = env.and_then(|e| e.blob).map(|(_, digest)| digest);
                ds.insert(key("idx", Some(&name)), ver.record());
            }
            st.at = st.at.max(ver.at);
            index(&mut st, ver);
        }
        for (name, v) in scan(ds, "tomb")? {
            let r = R::of(&v, &name)?;
            let (Some(owner), Some(k)) = (r.name(1), r.d32(2)) else {
                return Err(refusal::local(format_args!(
                    "the tomb record of {name} is damaged"
                )));
            };
            if let Some(kind) = st
                .vers
                .get(&name)
                .filter(|v| matches!(v.body, Body::Tomb))
                .map(|v| v.kind)
            {
                count_tomb(&mut st, &name, &owner, k, kind);
            } else {
                // No longer a tombstone: the count follows.
                ds.apply(vec![StoreOp::Remove(key("tomb", Some(&name)))]);
            }
        }
        for (name, v) in scan(ds, "vset")? {
            if st.vers.contains_key(&name) {
                // Held since: no longer a verified Name.
                ds.apply(vec![StoreOp::Remove(key("vset", Some(&name)))]);
                continue;
            }
            let r = R::of(&v, &name)?;
            let (Some(owner), Some(signer), Some(at)) = (r.name(1), signer_r(&r), r.u64(2)) else {
                return Err(refusal::local(format_args!(
                    "the vset record of {name} is damaged"
                )));
            };
            let kind = kind_of(&name);
            st.vset
                .entry((owner.clone(), signer.key_digest, kind))
                .or_default()
                .push_back(name.clone());
            st.at = st.at.max(at);
            st.verified.insert(
                name,
                Verified {
                    signer,
                    owner,
                    kind,
                    at,
                },
            );
        }
        // Oldest admitted first, as before the restart: eviction takes from the front.
        for q in st.vset.values_mut() {
            let mut v: Vec<Name> = q.drain(..).collect();
            v.sort_by_key(|x| st.verified.get(x).map_or(0, |e| e.at));
            q.extend(v);
        }
        for (name, v) in scan(ds, "chain")? {
            st.chain.insert(
                name,
                v.chunks_exact(32)
                    .map(|c| c.try_into().unwrap_or([0; 32]))
                    .collect(),
            );
        }
        // Walks go on where they stopped: at the lowest link each tip reached.
        let mut front: HashMap<[u8; 32], (u64, &Name)> = HashMap::new();
        for (name, tids) in &st.chain {
            let Some(at) = st.vers.get(name).map(|v| v.wseq) else {
                continue;
            };
            for t in tids {
                let low = front.entry(*t).or_insert((at, name));
                if at < low.0 {
                    *low = (at, name);
                }
            }
        }
        let front = front
            .into_iter()
            .map(|(t, (_, n))| (t, n.clone()))
            .collect();
        st.front = front;
        for (name, v) in scan(ds, "held")? {
            let r = R::of(&v, &name)?;
            if let (Some(d), Some(owner), Some(pid)) = (r.d32(1), r.name(2), r.name(3)) {
                st.held_ended.insert((d, PolicyId { owner, pid }));
            }
        }
        for (name, v) in scan(ds, "flag")? {
            st.flags.insert(
                name,
                v.chunks_exact(32)
                    .map(|c| c.try_into().unwrap_or([0; 32]))
                    .collect(),
            );
        }
        for (name, v) in scan(ds, "tainted")? {
            let r = R::of(&v, &name)?;
            if let (Some(owner), Some(pid)) = (r.name(1), r.name(2)) {
                st.tainted.insert(name, PolicyId { owner, pid });
            }
        }
        for (name, v) in scan(ds, "run")? {
            let r = R::of(&v, &name)?;
            let (Some(owner), Some(pid)) = (r.name(3), r.name(4)) else {
                return Err(refusal::local(format_args!(
                    "the record of the run {name} is damaged"
                )));
            };
            st.runs.push(Run {
                p: PolicyId { owner, pid },
                keys: r
                    .all(1)
                    .filter_map(|d| <[u8; 32]>::try_from(d.as_ref()).ok())
                    .collect(),
                kpre: r.names(2).into_iter().collect(),
            });
        }
        for (name, v) in scan(ds, "done")? {
            let r = R::of(&v, &name)?;
            let (Some(owner), Some(pid)) = (r.name(2), r.name(3)) else {
                return Err(refusal::local(format_args!(
                    "the done record {name} is damaged"
                )));
            };
            let p = PolicyId { owner, pid };
            for k in r
                .all(1)
                .filter_map(|d| <[u8; 32]>::try_from(d.as_ref()).ok())
            {
                st.done.entry(k).or_default().insert(p.clone());
            }
        }
        for (name, v) in scan(ds, "rsd")? {
            let k = <[u8; 32]>::try_from(v.as_ref()).map_err(|_| {
                refusal::local(format_args!("the reissued record {name} is damaged"))
            })?;
            st.reissued.insert(k);
        }
        for (name, v) in scan(ds, "gate")? {
            let r = R::of(&v, &name)?;
            let (Some(at), Some(version)) = (r.u64(1), r.u64(2)) else {
                return Err(refusal::local(format_args!(
                    "the gate record of {name} is damaged"
                )));
            };
            // No version admitted from here on takes a number the gate covers.
            st.at = st.at.max(at);
            st.gate.insert(name, (at, version));
        }
        st.cursor = ds
            .get(&key("cursor", None))
            .and_then(|v| <[u8; 8]>::try_from(v.as_ref()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        st.saved = st.cursor;
        let p = Policy {
            inner: Arc::new(Inner {
                objects,
                records,
                trust,
                sources: revocations,
                st: Mutex::new(st),
                pre_bound: Mutex::default(),
            }),
        };
        // An earlier process may have ended before it synced what it stored, and this one goes
        // by all of it.
        p.inner.objects.store().barrier().await?;
        // What was stored and not indexed before the process ended: this device would sign again
        // what it doesn't know it signed.
        p.index_new().await;
        // L7: the ledger's records, through admission. Only a stored (or kept) version clears
        // its record; one pending or refused stays recorded, retried at the next open, so the
        // lane's last Name is never forgotten (B6.5); `admit` put the reason in the evidence.
        let pend = p.inner.objects.ledger().pending_all()?;
        let mut done = Vec::new();
        for (s, w, wire) in pend {
            if let Ok(Admitted::Stored(_) | Admitted::Tombstoned(_) | Admitted::Verified(_)) =
                p.admit(wire).await
            {
                done.push((s, w));
            }
        }
        p.inner.objects.replayed(&done);
        Ok(p)
    }

    pub(crate) fn st(&self) -> MutexGuard<'_, State> {
        self.inner.st.lock()
    }

    /// Whether this device is `owner`'s root device: its own key has
    /// `KeyRole::ROOT_DEVICE` in `owner`'s held trust context (`Trust::root_device`).
    pub(crate) fn root_of(&self, owner: &Name) -> bool {
        self.inner.trust.root_device(owner)
    }

    /// Shrink the bounds (tests).
    #[cfg(test)]
    pub(crate) fn set_caps(&self, caps: Caps) {
        self.st().caps = caps;
    }

    /// Steps walked by judges so far (tests).
    #[cfg(test)]
    pub(crate) fn walk_steps(&self) -> u64 {
        self.st().walk_steps
    }

    /// Full authority recomputations so far (tests).
    #[cfg(test)]
    pub(crate) fn full_recomputes(&self) -> u64 {
        self.st().full_recomputes
    }

    /// `ensure_auth` calls, and `pol` versions their checks visited, so far (tests).
    #[cfg(test)]
    pub(crate) fn auth_cost(&self) -> (u64, u64) {
        let st = self.st();
        (st.auth_checks, st.auth_visits)
    }

    /// Tombstones kept for revoked `key` across all owners and kinds (tests).
    #[cfg(test)]
    pub(crate) fn tombstones(&self, key: &[u8; 32]) -> usize {
        [KIND_POL, KIND_ACL, KIND_KEY]
            .iter()
            .map(|k| self.tombstones_of(key, *k))
            .sum()
    }

    /// Tombstones of `kind` kept for revoked `key` across all owners (tests).
    #[cfg(test)]
    pub(crate) fn tombstones_of(&self, key: &[u8; 32], kind: u64) -> usize {
        self.st()
            .tombs
            .iter()
            .filter(|((_, k, t), _)| k == key && *t == kind)
            .map(|(_, n)| n)
            .sum()
    }

    /// The copies that failed step 2 lately (64 at most): Name and reason.
    pub fn evidence(&self) -> Vec<(Name, Refused)> {
        self.st().evidence.iter().cloned().collect()
    }

    /// The alerts since the last call (at most 64).
    pub fn take_alerts(&self) -> Vec<PolicyAlert> {
        self.st().alerts.drain(..).collect()
    }

    pub(crate) fn alert(st: &mut State, a: PolicyAlert) {
        if st.alerts.contains(&a) {
            return;
        }
        if st.alerts.len() >= ALERTS_MAX {
            st.alerts.pop_front();
        }
        st.alerts.push_back(a);
    }

    fn evidence_push(st: &mut State, name: Name, e: Refused) {
        if st.evidence.len() >= EVIDENCE_MAX {
            st.evidence.pop_front();
        }
        st.evidence.push_back((name, e));
    }

    fn put_record(&self, ops: Vec<StoreOp>) {
        if !ops.is_empty() {
            self.inner.records.apply(ops);
        }
    }

    /// The policy's clock (ms since the Unix epoch), `Trust::now_ms`.
    pub fn now_ms(&self) -> u64 {
        self.inner.trust.now_ms()
    }

    /// The authentic signer of a packet that is not a version (a hold-proof ask or answer):
    /// [`Trust::authenticate_packet`], then every revocation source answering `NotRevoked`
    /// for the signer's key under its person. `Unproven` is `RetryLater` 37 naming what to
    /// fetch.
    pub async fn authenticate_packet(&self, wire: &Bytes) -> Result<Signer, Refused> {
        let s = match self.inner.trust.authenticate_packet(wire).await {
            TrustVerdict::Ok(s) => s,
            TrustVerdict::Refused(e) | TrustVerdict::Renewable { why: e, .. } => return Err(e),
            TrustVerdict::Unproven(want) => return Err(refusal::packet_unproven(&want)),
        };
        for r in self.revocations(&s, &s.person) {
            match r? {
                Revocation::NotRevoked => {}
                Revocation::Revoked { .. } => return Err(refusal::revoked(&s.key)),
            }
        }
        Ok(s)
    }

    /// Every source's answer for `signer`'s versions of `w`.
    pub(crate) fn revocations(
        &self,
        signer: &Signer,
        w: &Name,
    ) -> Vec<Result<Revocation, Refused>> {
        self.inner
            .sources
            .iter()
            .map(|s| s.revocation(signer, w))
            .collect()
    }

    /// Whether any source revokes `signer` for `w` (an unreadable source revokes).
    pub(crate) fn revoked_any(&self, signer: &Signer, w: &Name) -> bool {
        self.key_state(signer, w).is_some()
    }

    /// Why `signer`'s versions of `w` are out of force, if they are: the first unreadable
    /// source (`FixLocal` 34), else a revocation (`AskOwner` 38).
    pub(crate) fn key_state(&self, signer: &Signer, w: &Name) -> Option<Refused> {
        let rs = self.revocations(signer, w);
        if let Some(Err(e)) = rs.iter().find(|r| r.is_err()) {
            return Some(refusal::source_unreadable(&e.why));
        }
        rs.iter()
            .any(|r| matches!(r, Ok(Revocation::Revoked { .. })))
            .then(|| refusal::revoked(&signer.key))
    }

    /// The generations a verdict signed by `key` depends on: trust, then each source's.
    pub(crate) fn key_fp(&self, key: &[u8; 32]) -> Vec<u64> {
        std::iter::once(self.inner.trust.generation(key))
            .chain(self.inner.sources.iter().map(|s| s.generation(key)))
            .collect()
    }

    /// The manifest Names listed for `owner`'s policies, by revoked key, bare.
    pub(crate) fn manifests(&self, owner: &Name) -> crate::Manifest {
        self.inner
            .sources
            .iter()
            .filter_map(|s| s.manifest(owner).ok())
            .flatten()
            .map(|(d, ns)| (d, ns.iter().map(bare).collect()))
            .collect()
    }

    fn listed(&self, owner: &Name, name: &Name) -> bool {
        self.manifests(owner)
            .iter()
            .any(|(_, ns)| ns.contains(name))
    }

    /// Whether the revocation cut of `key` (by key digest) lists `full`, a version's full
    /// Name, exactly: a revoked key's `pol` version so listed keeps its body as content,
    /// still out of force (SHAPES-DATA-CORE §13.4 RK6; A4 amended).
    fn cut_keeps(&self, owner: &Name, key: &[u8; 32], full: &Name) -> bool {
        self.inner
            .sources
            .iter()
            .filter_map(|s| s.manifest(owner).ok())
            .flatten()
            .any(|(d, ns)| d == *key && ns.contains(full))
    }

    /// The full Names the revocations of `signer`'s key for `owner` re-admit exactly: a
    /// revoked key's list version so listed keeps its body as content, still out of force
    /// (§13.4 RK6, D4.7).
    fn readmitted(&self, owner: &Name, signer: &Signer) -> HashSet<Name> {
        self.revocations(signer, owner)
            .into_iter()
            .flatten()
            .filter_map(|r| match r {
                Revocation::Revoked { exact, .. } => Some(exact),
                Revocation::NotRevoked => None,
            })
            .flatten()
            .collect()
    }

    /// Whether the revocation of the key that signed `x` lists a held copy of it.
    pub(crate) fn is_listed(&self, p: &PolicyId, x: &Ver) -> bool {
        let exact = self.readmitted(&p.owner, &x.signer);
        let full = |c: &([u8; 32], [u8; 32])| x.v.name().clone().append_implicit_digest(c.0);
        !exact.is_empty() && x.copies.iter().any(|c| exact.contains(&full(c)))
    }

    /// Whether `signer`'s key is marked on this device, and its person's trust context doesn't
    /// revoke it.
    pub(crate) fn only_marked(&self, signer: &Signer) -> bool {
        self.inner.trust.marked(&signer.key_digest) && !self.inner.trust.revokes(signer)
    }

    /// Whether a held revocation cut of `key` lists any `pol` version of `owner`: the
    /// owner's run has signed RK6 for it.
    fn cut_signed(&self, owner: &Name, key: &[u8; 32]) -> bool {
        self.inner
            .sources
            .iter()
            .filter_map(|s| s.manifest(owner).ok())
            .flatten()
            .any(|(d, _)| d == *key)
    }

    /// Admit one copy (the only entry): decode, step 2 before storage, then store and index.
    pub async fn admit(&self, wire: Bytes) -> Result<Admitted, Refused> {
        self.admit_from(wire, None).await
    }

    /// As [`admit`](Self::admit), counting the copy against `face`'s pending quota.
    pub async fn admit_from(&self, wire: Bytes, face: Option<u64>) -> Result<Admitted, Refused> {
        let first = self.admit_one(wire, face).await;
        let mut woke: Vec<Name> = match &first {
            Ok(Admitted::Stored(a)) => vec![stored_name(a).clone()],
            Ok(Admitted::Tombstoned(v) | Admitted::Verified(v)) => vec![v.name().clone()],
            _ => Vec::new(),
        };
        while let Some(n) = woke.pop() {
            let ready: Vec<Pending> = {
                let mut st = self.st();
                // Rules may name some that nothing else authenticates.
                let named: HashSet<Name> = (st.vers.get(&n).into_iter())
                    .filter(|v| v.kind == KIND_POL)
                    .flat_map(|v| v.parents.iter().chain(&v.acl).cloned())
                    .collect();
                let (r, keep): (Vec<_>, Vec<_>) = (st.pending.drain(..))
                    .partition(|p| p.waits_for(&n) || named.contains(&p.name));
                st.pending = keep.into();
                r
            };
            for p in ready {
                match self.admit_one(p.wire, p.face).await {
                    Ok(Admitted::Stored(a)) => woke.push(stored_name(&a).clone()),
                    Ok(Admitted::Tombstoned(v) | Admitted::Verified(v)) => {
                        woke.push(v.name().clone());
                    }
                    _ => {}
                }
            }
        }
        first
    }

    async fn admit_one(&self, wire: Bytes, face: Option<u64>) -> Result<Admitted, Refused> {
        let env = envelope(&wire)?;
        let name = env.name.name().clone();
        let w = env.name.writer();
        // D3.6: only a key of the owner's person signs a pol, acl, key or cap version, and it is
        // the owner's own. A copy of another writer's, or whose KeyLocator names a key outside
        // W's namespace, can never be one, whatever it verifies under, so it is refused here: no
        // authority work, and no pending slot under W's quota (step 2 would park it as a
        // lagging-context copy).
        // Nor does anybody but the owner say where a device of theirs is: nothing would show or
        // count what it holds.
        let owned = env.kind < KIND_DATA_MIN;
        let owners = !is_value(env.kind);
        if owners {
            let theirs = match &env.policy {
                Some(pv) if env.kind != KIND_POL => VersionName::parse(pv.clone())?.writer() == w,
                _ => true,
            };
            let data = ndn_packet::Data::decode(wire.clone()).ok();
            let outside = (data.as_ref())
                .and_then(|d| d.sig_info()?.key_locator_name())
                .is_some_and(|key| !key.has_prefix(&w));
            if !theirs || outside {
                let e = refusal::not_owner(&name);
                Self::evidence_push(&mut self.st(), name, e.clone());
                return Err(e);
            }
        }
        // A pol body is read now: a malformed one, or one over the wire limit, is refused
        // before storage (FixRequest 36 / 41; A4).
        if env.kind == KIND_POL
            && let Some(v) = &env.inline
            && let Err(e) = PolicyBody::decode(v, &PolicyId::of(&env.name))
        {
            Self::evidence_push(&mut self.st(), name, e.clone());
            return Err(e);
        }
        // Read before step 2: a change meanwhile leaves the result stale, never current.
        let g = self.inner.trust.generation(&env.signer);
        let mut read = Step2Read {
            trust_gen: g,
            until: self.inner.trust.recheck_at(&env.signer),
        };
        let verdict = self.inner.trust.authenticate(&wire).await;
        let no_certificate = match &verdict {
            TrustVerdict::Ok(_) => false,
            TrustVerdict::Unproven(_) | TrustVerdict::Renewable { .. } => true,
            TrustVerdict::Refused(e) => lagging(e),
        };
        if no_certificate && owned {
            match self.admit_named(&wire, &env).await? {
                Some(Admitted::Pending { want }) if want.is_empty() => {
                    // What names it may come yet.
                    if matches!(verdict, TrustVerdict::Renewable { .. }) {
                        self.pend(&wire, &env, face, Awaits::default(), g)?;
                        return Ok(Admitted::Pending { want });
                    }
                }
                Some(done) => return Ok(done),
                None => {}
            }
        }
        let signer = match verdict {
            TrustVerdict::Ok(s) => s,
            TrustVerdict::Unproven(mut want) => {
                want.extend(self.context_want(&w).await.unwrap_or_default());
                let awaits = Awaits {
                    want: want.clone(),
                    ..Awaits::default()
                };
                self.pend(&wire, &env, face, awaits, g)?;
                return Ok(Admitted::Pending { want });
            }
            TrustVerdict::Refused(e) if lagging(&e) => {
                // Another certificate of its key may mend it, or a later context. ndf_7: a
                // listed writer's unheld self-certifying context is adopted by name.
                let mut want: Vec<Name> = locator(&wire).into_iter().collect();
                want.extend(self.context_want(&w).await.unwrap_or_default());
                let awaits = Awaits {
                    want: want.clone(),
                    lagging: true,
                    ..Awaits::default()
                };
                self.pend(&wire, &env, face, awaits, g)?;
                Self::evidence_push(&mut self.st(), name.clone(), e.clone());
                return Ok(Admitted::Pending { want });
            }
            TrustVerdict::Renewable {
                why,
                ended: Some((s, end)),
            } if env.kind >= KIND_DATA_MIN => match self.past_end(&wire, &env, &s, end).await? {
                (Pass::Yes, _) => return self.store(wire, env, s, false, None).await,
                (Pass::Want(want, _), needs) => {
                    let awaits = Awaits {
                        // Each manifest Name is wanted for the hold already.
                        want: if needs.held { Vec::new() } else { want.clone() },
                        // A renewal of its certificate decides it too.
                        also: (needs.stops.into_iter().map(|(_, n)| n))
                            .chain(locator(&wire))
                            .collect(),
                        lagging: false,
                        capped: needs.capped,
                        held: needs.held,
                    };
                    self.pend(&wire, &env, face, awaits, g)?;
                    return Ok(Admitted::Pending { want });
                }
                (Pass::No, _) => {
                    Self::evidence_push(&mut self.st(), name, why.clone());
                    return Err(why);
                }
            },
            TrustVerdict::Refused(e) | TrustVerdict::Renewable { why: e, .. } => {
                Self::evidence_push(&mut self.st(), name, e.clone());
                return Err(e);
            }
        };
        // A marked key's certificate is known only once step 2 took it.
        read.until = read
            .until
            .or_else(|| self.inner.trust.recheck_at(&env.signer));
        // D3.6: such a version not signed by its owner's device costs no authority work.
        if owners && signer.person != w {
            let e = refusal::not_owner(&name);
            Self::evidence_push(&mut self.st(), name, e.clone());
            return Err(e);
        }
        self.store(wire, env, signer, false, Some(read)).await
    }

    /// Whether the version `name` of `p` lies beneath a rules version that passed step 2, of a
    /// key that isn't revoked, or one that came in by being named itself. Whoever signed that one
    /// judged its parents, and each Name fixes what it says. As far as one answer of §7b goes.
    pub(crate) fn vouched(&self, st: &State, p: &PolicyId, name: &Name) -> bool {
        self.lies_beneath(st, p, name, |v| match v.auth {
            Authentic::Named => true,
            Authentic::Passed => !self.revoked_any(&v.signer, &p.owner),
            _ => false,
        })
    }

    /// Whether the version `name` of `p` lies beneath a rules version of a key that isn't
    /// revoked, whatever its certificate says now: after a recovery a new one may still be on its
    /// way, and what is dropped is dropped for good.
    fn may_be_vouched(&self, st: &State, p: &PolicyId, name: &Name) -> bool {
        self.lies_beneath(st, p, name, |v| {
            matches!(v.auth, Authentic::Named) || !self.revoked_any(&v.signer, &p.owner)
        })
    }

    fn lies_beneath(
        &self,
        st: &State,
        p: &PolicyId,
        name: &Name,
        vouches: impl Fn(&Ver) -> bool,
    ) -> bool {
        let mut seen: HashSet<&Name> = HashSet::new();
        let mut next = vec![name];
        while let Some(at) = next.pop() {
            for c in st.children.get(at).into_iter().flatten() {
                let Some(v) = st
                    .vers
                    .get(c)
                    .filter(|v| v.kind == KIND_POL && v.policy_id().as_ref() == Some(p))
                else {
                    continue;
                };
                if vouches(v) {
                    return true;
                }
                if seen.len() >= st.caps.said_steps {
                    return false;
                }
                if seen.insert(c) {
                    next.push(c);
                }
            }
        }
        false
    }

    /// How many versions of `p` that others wrote count nowhere once the keys `lost` are revoked:
    /// they were written under rules of such a key that nobody names, as those a thief made. Those
    /// beneath a version that counts are replaced anyway, and aren't among them.
    pub fn left_out(&self, p: &PolicyId, lost: &BTreeSet<[u8; 32]>) -> usize {
        let st = self.st();
        let mut nobodys: HashMap<&Name, bool> = HashMap::new();
        let mut unnamed = |pv: &'_ Name| {
            let (pv, x) = match (st.vers.get_key_value(pv), st.verified.get_key_value(pv)) {
                (Some((pv, x)), _) => (pv, Some(x)),
                (None, Some((pv, x))) if lost.contains(&x.signer.key_digest) => (pv, None),
                _ => return false,
            };
            *nobodys.entry(pv).or_insert_with(|| {
                x.is_none_or(|x| lost.contains(&x.signer.key_digest) && !self.is_listed(p, x))
                    && !self.vouched(&st, p, pv)
            })
        };
        let (mut out, mut above): (HashSet<&Name>, Vec<&Ver>) = Default::default();
        let versions = st.members.get(p).into_iter().flatten();
        for v in versions.filter_map(|n| st.vers.get(n)) {
            if !is_value(v.kind) || lost.contains(&v.signer.key_digest) {
                continue;
            }
            match v.policy.as_ref().is_some_and(&mut unnamed) {
                true => _ = out.insert(v.v.name()),
                false => above.push(v),
            }
        }
        // Only what is left out is walked: the others are in `above` themselves.
        while let Some(v) = above.pop() {
            for q in &v.parents {
                if out.remove(q) {
                    above.extend(st.vers.get(q));
                }
            }
        }
        out.len()
    }

    /// Take in rules or a list of `O`'s that no certificate held shows to be signed by the key
    /// they name, which is revoked: after a recovery nothing certifies the lost root's devices
    /// any more. What names them stands for them, if it passed step 2 itself or came in this way:
    /// a rules version has them as a parent, one in force names the list; or the revocation lists
    /// this very copy. `None`: that is no such version; pending for nothing: it may be one, and
    /// nothing names it yet.
    async fn admit_named(
        &self,
        wire: &Bytes,
        env: &ndn_object::Envelope,
    ) -> Result<Option<Admitted>, Refused> {
        let (name, w) = (env.name.name(), env.name.writer());
        let p = match (env.kind, &env.policy) {
            (KIND_POL, _) => PolicyId::of(&env.name),
            (KIND_ACL, Some(pv)) => PolicyId::of(&VersionName::parse(pv.clone())?),
            _ => return Ok(None),
        };
        let Some(key) = locator(wire).map(|k| ndn_security::cert_name::key_name_of(&k)) else {
            return Ok(None);
        };
        let signer = Signer {
            device: crate::trust::device_of(&key),
            person: w.clone(),
            key,
            key_digest: env.signer,
        };
        if !signer.key.has_prefix(&w)
            || !self.revoked_any(&signer, &w)
            || (self.inner.trust).contradicted(wire, &signer.key, &signer.key_digest)
        {
            return Ok(None);
        }
        let copy = copy_of(wire, name)?;
        let full = name.clone().append_implicit_digest(copy.0);
        if self.readmitted(&w, &signer).contains(&full) {
            return (self
                .store(wire.clone(), env.clone(), signer, false, None)
                .await)
                .map(Some);
        }
        self.ensure_auth(&p).await?;
        let tombs = (w.clone(), signer.key_digest, env.kind);
        {
            let st = self.st();
            let named = match env.kind {
                KIND_POL => self.vouched(&st, &p, name),
                _ => self.referenced(&st, &p, name),
            };
            if !named {
                return Ok(Some(Admitted::Pending { want: Vec::new() }));
            }
        }
        self.keep_packet(wire, env, &signer, copy, &p)?;
        {
            let st = self.st();
            // A list whose content went is taken whole again.
            if env.kind == KIND_POL && st.vers.contains_key(name) {
                return Ok(Some(Admitted::Tombstoned(env.name.clone())));
            }
            if env.kind == KIND_POL
                && st
                    .tombs
                    .get(&tombs)
                    .is_some_and(|n| *n >= st.caps.tombs_per_key)
            {
                return Ok(None);
            }
        }
        if env.kind == KIND_ACL {
            return (self
                .store(wire.clone(), env.clone(), signer, false, None)
                .await)
                .map(Some);
        }
        let kept = self.keep_revoked(env.clone(), signer, copy, false, &p, Authentic::Named);
        Ok(Some(kept))
    }

    /// C5.2: whether a removal of its writer keeps `env`, a data version of `signer`'s key
    /// ended at `end`, walked as if this copy of it were held.
    async fn past_end(
        &self,
        wire: &Bytes,
        env: &ndn_object::Envelope,
        signer: &Signer,
        end: u64,
    ) -> Result<(Pass, Needs), Refused> {
        let copy = copy_of(wire, env.name.name())?;
        let ver = Ver::of(env, signer.clone(), copy, 0, Body::Plain, None);
        let mut needs = Needs::default();
        let Some(p) = ver.policy_id() else {
            return Ok((Pass::No, needs));
        };
        self.st().ended.insert(signer.key_digest, end);
        self.ensure_auth(&p).await?;
        if let Some(hold) = self.st().auth.get(&p).and_then(|a| a.hold.clone()) {
            needs.held = true;
            return Ok((Pass::Want(hold, None), needs));
        }
        let pass = self.kept_by_removal(&ver, &p, &mut needs);
        Ok((pass, needs))
    }

    /// Keep an unproven copy, within the quotas; the oldest unpinned copy of the same
    /// source goes first. `RetryLater` 32 when nothing unpinned can make room: the copy is
    /// not kept.
    fn pend(
        &self,
        wire: &Bytes,
        env: &ndn_object::Envelope,
        face: Option<u64>,
        awaits: Awaits,
        trust_gen: u64,
    ) -> Result<(), Refused> {
        let (name, w) = (env.name.name(), &env.name.writer());
        let policy = match env.kind {
            KIND_POL => Some(PolicyId::of(&env.name)),
            _ => (env.policy.clone())
                .and_then(|p| VersionName::parse(p).ok())
                .map(|p| PolicyId::of(&p)),
        };
        let mut st = self.st();
        st.pending.retain(|p| p.wire != *wire);
        let caps = st.caps;
        // Pinned: what a pending copy, a hold or a pending judge awaits (build note 12).
        let pinned: HashSet<Name> = st
            .pending
            .iter()
            .flat_map(|p| p.want.iter().cloned())
            .chain(st.auth.values().filter_map(|a| a.hold.clone()).flatten())
            .chain(st.pins.iter().cloned())
            .collect();
        // A pin may come from anyone's data naming the copy (V6), so pinned copies are
        // protected only up to half of each quota, the oldest first: junk pinned by an
        // attacker cannot hold every slot a source's (or the device's) legitimate copies need.
        let protected: HashSet<Name> = {
            let half = |n: usize| n.div_ceil(2);
            let mut per_source: HashMap<&Name, usize> = HashMap::new();
            let mut all = 0usize;
            st.pending
                .iter()
                .filter(|p| pinned.contains(&p.name))
                .filter(|p| {
                    let c = per_source.entry(&p.w).or_default();
                    let keep = *c < half(caps.pending_per_source) && all < half(caps.pending);
                    if keep {
                        *c += 1;
                        all += 1;
                    }
                    keep
                })
                .map(|p| p.name.clone())
                .collect()
        };
        let over = |st: &State, f: &dyn Fn(&Pending) -> bool, n: usize, b: usize| {
            let (c, o) = st
                .pending
                .iter()
                .filter(|p| f(p))
                .fold((0, 0), |(c, o), p| (c + 1, o + p.wire.len()));
            c + 1 > n || o + wire.len() > b
        };
        let by_source = |p: &Pending| p.w == *w;
        let by_face = |p: &Pending| face.is_some() && p.face == face;
        let any = |_: &Pending| true;
        let quotas: [Quota<'_>; 3] = [
            (
                &by_source,
                caps.pending_per_source,
                caps.pending_bytes_per_source,
            ),
            (
                &by_face,
                caps.pending_per_source,
                caps.pending_bytes_per_source,
            ),
            (&any, caps.pending, caps.pending_bytes),
        ];
        for (f, n, b) in &quotas {
            while over(&st, *f, *n, *b) {
                let Some(i) = st
                    .pending
                    .iter()
                    .position(|p| f(p) && !protected.contains(&p.name))
                else {
                    let e = refusal::refused(
                        ndn_refusal::NextStep::RetryLater,
                        32,
                        format!("{name}: the pending set is full of pinned copies"),
                    );
                    Self::evidence_push(&mut st, name.clone(), e.clone());
                    return Err(e);
                };
                let old = st.pending.remove(i).map(|p| p.name);
                if let Some(old) = old {
                    let e = refusal::refused(
                        ndn_refusal::NextStep::RetryLater,
                        32,
                        format!(
                            "{old}: evicted from the pending set by newer copies of its source"
                        ),
                    );
                    Self::evidence_push(&mut st, old, e);
                }
            }
        }
        st.pending.push_back(Pending {
            wire: wire.clone(),
            name: name.clone(),
            w: w.clone(),
            face,
            want: awaits.want,
            also: awaits.also,
            lagging: awaits.lagging,
            capped: awaits.capped,
            held: awaits.held,
            claimed: env.signer,
            trust_gen,
            policy,
        });
        Ok(())
    }

    /// A fetch of `name` failed: the pending copies awaiting it are dropped to the evidence
    /// ring.
    pub fn fetch_failed(&self, name: &Name) {
        let mut st = self.st();
        let (gone, keep): (Vec<_>, Vec<_>) =
            st.pending.drain(..).partition(|p| p.want.contains(name));
        st.pending = keep.into();
        for p in gone {
            let e = refusal::refused(
                ndn_refusal::NextStep::RetryLater,
                33,
                format!(
                    "{}: the Name it waits for, {name}, could not be fetched",
                    p.name
                ),
            );
            Self::evidence_push(&mut st, p.name, e);
        }
    }

    /// Store an authenticated copy (or keep a tombstone or verified Name) and index it.
    /// `read`: what its step 2 read before it ran (`None`: its key has ended, C5).
    async fn store(
        &self,
        wire: Bytes,
        env: ndn_object::Envelope,
        signer: Signer,
        own_ratify: bool,
        read: Option<Step2Read>,
    ) -> Result<Admitted, Refused> {
        let name = env.name.name().clone();
        let w = env.name.writer();
        // An acl, key, cap or data version belongs to the policy its O_POLICY names.
        let pv = match &env.policy {
            Some(x) if env.kind != KIND_POL => Some(VersionName::parse(x.clone())?),
            _ => None,
        };
        let p = pv
            .as_ref()
            .map_or_else(|| PolicyId::of(&env.name), PolicyId::of);
        let copy = copy_of(&wire, &name)?;
        if a4_kind(env.kind) {
            let revoked = self.revoked_any(&signer, &w);
            let listed = env.kind == KIND_POL && self.listed(&w, &name);
            let (held, tomb, verified) = {
                let st = self.st();
                let v = st.vers.get(&name);
                (
                    v.is_some(),
                    v.is_some_and(|v| matches!(v.body, Body::Tomb)),
                    st.verified.contains_key(&name),
                )
            };
            // A revoked key's list or `pol` version keeps its body when the key's
            // revocation cut lists this copy's full Name (§13.4 RK6); a list version also
            // when recorded before the key's bound or named by an authenticated reference
            // (checked again at every copy, so a tombstone's next copy is taken whole once a
            // reference arrives). Either stays out of force (K4).
            let full = || name.clone().append_implicit_digest(copy.0);
            let cut_lists = revoked
                && match env.kind {
                    KIND_ACL => self.readmitted(&w, &signer).contains(&full()),
                    KIND_POL => self.cut_keeps(&w, &signer.key_digest, &full()),
                    _ => false,
                };
            if revoked && !cut_lists && env.kind != KIND_KEY && self.whole_here(&name)? {
                // The content is held; a further copy says nothing new, and its signer can
                // make any number of them.
                return Ok(Admitted::Tombstoned(env.name));
            }
            let whole = cut_lists
                || (revoked && env.kind == KIND_ACL && self.keeps_list(&p, &name, &signer).await);
            if revoked && !whole {
                self.keep_packet(&wire, &env, &signer, copy, &p)?;
            }
            if revoked && verified && !whole {
                // Already in the verified set: nothing moves, nothing is written.
                return Ok(Admitted::Verified(env.name));
            }
            if revoked && !held && !whole {
                let auth = Authentic::Passed;
                return Ok(self.keep_revoked(env, signer, copy, listed, &p, auth));
            }
            if revoked && tomb && !whole {
                // A revoked key's tombstone stays one, whatever is sent again.
                return Ok(Admitted::Tombstoned(env.name));
            }
            if env.kind == KIND_POL && !revoked && !listed && !own_ratify && !held {
                self.ensure_auth(&p).await?;
                let st = self.st();
                let n = full_unrevoked(&st, &p);
                if n >= st.caps.envelopes_per_policy {
                    return Err(refusal::at_cap(&name));
                }
            }
        }
        // A second copy at this Name is ndn-object's own `Alert::Equivocation` (M1).
        // Step 2 verified the signature under `signer.key_digest` (§13.3a change 4).
        let admitted = self
            .inner
            .objects
            .admit_authenticated(wire, &signer.key_digest)?;
        let body = if env.kind == KIND_POL {
            match self.read_body(&env.name, env.inline.as_ref()).await {
                Ok(b) => b,
                Err(e) => {
                    // Refused after all: the copy takes no slot.
                    let full = name.clone().append_implicit_digest(copy.0);
                    let _ = self
                        .inner
                        .objects
                        .store()
                        .forget(&full, ndn_object::Forget::Whole);
                    let mut st = self.st();
                    Self::evidence_push(&mut st, name.clone(), e.clone());
                    // Held unread until now: these octets are no policy, so it is not held.
                    if st
                        .vers
                        .get(&name)
                        .is_some_and(|v| matches!(v.body, Body::Unread))
                    {
                        unindex(&mut st, &name);
                        st.auth
                            .entry(p.clone())
                            .or_default()
                            .dirty
                            .push(name.clone());
                        drop(st);
                        self.put_record(vec![StoreOp::Remove(key("idx", Some(&name)))]);
                    }
                    return Err(e);
                }
            }
        } else {
            Body::Plain
        };
        // From here on the index, the heads and the change feeds tell of it, and a hold may end
        // by it. What this device signed and every policy version is durable by then, or a power
        // loss would take back what somebody acted on. Whatever was stored before it is covered
        // too. A data version is told of on this device alone until a notice names it, which is
        // synced with it.
        let full = |b: &Body| matches!(b, Body::Full(_));
        // A policy's value in pieces of their own may have come long after its version.
        let new_value = env.inline.is_none()
            && full(&body)
            && !self.st().vers.get(&name).is_some_and(|v| full(&v.body));
        let store = self.inner.objects.store();
        if new_value || env.kind < KIND_DATA_MIN && store.is_unsynced(&name) {
            store.barrier().await?;
        }
        // The store keeps a few copies of one Name: only those are the version's, and the one
        // a cut's tip names, by whose digest the cut is walked.
        let mut kept = !self.st().vers.contains_key(&name) || {
            let full = name.clone().append_implicit_digest(copy.0);
            self.inner.objects.store().fetch(&full)?.is_some()
        };
        if !kept {
            // A removal admitted since is a head only once the authority is up to date.
            self.ensure_auth(&p).await?;
            kept = self.is_tip(&p, &signer, &w, &name, &copy.1);
        }
        // A marked key's cuts grow with what its record lists.
        let grows = env.kind >= KIND_DATA_MIN
            && self.inner.trust.marked(&signer.key_digest)
            && self.pre_bound(&signer, &name);
        let mut st = self.st();
        st.at += 1;
        let at = st.at;
        let mut upgraded = false;
        // Whether this copy says anything the index didn't know.
        let mut news = matches!(admitted, ndn_object::Admitted::New(_));
        let step2 = read.map(|read| Step2 { copy: copy.0, read });
        let auth_gen = read.map_or(0, |r| r.trust_gen);
        let ver = match st.vers.get(&name) {
            Some(old) => {
                let mut v = old.clone();
                if kept && !v.copies.contains(&copy) {
                    v.copies.push(copy);
                    news = true;
                }
                news |= !matches!(v.auth, Authentic::Passed);
                v.step2 = step2;
                v.auth = Authentic::Passed;
                v.auth_gen = auth_gen;
                if matches!(v.body, Body::Unread | Body::Tomb)
                    && !matches!(body, Body::Unread | Body::Tomb)
                {
                    news = true;
                    upgraded = matches!(v.body, Body::Tomb);
                    if let Body::Full(b) = &body {
                        v.acl = b.acl.clone();
                    }
                    v.body = body;
                }
                v
            }
            None => {
                news = true;
                let acl = match &body {
                    Body::Full(b) => b.acl.clone(),
                    _ if env.kind == KIND_POL => None,
                    _ => env.acl.clone(),
                };
                Ver {
                    auth_gen,
                    step2,
                    ..Ver::of(&env, signer, copy, at, body, acl)
                }
            }
        };
        let stream = ver.stream.clone();
        self.persist(&ver);
        let is_pol = ver.kind == KIND_POL;
        let mut ops: Vec<StoreOp> = index(&mut st, ver).into_iter().collect();
        if upgraded {
            ops.extend(uncount_tomb(&mut st, &name));
        }
        if is_pol {
            st.auth
                .entry(p.clone())
                .or_default()
                .dirty
                .push(name.clone());
        }
        if news && a4_kind(env.kind) {
            changes::moved(&mut st, &p);
        }
        // A new held envelope ends what awaited it.
        st.pins.retain(|n| *n != name);
        changes::arrived(&mut st, &name);
        if grows {
            changes::due_below(&mut st, &stream);
        }
        if !is_pol {
            st.finals.remove(&name);
            st.cache.remove(&name);
            st.due.insert(name.clone());
        }
        drop(st);
        self.put_record(ops);
        if is_pol && self.root_of(&p.owner) {
            self.flag_new(&name);
        }
        Ok(Admitted::Stored(admitted))
    }

    /// Whether a cut of `w`'s removal in a head of `p`, or of `signer`'s revocation, names the
    /// copy of `name` with the signed-region digest `signed` as a tip.
    fn is_tip(
        &self,
        p: &PolicyId,
        signer: &Signer,
        w: &Name,
        name: &Name,
        signed: &[u8; 32],
    ) -> bool {
        let named = |cuts: &[crate::Cut]| {
            cuts.iter()
                .flat_map(|c| &c.tips)
                .any(|t| t.name == *name && t.signed_digest == *signed)
        };
        self.head_bodies(p)
            .iter()
            .flat_map(|(_, b)| &b.removes)
            .any(|e| e.person == *w && named(&e.cuts))
            || self
                .revocations(signer, w)
                .iter()
                .any(|r| matches!(r, Ok(Revocation::Revoked { cuts, .. }) if named(cuts)))
    }

    /// A revoked key's `pol`, `acl` or `key` version: a tombstone under the per-(`O`, key,
    /// kind) cap, else a verified Name; manifest-listed Names are never counted. A `pol`
    /// tombstone keeps its `P_ACL` (J1).
    fn keep_revoked(
        &self,
        env: ndn_object::Envelope,
        signer: Signer,
        copy: ([u8; 32], [u8; 32]),
        listed: bool,
        p: &PolicyId,
        auth: Authentic,
    ) -> Admitted {
        let name = env.name.name().clone();
        let owner = env.name.writer();
        let is_pol = env.kind == KIND_POL;
        let acl = env
            .inline
            .as_ref()
            .filter(|_| is_pol)
            .and_then(|v| PolicyBody::decode(v, p).ok())
            .and_then(|b| b.acl);
        let mut st = self.st();
        let k = (owner.clone(), signer.key_digest, env.kind);
        let n = st.tombs.get(&k).copied().unwrap_or(0);
        if listed || n < st.caps.tombs_per_key {
            st.at += 1;
            let ver = Ver {
                auth,
                ..Ver::of(&env, signer, copy, st.at, Body::Tomb, acl)
            };
            let mut ops: Vec<StoreOp> = Vec::new();
            if !listed {
                ops.push(count_tomb(&mut st, &name, &k.0, k.1, k.2));
            }
            self.persist(&ver);
            ops.extend(index(&mut st, ver));
            self.put_record(ops);
            if is_pol {
                st.auth
                    .entry(p.clone())
                    .or_default()
                    .dirty
                    .push(name.clone());
            }
            changes::moved(&mut st, p);
            st.pins.retain(|x| *x != name);
            changes::arrived(&mut st, &name);
            if !is_pol {
                st.due.insert(name);
            }
            return Admitted::Tombstoned(env.name);
        }
        self.verify_name(&mut st, &name, owner, signer, p, env.kind);
        let full = name.append_implicit_digest(copy.0);
        let store = self.inner.objects.store();
        let _ = store.forget(&full, ndn_object::Forget::Whole);
        Admitted::Verified(env.name)
    }

    /// A4: whether a revoked key's list version `a` of `p`, not listed by the key's cut,
    /// keeps its body: this device recorded it before its key's bound, or an authenticated
    /// reference names it.
    async fn keeps_list(&self, p: &PolicyId, a: &Name, signer: &Signer) -> bool {
        if self.pre_bound(signer, a) {
            return true;
        }
        self.ensure_auth(p).await.is_ok() && self.referenced(&self.st(), p, a)
    }

    /// Store the packet `wire` of a revoked key's rules, if others
    /// [vouch](Self::may_be_vouched) for them and no copy is here: a new device asks for them to
    /// judge what was written by them, and gets them from nobody else. They stay a tombstone.
    /// Rules nobody vouches for are perhaps a thief's, and whoever hasn't heard of the
    /// revocation would take them.
    fn keep_packet(
        &self,
        wire: &Bytes,
        env: &ndn_object::Envelope,
        signer: &Signer,
        copy: ([u8; 32], [u8; 32]),
        p: &PolicyId,
    ) -> Result<(), Refused> {
        let name = env.name.name();
        let needed = {
            let st = self.st();
            !st.verified.contains_key(name) && self.may_be_vouched(&st, p, name)
        };
        let objects = &self.inner.objects;
        if env.kind != KIND_POL || !needed || !objects.store().copies(name)?.is_empty() {
            return Ok(());
        }
        objects.admit_authenticated(wire.clone(), &signer.key_digest)?;
        let mut st = self.st();
        if let Some(v) = st.vers.get_mut(name) {
            if !v.copies.contains(&copy) {
                v.copies.push(copy);
            }
            let v = v.clone();
            self.persist(&v);
        }
        Ok(())
    }

    fn forget_packet(&self, v: &Ver) {
        for c in &v.copies {
            let full = v.v.name().clone().append_implicit_digest(c.0);
            let store = self.inner.objects.store();
            let _ = store.forget(&full, ndn_object::Forget::Whole);
        }
    }

    /// The packets of a revoked key's rules go with the last rules that count and name them.
    fn drop_unneeded(&self) {
        let st = &mut *self.st();
        for name in std::mem::take(&mut st.unnamed) {
            let Some(v) = st.vers.get(&name).filter(|v| matches!(v.body, Body::Tomb)) else {
                continue;
            };
            let needed = (v.policy_id()).is_none_or(|p| self.may_be_vouched(st, &p, &name));
            if !needed {
                self.forget_packet(v);
            }
        }
    }

    /// Whether `v` are a revoked key's rules of `p` whose packet is kept for whoever has to judge
    /// by them.
    pub fn keeps_rules(&self, p: &PolicyId, v: &VersionName) -> bool {
        let st = self.st();
        let of = st.pols.get(p).is_some_and(|all| all.contains(v.name()));
        of && is_tomb(&st, v.name())
    }

    /// The revoked keys' rules of `p` that something held was written by and others vouch for,
    /// and whose packet isn't here: the revocation came first.
    pub(crate) fn lacking_rules(&self, p: &PolicyId) -> Vec<Name> {
        let mut out: Vec<Name> = {
            let st = self.st();
            let tomb = |n: &&Name| st.written_by.contains_key(*n) && is_tomb(&st, n);
            (st.pols.get(p).into_iter().flatten().filter(tomb))
                .cloned()
                .collect()
        };
        let store = self.inner.objects.store();
        out.retain(|n| store.copies(n).is_ok_and(|c| c.is_empty()));
        out.retain(|n| self.vouched(&self.st(), p, n));
        out
    }

    /// Whether the version `name` is held with its body, and a copy of it is in the store.
    fn whole_here(&self, name: &Name) -> Result<bool, Refused> {
        let body = self
            .st()
            .vers
            .get(name)
            .is_some_and(|v| matches!(v.body, Body::Plain | Body::Full(_)));
        Ok(body && !self.inner.objects.store().copies(name)?.is_empty())
    }

    /// Whether stage 1c's record shows `a` verified under `signer` before its mark. A mark
    /// closes that set, so it is read once per trust generation of the key.
    pub(crate) fn pre_bound(&self, signer: &Signer, a: &Name) -> bool {
        let g = self.inner.trust.generation(&signer.key_digest);
        let mut memo = self.inner.pre_bound.lock();
        if memo.get(&signer.key_digest).is_none_or(|(at, _)| *at != g) {
            let names = self
                .inner
                .trust
                .recorded(&signer.key, RecordBound::default())
                .map(|(cands, _)| cands.iter().map(|c| bare(&c.full_name)).collect())
                .unwrap_or_default();
            memo.insert(signer.key_digest, (g, names));
        }
        memo[&signer.key_digest].1.contains(a)
    }

    /// Whether the list version `a` of `p` counts as a list: its key stands, or signed it before
    /// it was lost, or a rule or packet that counts names it. `None`: it isn't held.
    pub(crate) fn list_counts(&self, p: &PolicyId, a: &Name) -> Option<bool> {
        let (signer, copies) = {
            let st = self.st();
            match st.vers.get(a) {
                Some(v) => (
                    v.signer.clone(),
                    v.copies.iter().map(|c| c.0).collect::<Vec<_>>(),
                ),
                None => (st.verified.get(a)?.signer.clone(), Vec::new()),
            }
        };
        if !self.revoked_any(&signer, &p.owner) || self.pre_bound(&signer, a) {
            return Some(true);
        }
        let exact = self.readmitted(&p.owner, &signer);
        let named = |c: &[u8; 32]| exact.contains(&a.clone().append_implicit_digest(*c));
        Some(copies.iter().any(named) || self.referenced(&self.st(), p, a))
    }

    /// Whether the content of the list `a` went with its key, and rules or a key packet that
    /// count now name it: the next copy is taken whole, though the store says it was forgotten.
    /// Or whether `a` are a revoked key's rules that others vouch for since.
    pub async fn takes_again(&self, a: &Name) -> bool {
        {
            let st = self.st();
            let tomb = |v: &&Ver| v.kind == KIND_POL && matches!(v.body, Body::Tomb);
            if let Some(v) = st.vers.get(a).filter(tomb) {
                return v.policy_id().is_some_and(|p| self.vouched(&st, &p, a));
            }
        }
        let gone = |v: &&Ver| v.kind == KIND_ACL && matches!(v.body, Body::Tomb);
        let of = self.st().vers.get(a).filter(gone).and_then(Ver::policy_id);
        let Some(p) = of else { return false };
        self.ensure_auth(&p).await.is_ok() && self.referenced(&self.st(), &p, a)
    }

    /// Whether rules or a key packet of `p` name the list `a` that a key signed which isn't
    /// revoked, in force now or not: its certificate may still be on its way, as after a
    /// recovery, and what is dropped is dropped for good.
    fn may_be_referenced(&self, st: &State, p: &PolicyId, a: &Name) -> bool {
        let packets = st.packets.get(a).into_iter().flatten();
        let rules = st.pols.get(p).into_iter().flatten();
        let named = (rules.filter_map(|n| st.vers.get(n))).filter(|v| v.acl.as_ref() == Some(a));
        (named.chain(packets.filter_map(|k| st.vers.get(k)))).any(|v| {
            v.v.writer() == p.owner
                && v.signer.person == p.owner
                && self.key_state(&v.signer, &p.owner).is_none()
        })
    }

    /// Whether an authenticated reference names list version `a` of `p`: the `P_ACL` of an
    /// in-force version, or the `<A vd>` of a held in-force key packet (steps 3–5 and 7 on
    /// the held envelope, step 2 having passed at its admission).
    pub(crate) fn referenced(&self, st: &State, p: &PolicyId, a: &Name) -> bool {
        let Some(auth) = st.auth.get(p) else {
            return false;
        };
        let in_force_acl = auth
            .inforce
            .iter()
            .any(|n| st.vers.get(n).is_some_and(|v| v.acl.as_ref() == Some(a)));
        in_force_acl
            || st.packets.get(a).into_iter().flatten().any(|k| {
                st.vers.get(k).is_some_and(|kv| {
                    !matches!(kv.body, Body::Tomb)
                        && kv.v.writer() == p.owner
                        && kv.signer.person == p.owner
                        && kv
                            .policy
                            .as_ref()
                            .is_some_and(|pv| auth.inforce.contains(pv))
                        && self.key_state(&kv.signer, &p.owner).is_none()
                })
            })
    }

    /// Put `name` (of `kind`) in the verified-Name set of (`owner`, its key, `kind`); the
    /// oldest unlisted, unpinned Name goes past the bound.
    fn verify_name(
        &self,
        st: &mut State,
        name: &Name,
        owner: Name,
        signer: Signer,
        p: &PolicyId,
        kind: u64,
    ) {
        st.at += 1;
        let at = st.at;
        let k = (owner.clone(), signer.key_digest, kind);
        let v = W::new().name(1, &owner).u64(2, at);
        let v = signer_w(v, &signer).finish();
        let mut ops = vec![StoreOp::Insert(key("vset", Some(name)), v)];
        st.verified.insert(
            name.clone(),
            Verified {
                signer,
                owner: owner.clone(),
                kind,
                at,
            },
        );
        let q = st.vset.entry(k.clone()).or_default();
        q.retain(|x| x != name);
        q.push_back(name.clone());
        let cap = st.caps.verified_per_key;
        let pins: HashSet<Name> = st.pins.iter().cloned().collect();
        let listed: HashSet<Name> = self
            .manifests(&owner)
            .into_iter()
            .flat_map(|(_, n)| n)
            .collect();
        let mut evicted = Vec::new();
        if let Some(q) = st.vset.get_mut(&k) {
            while q.len() > cap {
                let Some(i) = q
                    .iter()
                    .position(|x| !pins.contains(x) && !listed.contains(x))
                else {
                    break;
                };
                if let Some(x) = q.remove(i) {
                    evicted.push(x);
                }
            }
        }
        for x in evicted {
            st.verified.remove(&x);
            ops.push(StoreOp::Remove(key("vset", Some(&x))));
            if kind == KIND_POL
                && let Ok(v) = VersionName::parse(x)
            {
                let q = PolicyId::of(&v);
                let a = st.auth.entry(q.clone()).or_default();
                a.epoch += 1;
                a.hold_stale = true;
                changes::moved(st, &q);
            }
        }
        st.pins.retain(|x| x != name);
        changes::arrived(st, name);
        // The verdicts of data naming the policy's versions move with its set (judge reads
        // only `pol` verified Names).
        if kind == KIND_POL {
            let a = st.auth.entry(p.clone()).or_default();
            a.epoch += 1;
            a.hold_stale = true;
        }
        changes::moved(st, p);
        self.put_record(ops);
    }

    /// A `pol` version's body: decoded, or `Unread` while its pieces are not held; a value
    /// that does not decode is refused (36 or 41).
    async fn read_body(&self, v: &VersionName, inline: Option<&Bytes>) -> Result<Body, Refused> {
        let p = PolicyId::of(v);
        let value = match inline {
            Some(b) => b.clone(),
            None => match self.inner.objects.value(v, None).await {
                Ok(Value::Plain(b)) => b,
                Ok(Value::Sealed { .. }) => {
                    return Err(refusal::malformed("a pol version's value is sealed"));
                }
                Err(_) => return Ok(Body::Unread),
            },
        };
        Ok(Body::Full(Arc::new(PolicyBody::decode(&value, &p)?)))
    }

    pub(crate) fn persist(&self, v: &Ver) {
        self.inner
            .records
            .insert(key("idx", Some(v.v.name())), v.record());
    }

    /// The held version `name` is signed by a key now governed by `signer`'s context.
    pub(crate) fn signed_by(&self, name: &Name, signer: Signer) {
        let mut st = self.st();
        if let Some(v) = st.vers.get_mut(name) {
            v.signer = signer;
            self.persist(v);
        }
    }

    /// The stored version `name` stays out of the index: what waits for it is `needs`.
    fn hold_back(&self, name: &Name, env: &ndn_object::Envelope, needs: Needs) {
        let policy = match env.kind {
            KIND_POL => Some(PolicyId::of(&env.name)),
            _ => (env.policy.clone())
                .and_then(|p| VersionName::parse(p).ok())
                .map(|p| PolicyId::of(&p)),
        };
        let mut st = self.st();
        if st.vers.contains_key(name) {
            return;
        }
        let who = Waiter::Version(name.clone());
        st.waits.clear(&who);
        if let Some(p) = &policy {
            let w = env.name.writer();
            for (why, n) in needs.names.into_iter().chain(needs.stops) {
                st.waits.add(who.clone(), p, &w, why, n);
            }
            st.members
                .entry(p.clone())
                .or_default()
                .insert(name.clone());
        }
        st.by_key
            .entry(env.signer)
            .or_default()
            .insert(name.clone());
        if needs.capped {
            st.due.insert(name.clone());
        }
        let seq = st.unindexed.get(name).map_or(u64::MAX, |u| u.seq);
        st.unindexed.insert(
            name.clone(),
            Unindexed {
                seq,
                key: env.signer,
                policy,
            },
        );
    }

    /// The stored version `name` is looked at again, if it is not indexed.
    pub(crate) async fn index_again(&self, name: &Name) {
        if !self.st().unindexed.contains_key(name) {
            return;
        }
        if let Err(e) = self.index_stored(name, false).await {
            tracing::debug!(%name, why = %e.why, "stored version not indexed");
        }
    }

    /// Index a version this device stored itself (an own `put`, or one `refresh` found);
    /// one step 2 does not pass, for any reason but a final one, waits in `unindexed`.
    pub(crate) async fn index_stored(&self, name: &Name, own_ratify: bool) -> Result<(), Refused> {
        if self.st().vers.contains_key(name) {
            return Ok(());
        }
        let wire = match self.inner.objects.store().fetch(name) {
            Ok(Some(w)) => w,
            Ok(None) => {
                drop_unindexed(&mut self.st(), name);
                return Ok(());
            }
            Err(e) => {
                // Forgotten by the person: nothing to look at again.
                if e.reason.next() == ndn_refusal::NextStep::RetryLater {
                    drop_unindexed(&mut self.st(), name);
                }
                return Err(e);
            }
        };
        let env = envelope(&wire)?;
        let mut read = Step2Read {
            trust_gen: self.inner.trust.generation(&env.signer),
            until: self.inner.trust.recheck_at(&env.signer),
        };
        let signer = |want: Vec<Name>| Needs {
            names: want.into_iter().map(|n| (Need::Signer, n)).collect(),
            ..Needs::default()
        };
        let refused = |e: Refused, needs: Needs| {
            if changes::is_final(&e) {
                drop_unindexed(&mut self.st(), name);
            } else {
                self.hold_back(name, &env, needs);
            }
            Err(e)
        };
        let (s, read) = match self.inner.trust.authenticate(&wire).await {
            TrustVerdict::Ok(s) => {
                read.until = read
                    .until
                    .or_else(|| self.inner.trust.recheck_at(&env.signer));
                (s, Some(read))
            }
            TrustVerdict::Refused(e) => {
                let cert = locator(&wire).filter(|_| lagging(&e));
                return refused(e, signer(cert.into_iter().collect()));
            }
            TrustVerdict::Unproven(mut want) => {
                let w = env.name.writer();
                want.extend(self.context_want(&w).await.unwrap_or_default());
                self.hold_back(name, &env, signer(want));
                return Ok(());
            }
            TrustVerdict::Renewable { why, ended } => {
                let cert = signer(locator(&wire).into_iter().collect());
                let Some((s, end)) = ended.filter(|_| env.kind >= KIND_DATA_MIN) else {
                    return refused(why, cert);
                };
                match self.past_end(&wire, &env, &s, end).await? {
                    (Pass::Yes, _) => (s, None),
                    (Pass::Want(..), mut needs) => {
                        needs.names.extend(cert.names);
                        self.hold_back(name, &env, needs);
                        return Ok(());
                    }
                    (Pass::No, _) => return refused(why, cert),
                }
            }
        };
        match self.store(wire, env.clone(), s, own_ratify, read).await {
            Ok(_) => {
                // Indexed, or kept as a verified Name: `index` has its places.
                let mut st = self.st();
                if st.pending.iter().any(|p| p.waits_for(name)) {
                    st.landed.insert(name.clone());
                }
                if st.vers.contains_key(name) {
                    st.unindexed.remove(name);
                } else {
                    drop_unindexed(&mut st, name);
                }
                Ok(())
            }
            Err(e) => refused(e, Needs::default()),
        }
    }

    /// Index what was stored since the last call. A version whose signer can't be told yet
    /// waits in `unindexed`, and the next open looks at it again.
    async fn index_new(&self) {
        let mut cursor = self.st().cursor;
        let (mut names, next) = self.inner.objects.admitted_since(cursor);
        if next < cursor {
            // A power loss took objects these records know of: their numbers are given again.
            cursor = 0;
            names = self.inner.objects.admitted_since(cursor).0;
        }
        // A hole in the sequence: no Name's own number is known.
        let whole = names.len() as u64 == next - cursor;
        for (i, n) in names.into_iter().enumerate() {
            let failed = self.index_stored(&n, false).await.err();
            if let Some(e) = &failed {
                tracing::debug!(name = %n, why = %e.why, "stored version not indexed");
            }
            let seq = if whole { cursor + i as u64 } else { cursor };
            let mut st = self.st();
            if let Some(u) = st.unindexed.get_mut(&n) {
                u.seq = u.seq.min(seq);
            } else if failed.is_some_and(|e| e.reason.next() == ndn_refusal::NextStep::FixLocal) {
                st.unread = Some(st.unread.map_or(seq, |u| u.min(seq)));
            }
        }
        let save = {
            let mut st = self.st();
            st.cursor = next;
            let oldest = st.unindexed.values().map(|u| u.seq).chain(st.unread).min();
            let save = oldest.map_or(next, |o| o.min(next));
            (std::mem::replace(&mut st.saved, save) != save).then_some(save)
        };
        if let Some(save) = save {
            self.inner.records.insert(
                key("cursor", None),
                Bytes::copy_from_slice(&save.to_be_bytes()),
            );
        }
    }

    /// Index what was stored meanwhile (own puts, L7 replays), retry the pending set, judge
    /// what can have changed since the last call (C2; [`take_changed`](Self::take_changed)
    /// tells which objects did), and return the root report's undismissed entries
    /// (elsewhere empty). It judges only: a head another device signed joins
    /// [`merge_base`](Self::merge_base) once [`refreshed`](Self::refreshed) says so.
    pub async fn refresh(&self) -> Result<Vec<Tainted>, Refused> {
        self.index_new().await;
        self.drop_unneeded();
        let on_hold: BTreeSet<PolicyId> = (self.st().pending.iter())
            .filter(|p| p.held)
            .filter_map(|p| p.policy.clone())
            .collect();
        for p in &on_hold {
            self.ensure_auth(p).await?;
        }
        // Pending copies whose key's generation moved, whose wants are here, whose policy's
        // hold is over, or whose walk goes on.
        loop {
            let retry: Vec<Pending> = {
                let mut st = self.st();
                let landed = std::mem::take(&mut st.landed);
                let pending = std::mem::take(&mut st.pending);
                let trust = &self.inner.trust;
                let (r, keep): (Vec<_>, Vec<_>) = pending.into_iter().partition(|p| {
                    p.capped
                        || trust.generation(&p.claimed) != p.trust_gen
                        || (p.held
                            && (p.policy.as_ref())
                                .and_then(|q| st.auth.get(q))
                                .is_none_or(|a| a.hold.is_none()))
                        || (p.want.iter())
                            .any(|n| st.vers.contains_key(n) || st.verified.contains_key(n))
                        || p.also.iter().any(|n| landed.contains(n))
                });
                st.pending = keep.into();
                r
            };
            for p in retry {
                let _ = self.admit_from(p.wire, p.face).await;
            }
            self.judge_due().await?;
            // What was indexed meanwhile wakes them once more.
            if self.st().landed.is_empty() {
                break;
            }
        }
        // A policy version that came meanwhile may name a lagging copy's writer.
        let lagging: BTreeSet<Name> = {
            let st = self.st();
            (st.pending.iter().filter(|p| p.lagging))
                .map(|p| p.w.clone())
                .collect()
        };
        for w in lagging {
            let want = self.context_want(&w).await.unwrap_or_default();
            for p in self.st().pending.iter_mut() {
                if p.lagging && p.w == w {
                    p.want.retain(|n| !is_context(n));
                    p.want.extend(want.iter().cloned());
                }
            }
        }
        let tainted = self.st().tainted.clone();
        let mut out = Vec::new();
        for (v, p) in tainted {
            if let Some(carries) = self.carries_beyond(&v) {
                out.push(Tainted {
                    policy: p,
                    version: v,
                    carries,
                });
            }
        }
        Ok(out)
    }

    /// Now, to take before a fresh fetch of an owner's trust context begins and hand to
    /// [`refreshed`](Self::refreshed) (and ndn-access's `Access::refreshed`) once it ended.
    pub fn fetching(&self) -> Fetching {
        Fetching {
            ms: self.now_ms(),
            at: self.st().at,
        }
    }

    /// A2's gate: `owner`'s trust context was fetched fresh (MustBeFresh, from the owner or
    /// its newest `RDR` metadata), beginning at `began`, and `version` is the version it
    /// answered. When that is the version held, what was admitted before the fetch began may
    /// be merged, also after a restart: a revocation signed before it was in its reach. A
    /// failed or older answer opens nothing. Whether it opened.
    ///
    /// On `owner`'s root device, where new versions are made, the version held is the answer.
    /// Anywhere else the fetch must pass this device's own publisher and caches, or the device
    /// answers itself and the gate protects nothing.
    pub fn refreshed(&self, owner: &Name, began: &Fetching, version: u64) -> bool {
        if self.inner.trust.context_version(owner) != Some(version) {
            return false;
        }
        let moved = {
            let mut st = self.st();
            let gate = st.gate.entry(owner.clone()).or_default();
            // This device knew a newer context once: an older answer is no fresh one.
            if version < gate.1 {
                return false;
            }
            let new = (gate.0.max(began.at), version);
            (std::mem::replace(gate, new) != new).then_some(new)
        };
        if let Some((at, version)) = moved {
            let record = W::new().u64(1, at).u64(2, version).finish();
            (self.inner.records).insert(key("gate", Some(owner)), record);
        }
        true
    }

    /// Dismiss a root-report entry.
    pub fn dismiss(&self, version: &Name) {
        self.st().tainted.remove(version);
        self.inner.records.remove(&key("tainted", Some(version)));
    }

    /// The decoded body of a held `pol` version.
    pub async fn body(&self, v: &VersionName) -> Result<PolicyBody, Refused> {
        match self.st().vers.get(v.name()).map(|x| x.body.clone()) {
            Some(Body::Full(b)) => Ok((*b).clone()),
            _ => Err(refusal::local(format_args!(
                "{} is not held here with its body",
                v.name()
            ))),
        }
    }

    /// The `P_ACL` of the held `pol` version `v`, read from its body or its tombstone (A4
    /// keeps it): RK5 reads the lists of sources a revoked key signed.
    pub fn acl_of(&self, v: &VersionName) -> Option<Name> {
        self.st().vers.get(v.name()).and_then(|x| x.acl.clone())
    }

    /// Those of the held `pol` versions `of` that none of the others was made over.
    pub fn newest(&self, of: &BTreeSet<VersionName>) -> Vec<VersionName> {
        let st = self.st();
        let parents = |n: &Name| {
            let held = st.vers.get(n);
            held.map_or(&[][..], |v| &v.parents)
        };
        let mut below: HashSet<&Name> = HashSet::new();
        let mut walk: Vec<&Name> = of.iter().flat_map(|v| parents(v.name())).collect();
        while let Some(n) = walk.pop() {
            if below.insert(n) {
                walk.extend(parents(n));
            }
        }
        let on_top = of.iter().filter(|v| !below.contains(v.name()));
        on_top.cloned().collect()
    }

    /// Bring the authority of `p` up to date (A5): re-run step 2 for the versions of each
    /// key whose trust generation moved, then recompute what moved. With nothing moved this
    /// costs O(signing keys of `p`), whatever the number of its versions.
    pub(crate) async fn ensure_auth(&self, p: &PolicyId) -> Result<(), Refused> {
        #[cfg(test)]
        {
            self.st().auth_checks += 1;
        }
        let mut moved = false;
        // A walk that vouches for a certificate moves its key's generation: what was
        // authenticated before is so again, until nothing moves (a bound against a
        // generation others keep moving; the next call goes on).
        for round in 0..3 {
            if !self.authenticate_pols(p, round == 0, &mut moved).await {
                break;
            }
        }
        self.recompute(p, moved);
        Ok(())
    }

    /// Run step 2 again for the `pol` versions of `p` whose key's trust generation moved,
    /// whose next validity edge the clock passed (A5; `edges`: else the next call sees it), or
    /// whose certificate came. Whether any key was looked at; `moved`: a result is another one.
    async fn authenticate_pols(&self, p: &PolicyId, edges: bool, moved: &mut bool) -> bool {
        let now = self.inner.trust.now_ms();
        let due: BTreeSet<Name> = {
            let mut st = self.st();
            if st.auth_due.is_empty() {
                BTreeSet::new()
            } else {
                let mine =
                    |st: &State, n: &Name| st.pols.get(p).is_some_and(|names| names.contains(n));
                let due: BTreeSet<Name> = (st.auth_due.iter())
                    .filter(|n| mine(&st, n))
                    .cloned()
                    .collect();
                st.auth_due.retain(|n| !due.contains(n));
                due
            }
        };
        let due_keys: HashSet<[u8; 32]> = {
            let st = self.st();
            (due.iter().filter_map(|n| st.vers.get(n)))
                .map(|v| v.signer.key_digest)
                .collect()
        };
        let moved_keys: Vec<([u8; 32], u64, bool)> = {
            let st = self.st();
            let memo = st.auth.get(p).map(|a| &a.trust_gen);
            st.pol_keys
                .get(p)
                .into_iter()
                .flatten()
                .filter_map(|(k, _)| {
                    let g = self.inner.trust.generation(k);
                    match memo.and_then(|m| m.get(k)) {
                        Some((mg, edge)) if *mg == g => {
                            let passed = edges && edge.is_some_and(|u| now >= u);
                            (passed || due_keys.contains(k)).then_some((*k, g, passed))
                        }
                        _ => Some((*k, g, false)),
                    }
                })
                .collect()
        };
        let any = !moved_keys.is_empty();
        for (k, g, edge_passed) in moved_keys {
            // The edge is read before step 2 runs: an edge passed meanwhile re-runs it.
            let edge = self.inner.trust.recheck_at(&k);
            let stale: Vec<(Name, Option<Bytes>)> = {
                #[allow(unused_mut)]
                let mut st = self.st();
                let names: Vec<Name> = st
                    .pol_keys
                    .get(p)
                    .and_then(|m| m.get(&k))
                    .map(|m| m.names.iter().cloned().collect())
                    .unwrap_or_default();
                #[cfg(test)]
                {
                    st.auth_visits += names.len() as u64;
                }
                names
                    .into_iter()
                    .filter(|n| {
                        st.vers.get(n).is_some_and(|v| {
                            !matches!(v.body, Body::Tomb)
                                && (edge_passed || v.auth_gen != g || due.contains(n))
                        })
                    })
                    // What the person forgot, or the store cannot read, keeps its result.
                    .filter_map(|n| {
                        let w = self.inner.objects.store().fetch(&n).ok()?;
                        Some((n, w))
                    })
                    .collect()
            };
            for (n, w) in stale {
                // Read before step 2 runs, which may move it.
                let at = self.inner.trust.generation(&k);
                let r = match w {
                    // Its envelope is gone from the store: it is asked for by its Name.
                    None => Authentic::Unproven(vec![n.clone()]),
                    Some(w) => match self.inner.trust.authenticate(&w).await {
                        TrustVerdict::Ok(_) => Authentic::Passed,
                        TrustVerdict::Refused(e) => {
                            let cert = locator(&w).filter(|_| lagging(&e));
                            Authentic::Refused(e, cert)
                        }
                        TrustVerdict::Renewable { why, .. } => Authentic::Refused(why, locator(&w)),
                        TrustVerdict::Unproven(want) => Authentic::Unproven(want),
                    },
                };
                let mut st = self.st();
                if let Some(v) = st.vers.get_mut(&n) {
                    *moved |= std::mem::discriminant(&v.auth) != std::mem::discriminant(&r);
                    v.auth = r;
                    v.auth_gen = at;
                }
            }
            // A certificate step 2 has just taken may have an edge nobody knew of before.
            let edge = edge.or_else(|| self.inner.trust.recheck_at(&k));
            let mut st = self.st();
            let memo = &mut st.auth.entry(p.clone()).or_default().trust_gen;
            // What was authenticated before this and is not again keeps its own edge.
            let old = memo.get(&k).and_then(|(_, e)| *e).filter(|_| !edge_passed);
            memo.insert(k, (g, edge.into_iter().chain(old).min()));
        }
        let mut st = self.st();
        let st = &mut *st;
        if let (Some(a), Some(keys)) = (st.auth.get_mut(p), st.pol_keys.get(p)) {
            a.trust_gen.retain(|k, _| keys.contains_key(k));
        }
        any
    }

    /// A1–A3 and the hold of `p`: in full when a signing key's generations moved, else for
    /// the versions admitted since (O(parents) each); nothing when nothing moved. The hold
    /// is recomputed only when a manifest may have moved, or while it holds and what it
    /// waits for may have arrived.
    fn recompute(&self, p: &PolicyId, force: bool) {
        // The keys of p's pol versions and of its acl and key versions (A4 converts both).
        let keys: Vec<([u8; 32], Signer)> = {
            let st = self.st();
            let mut keys: BTreeMap<[u8; 32], Signer> = BTreeMap::new();
            for m in [st.pol_keys.get(p), st.lists.get(p)].into_iter().flatten() {
                for (k, x) in m {
                    keys.entry(*k).or_insert_with(|| x.signer.clone());
                }
            }
            keys.into_iter().collect()
        };
        let mut fp: BTreeMap<[u8; 32], Vec<u64>> =
            keys.iter().map(|(k, _)| (*k, self.key_fp(k))).collect();
        let hold_fp: Vec<u64> = self
            .inner
            .sources
            .iter()
            .map(|s| s.manifest_generation())
            .collect();
        let (full, hold_due) = {
            let st = self.st();
            match st.auth.get(p) {
                None => (true, true),
                Some(a) => {
                    let full =
                        force || !a.computed || a.fp.keys().any(|k| fp.get(k) != a.fp.get(k));
                    let hold_due = full
                        || a.hold_fp != hold_fp
                        || (a.hold.is_some() && (a.hold_stale || !a.dirty.is_empty()));
                    if !full
                        && !hold_due
                        && a.dirty.is_empty()
                        && fp.keys().all(|k| a.fp.contains_key(k))
                    {
                        return;
                    }
                    (full, hold_due)
                }
            }
        };
        let hold = if hold_due {
            self.hold_of(p)
        } else {
            self.st().auth.get(p).and_then(|a| a.hold.clone())
        };
        let mut revoked: HashMap<[u8; 32], Option<Refused>> = if full {
            keys.iter()
                .map(|(k, s)| (*k, self.key_state(s, &p.owner)))
                .collect()
        } else {
            let old = self
                .st()
                .auth
                .get(p)
                .map(|a| a.revoked.clone())
                .unwrap_or_default();
            keys.iter()
                .map(|(k, s)| {
                    (
                        *k,
                        old.get(k)
                            .cloned()
                            .unwrap_or_else(|| self.key_state(s, &p.owner)),
                    )
                })
                .collect()
        };
        let mut st = self.st();
        // A key first seen while the sources were asked is asked about now: without an
        // answer its versions would count as an unrevoked key's, and nothing would move to
        // judge them again.
        for m in [st.pol_keys.get(p), st.lists.get(p)].into_iter().flatten() {
            for (k, x) in m {
                if !revoked.contains_key(k) {
                    fp.insert(*k, self.key_fp(k));
                    revoked.insert(*k, self.key_state(&x.signer, &p.owner));
                }
            }
        }
        if full {
            #[cfg(test)]
            {
                st.full_recomputes += 1;
            }
            self.release(&mut st, p, &revoked);
        }
        let mut a = st.auth.remove(p).unwrap_or_default();
        let old = full.then(|| std::mem::take(&mut a.inforce));
        let names: Vec<Name> = if full {
            st.pols.get(p).into_iter().flatten().cloned().collect()
        } else {
            // The admitted versions, their children and the versions naming them by WPREV.
            let mut n: BTreeSet<Name> = BTreeSet::new();
            for d in a.dirty.drain(..) {
                n.insert(d.clone());
                for x in st.wprev_of.get(&d).into_iter().flatten() {
                    n.insert(x.clone());
                    n.extend(st.children.get(x).into_iter().flatten().cloned());
                }
                n.extend(st.children.get(&d).into_iter().flatten().cloned());
            }
            n.into_iter().collect()
        };
        #[cfg(test)]
        {
            st.auth_visits += names.len() as u64;
        }
        a.dirty.clear();
        let mut before = HashMap::new();
        if full {
            before = std::mem::take(&mut a.st7);
        }
        let (mut stirred, mut turned) = (false, false);
        for n in &names {
            let r = st7(&st, &revoked, n);
            await_pol(&mut st, p, n, &r);
            if let Err(Unmet::Refused(e)) = &r
                && e.reason == ndn_refusal::Reason::new(ndn_refusal::NextStep::FixRequest, 39)
            {
                Self::alert(&mut st, PolicyAlert::BadChain { name: n.clone() });
            }
            if r.is_ok() {
                turned |= a.inforce.insert(n.clone());
            } else {
                turned |= a.inforce.remove(n);
            }
            // Whether it is decided at all matters to what names it (step 3).
            let open = |r: &Result<(), Unmet>| matches!(r, Err(Unmet::Unproven(_)));
            stirred |= a
                .st7
                .get(n)
                .or(before.get(n))
                .is_some_and(|old| open(old) != open(&r));
            a.st7.insert(n.clone(), r);
        }
        // Also when a revoked key's versions are first looked at: nothing else moves.
        let converting = (full
            || revoked
                .iter()
                .any(|(k, r)| r.is_some() && !a.revoked.contains_key(k)))
        .then(|| revoked.clone());
        a.revoked = revoked;
        a.fp = fp;
        a.computed = true;
        if let Some(old) = old {
            turned = old != a.inforce;
        }
        if turned {
            changes::changed(&mut st, p, p.pid.clone());
        }
        // `force`: step 2 passes now, or no longer. A revoked key's version is out of force
        // either way, but what names it is judged by it (D3.10).
        let mut changed = turned || stirred || force;
        if hold_due {
            changed |= a.hold != hold;
            a.hold = hold;
            a.hold_fp = hold_fp;
            a.hold_stale = false;
        }
        if changed {
            a.epoch += 1;
            a.heads = None;
            changes::moved(&mut st, p);
        }
        st.auth.insert(p.clone(), a);
        drop(st);
        // After the in-force set: what keeps a list version is a reference in force now, not
        // one in force when `p` was last looked at, which would depend on arrival order.
        if let Some(revoked) = converting {
            self.convert(p, &revoked);
        }
    }

    /// Drop the tombstones and verified Names of `p`'s keys no longer revoked: a body is
    /// fetched again when wanted.
    fn release(&self, st: &mut State, p: &PolicyId, revoked: &HashMap<[u8; 32], Option<Refused>>) {
        let mut ops = Vec::new();
        let gone: Vec<Name> = a4_names(st, p)
            .filter_map(|n| st.vers.get(n))
            .filter(|v| {
                matches!(v.body, Body::Tomb)
                    && !revoked
                        .get(&v.signer.key_digest)
                        .is_some_and(Option::is_some)
            })
            .map(|v| v.v.name().clone())
            .collect();
        for n in gone {
            unindex(st, &n);
            ops.extend(uncount_tomb(st, &n));
            ops.push(StoreOp::Remove(key("idx", Some(&n))));
        }
        if !revoked.values().any(Option::is_some) {
            let gone: Vec<Name> = st
                .verified
                .iter()
                .filter(|(_, v)| v.owner == p.owner)
                .map(|(n, _)| n.clone())
                .filter(|n| n.has_prefix(&p.owner))
                .collect();
            for n in gone {
                if let Some(v) = st.verified.get(&n)
                    && !self.revoked_any(&v.signer.clone(), &p.owner)
                {
                    ops.extend(unverify(st, &n));
                }
            }
        }
        self.put_record(ops);
    }

    /// Reduce the held `pol`, `acl` and `key` envelopes of `p` signed by revoked keys to
    /// tombstones (in admission order, each kind under its own cap; past it, verified Names,
    /// every copy forgotten but of rules that others [vouch](Self::may_be_vouched) for). A list or
    /// `pol` version whose full Name the key's revocation cut lists keeps its body (§13.4 RK6);
    /// so does a list version recorded before its key's bound or named by an authenticated
    /// reference (`p`'s in-force set is up to date). Whoever may sign `O`'s rules, and so may
    /// have to restate them, keeps the bodies of a key it marked until the flow naming that key
    /// is done for every policy `O` owns (`ratify`'s `Kpre` and `not_adopted`, A4; the
    /// re-signing of key packets), and the key's pre-bound `pol` bodies until a held revocation
    /// cut of the key lists `pol` versions (RK6 signed); a body arriving after the mark is a
    /// tombstone already (`store`).
    fn convert(&self, p: &PolicyId, revoked: &HashMap<[u8; 32], Option<Refused>>) {
        let marked: Vec<[u8; 32]> = if self.inner.trust.signs_rules(&p.owner) {
            revoked
                .iter()
                .filter(|(k, r)| r.is_some() && self.inner.trust.marked(k))
                .map(|(k, _)| *k)
                .collect()
        } else {
            Vec::new()
        };
        let mut st = self.st();
        let rk4: HashSet<[u8; 32]> = marked
            .iter()
            .filter(|k| !st.reissued.contains(*k))
            .copied()
            .collect();
        let rk6: HashSet<[u8; 32]> = marked
            .iter()
            .filter(|k| !self.cut_signed(&p.owner, k))
            .copied()
            .collect();
        let kept: HashSet<[u8; 32]> = marked
            .into_iter()
            .filter(|k| {
                let done = st.done.get(k);
                !st.pols
                    .keys()
                    .filter(|q| q.owner == p.owner)
                    .all(|q| done.is_some_and(|d| d.contains(q)))
            })
            .collect();
        let mut vs: Vec<(u64, Name, [u8; 32], u64)> = a4_names(&st, p)
            .filter_map(|n| st.vers.get(n))
            .filter(|v| {
                let k = &v.signer.key_digest;
                !matches!(v.body, Body::Tomb)
                    && revoked.get(k).is_some_and(Option::is_some)
                    && !kept.contains(k)
                    // `acl` and `key` bodies stay past `ratify` until RK4 re-signed them
                    // (`reissued`).
                    && (v.kind == KIND_POL || !rk4.contains(k))
            })
            .map(|v| (v.at, v.v.name().clone(), v.signer.key_digest, v.kind))
            .collect();
        vs.sort();
        let mut ops = Vec::new();
        let mut readmitted: HashMap<[u8; 32], HashSet<Name>> = HashMap::new();
        for (_, n, k, kind) in vs {
            if let Some(v) = st.vers.get(&n)
                && match kind {
                    KIND_ACL => {
                        let exact = readmitted
                            .entry(k)
                            .or_insert_with(|| self.readmitted(&p.owner, &v.signer));
                        v.copies
                            .iter()
                            .any(|c| exact.contains(&n.clone().append_implicit_digest(c.0)))
                            || self.pre_bound(&v.signer, &n)
                            || self.may_be_referenced(&st, p, &n)
                    }
                    KIND_POL => {
                        (rk6.contains(&k) && self.pre_bound(&v.signer, &n))
                            || v.copies.iter().any(|c| {
                                self.cut_keeps(&p.owner, &k, &n.clone().append_implicit_digest(c.0))
                            })
                    }
                    _ => false,
                }
            {
                continue;
            }
            let listed = kind == KIND_POL && self.listed(&p.owner, &n);
            let cnt = st
                .tombs
                .get(&(p.owner.clone(), k, kind))
                .copied()
                .unwrap_or(0);
            let needed = kind == KIND_POL && self.may_be_vouched(&st, p, &n);
            if let Some(v) = st.vers.get(&n).filter(|_| !needed) {
                self.forget_packet(v);
            }
            if kind == KIND_POL
                && let Some(parents) = st.vers.get(&n).map(|v| v.parents.clone())
            {
                st.unnamed.extend(parents);
            }
            let fallen = match st.vers.get(&n).map(|v| &v.body) {
                Some(Body::Full(b)) if kind == KIND_POL => {
                    Fallen::of(b, self.inner.objects.writer())
                }
                _ => Fallen::default(),
            };
            if listed || cnt < st.caps.tombs_per_key {
                if !listed {
                    ops.push(count_tomb(&mut st, &n, &p.owner, k, kind));
                }
                set_body(&mut st, &n, Body::Tomb);
                if let Some(v) = st.vers.get_mut(&n) {
                    if kind == KIND_POL {
                        v.fallen = fallen;
                    }
                    ops.push(StoreOp::Insert(key("idx", Some(&n)), v.record()));
                }
            } else if let Some(v) = st.vers.get(&n).cloned() {
                unindex(&mut st, &n);
                ops.push(StoreOp::Remove(key("idx", Some(&n))));
                drop(st);
                self.verify_name(&mut self.st(), &n, p.owner.clone(), v.signer, p, kind);
                st = self.st();
            }
        }
        drop(st);
        self.put_record(ops);
    }

    /// D3.9's hold of `p`: the Names a held revocation's manifest lists under `p` not yet
    /// held with their value, tombstoned or verified; once all are, a durable record ends it for
    /// good.
    fn hold_of(&self, p: &PolicyId) -> Option<Vec<Name>> {
        let prefix = p.prefix();
        let mut want = Vec::new();
        for (d, names) in self.manifests(&p.owner) {
            let listed: Vec<Name> = names
                .into_iter()
                .filter(|n| n.has_prefix(&prefix) && n.len() == prefix.len() + 1)
                .collect();
            if listed.is_empty() {
                continue;
            }
            let mut st = self.st();
            if st.held_ended.contains(&(d, p.clone())) {
                continue;
            }
            let missing: Vec<Name> = listed
                .into_iter()
                .filter(|n| {
                    // Unread, it tells nobody yet whom it lets go.
                    let v = st.vers.get(n);
                    let read = v.is_some_and(|v| {
                        !matches!(v.body, Body::Unread) && !matches!(v.auth, Authentic::Named)
                    });
                    !read && !st.verified.contains_key(n)
                })
                .collect();
            if missing.is_empty() {
                st.held_ended.insert((d, p.clone()));
                drop(st);
                let v = W::new()
                    .bytes(1, &d)
                    .name(2, &p.owner)
                    .name(3, &p.pid)
                    .finish();
                let k =
                    Name::root().append_component(NameComponent::generic(Bytes::copy_from_slice(
                        &sha(&[&d, &p.owner.encode_to_tlv(), &p.pid.encode_to_tlv()]),
                    )));
                self.inner.records.insert(key("held", Some(&k)), v);
            } else {
                want.extend(missing);
            }
        }
        (!want.is_empty()).then(|| {
            want.sort();
            want.dedup();
            want
        })
    }

    /// The in-force versions of `p` no in-force version names as parent (A2).
    pub async fn policy_heads(&self, p: &PolicyId) -> Result<Vec<VersionName>, Refused> {
        self.ensure_auth(p).await?;
        Ok(self.heads_of(p))
    }

    /// Every policy a held `pol` version belongs to, sorted (ndn-access's L6 walks them).
    pub fn policies(&self) -> Vec<PolicyId> {
        let mut out: Vec<PolicyId> = self.st().pols.keys().cloned().collect();
        out.sort();
        out
    }

    /// Every held data-kind version (kind ≥ 16, not a tombstone) whose `O_POLICY` is a
    /// version of `p`, sorted; read from the in-memory index, never the store.
    pub async fn held_data(&self, p: &PolicyId) -> Result<Vec<VersionName>, Refused> {
        let st = self.st();
        let mut out: Vec<VersionName> = (st.members.get(p).into_iter().flatten())
            .filter_map(|n| st.vers.get(n))
            .filter(|v| v.kind >= KIND_DATA_MIN && !matches!(v.body, Body::Tomb))
            .map(|v| v.v.clone())
            .collect();
        out.sort();
        Ok(out)
    }

    /// Every held version of `p` of the kind `kind` that is not a tombstone, and its signer.
    pub fn of_kind(&self, p: &PolicyId, kind: u64) -> Vec<(VersionName, Signer)> {
        let st = self.st();
        let held = st.members.get(p).into_iter().flatten();
        held.filter_map(|n| st.vers.get(n))
            .filter(|v| v.kind == kind && !matches!(v.body, Body::Tomb))
            .map(|v| (v.v.clone(), v.signer.clone()))
            .collect()
    }

    /// The version of `p`, of any kind, that came last of those another person than `me` signed.
    pub fn last_of_others(&self, p: &PolicyId, me: &Name) -> Option<VersionName> {
        let st = self.st();
        let held = [st.pols.get(p), st.members.get(p)];
        let held = held.into_iter().flatten().flatten();
        held.filter_map(|n| st.vers.get(n))
            .filter(|v| v.signer.person != *me)
            .max_by_key(|v| v.at)
            .map(|v| v.v.clone())
    }

    /// Every held version of `p` that is not a tombstone, of any kind (`oid`: of that object
    /// alone), and its signer.
    pub fn versions(&self, p: &PolicyId, oid: Option<&Name>) -> Vec<(VersionName, Signer)> {
        let st = self.st();
        let lists = || st.lists.get(p).into_iter().flat_map(|m| m.values());
        let names: Vec<&Name> = match oid {
            None => [st.pols.get(p), st.members.get(p)]
                .into_iter()
                .flatten()
                .flatten()
                .collect(),
            Some(oid) => (st.pols.get(p).into_iter().flatten())
                .filter(|_| *oid == p.pid)
                .chain(st.oids.get(oid).into_iter().flatten())
                .chain(lists().flat_map(|k| &k.names))
                .collect(),
        };
        names
            .into_iter()
            .filter_map(|n| st.vers.get(n))
            .filter(|v| !matches!(v.body, Body::Tomb))
            .filter(|v| oid.is_none_or(|o| v.v.pid() == *o))
            .filter(|v| v.policy_id().as_ref() == Some(p))
            .map(|v| (v.v.clone(), v.signer.clone()))
            .collect()
    }

    /// Whether `name` is the full name of a version of `p` held or kept as a tombstone here, or
    /// of a piece of its value, with or without an implicit digest at its end. Never for a
    /// prefix of one, nor for a packet the store has and this layer never took. A few lookups
    /// in memory, however many versions there are.
    pub fn is_of(&self, p: &PolicyId, name: &Name) -> bool {
        let name = bare(name);
        let st = self.st();
        if let Some(v) = st.vers.get(&name) {
            return v.policy_id().as_ref() == Some(p);
        }
        base_of_piece(&name).is_some_and(|base| st.pieces.contains_key(&(p.clone(), base)))
    }

    /// Per stream of `person`'s versions under `p`, the highest position held here, whether they
    /// count or not.
    pub fn positions(&self, p: &PolicyId, person: &Name) -> BTreeMap<StreamKey, u64> {
        let st = self.st();
        let mut out = BTreeMap::new();
        for v in (st.members.get(p).into_iter().flatten()).filter_map(|n| st.vers.get(n)) {
            if v.signer.person == *person && v.v.writer() == *person {
                let top: &mut u64 = out.entry(v.stream.clone()).or_default();
                *top = (*top).max(v.wseq);
            }
        }
        out
    }

    /// Who signed the held versions of `p`, each key once, removed and revoked ones included.
    pub fn signers(&self, p: &PolicyId) -> Vec<Signer> {
        (self.st().signers.get(p).into_iter().flatten())
            .map(|(_, (s, _))| s.clone())
            .collect()
    }

    /// The implicit digests of the copies taken here of the version `name`: those whose
    /// signature was checked, whatever else the store holds at that Name.
    pub fn copies(&self, name: &Name) -> Vec<[u8; 32]> {
        let st = self.st();
        (st.vers.get(name)).map_or_else(Vec::new, |v| v.copies.iter().map(|c| c.0).collect())
    }

    /// The persons a held version of `p` signed by the key of digest `by` removed: whose removal
    /// it carries and none of its parents does. The cut of such a removal keeps what that
    /// key's device held, which others may lack.
    pub fn removed_by(&self, p: &PolicyId, by: &[u8; 32]) -> BTreeSet<Name> {
        let st = self.st();
        let body = |n: &Name| match &st.vers.get(n)?.body {
            Body::Full(b) => Some(b),
            _ => None,
        };
        let mut out = BTreeSet::new();
        for n in st.pols.get(p).into_iter().flatten() {
            let Some(v) = st.vers.get(n).filter(|v| v.signer.key_digest == *by) else {
                continue;
            };
            let before: Vec<_> = v.parents.iter().filter_map(body).collect();
            for r in body(n).into_iter().flat_map(|b| &b.removes) {
                let carried = |b: &&Arc<PolicyBody>| b.removes.iter().any(|x| x.rid == r.rid);
                if !before.iter().any(carried) {
                    out.insert(r.person.clone());
                }
            }
        }
        out
    }

    /// Whether the very copy `full` names was taken here: a surplus one a cut's tip names is
    /// known by its digest though the store kept no octets of it.
    pub fn holds(&self, full: &Name) -> bool {
        let Some((last, at)) = full.components().split_last() else {
            return false;
        };
        (self
            .st()
            .vers
            .get(&Name::from_components(at.iter().cloned())))
        .is_some_and(|v| v.copies.iter().any(|(i, _)| i[..] == last.value[..]))
    }

    /// Why the key of `s` may write nothing of its person's: a source revokes it, or its
    /// person's trust context makes it no admin or member device.
    fn barred(&self, s: &Signer) -> Option<Refused> {
        match self.key_state(s, &s.person) {
            Some(e) if e.reason.next() == ndn_refusal::NextStep::FixLocal => Some(e),
            Some(_) => Some(refusal::key_revoked(&s.key)),
            None => (!self.inner.trust.may_announce(s)).then(|| refusal::no_writing_device(&s.key)),
        }
    }

    /// Whether the key of `s` may act now, and until when (the first ms at which it no longer
    /// may; `u64::MAX`: no end is known): it is not marked here nor revoked, is an admin or
    /// member device's, and its certificates, up to an anchor, are valid now and none of their
    /// issuers revoked. A certificate missing on the way refuses it once its person revoked
    /// anything. It says nothing of any policy, and fetches nothing.
    pub fn stands(&self, s: &Signer) -> Result<u64, Refused> {
        if self.inner.trust.marked(&s.key_digest) {
            return Err(refusal::key_suspected(&s.key));
        }
        match self.barred(s) {
            Some(e) => Err(e),
            None => self.inner.trust.certified_until(s),
        }
    }

    /// Whether the device of `s` may announce in the group of `p` (`docs/specs/notice.md`, Who
    /// may announce): no source revokes its key, its person's trust context lets it write that
    /// person's versions, and the person is `O` or a writer of `p` now.
    pub async fn may_announce(&self, p: &PolicyId, s: &Signer) -> Result<MayAnnounce, Refused> {
        if self.barred(s).is_some() {
            return Ok(MayAnnounce::No);
        }
        if s.person == p.owner {
            return Ok(MayAnnounce::Yes);
        }
        self.ensure_auth(p).await?;
        let undecided = {
            let st = self.st();
            st.auth
                .get(p)
                .is_none_or(|a| a.hold.is_some() || a.inforce.is_empty())
        };
        if undecided {
            return Ok(MayAnnounce::NotYet);
        }
        let member = self.members(p).await?.writers.contains(&s.person);
        Ok(if member {
            MayAnnounce::Yes
        } else {
            MayAnnounce::No
        })
    }

    /// Whether `p` is on hold: a held revocation names versions this device lacks (D3.9).
    pub async fn on_hold(&self, p: &PolicyId) -> Result<bool, Refused> {
        self.ensure_auth(p).await?;
        Ok(self.st().auth.get(p).is_some_and(|a| a.hold.is_some()))
    }

    pub(crate) fn heads_of(&self, p: &PolicyId) -> Vec<VersionName> {
        let mut st = self.st();
        if let Some(h) = st.auth.get(p).and_then(|a| a.heads.clone()) {
            return h;
        }
        let Some(a) = st.auth.get(p) else {
            return Vec::new();
        };
        let mut heads: Vec<VersionName> = a
            .inforce
            .iter()
            .filter(|n| {
                !st.children
                    .get(*n)
                    .into_iter()
                    .flatten()
                    .any(|c| a.inforce.contains(c))
            })
            .filter_map(|n| st.vers.get(n).map(|v| v.v.clone()))
            .collect();
        heads.sort();
        if let Some(a) = st.auth.get_mut(p) {
            a.heads = Some(heads.clone());
        }
        heads
    }

    /// The authority generation of `p` (A5).
    #[cfg(test)]
    pub(crate) async fn authority_generation(&self, p: &PolicyId) -> u64 {
        let _ = self.ensure_auth(p).await;
        self.st().auth.get(p).map_or(0, |a| a.epoch)
    }

    /// The bodies of `p`'s heads.
    pub(crate) fn head_bodies(&self, p: &PolicyId) -> Vec<(VersionName, Arc<PolicyBody>)> {
        let heads = self.heads_of(p);
        let st = self.st();
        heads
            .into_iter()
            .filter_map(|h| match st.vers.get(h.name()).map(|v| &v.body) {
                Some(Body::Full(b)) => Some((h, Arc::clone(b))),
                _ => None,
            })
            .collect()
    }

    /// S5: the writers over the heads, minus persons with an entry some head does not lift;
    /// `O` always. Empty during a hold.
    pub async fn members(&self, p: &PolicyId) -> Result<Members, Refused> {
        self.ensure_auth(p).await?;
        if self.st().auth.get(p).is_some_and(|a| a.hold.is_some()) {
            return Ok(Members::default());
        }
        let bodies = self.head_bodies(p);
        let removed = removed_in(&bodies);
        let mut writers: BTreeSet<Name> = bodies
            .iter()
            .flat_map(|(_, b)| b.writers.iter().cloned())
            .filter(|w| !removed.contains(w))
            .collect();
        writers.insert(p.owner.clone());
        Ok(Members {
            writers: writers.into_iter().collect(),
            removed: removed.into_iter().collect(),
        })
    }

    /// The persons an entry of a head of `p` that it does not lift names, also during a hold.
    pub async fn removed(&self, p: &PolicyId) -> Result<BTreeSet<Name>, Refused> {
        self.ensure_auth(p).await?;
        Ok(removed_in(&self.head_bodies(p)))
    }

    /// What the newest rules of `p` that fell with a removed or lost device say of this device's
    /// own person, when they lie over the rules currently in force.
    pub async fn fallen_access(&self, p: &PolicyId) -> Result<FallenAccess, Refused> {
        let heads = self.policy_heads(p).await?;
        if heads.is_empty() {
            return Ok(FallenAccess::default());
        }
        let heads: HashSet<Name> = heads.into_iter().map(|v| v.name().clone()).collect();
        let st = self.st();
        let Some(a) = st.auth.get(p).filter(|a| a.hold.is_none()) else {
            return Ok(FallenAccess::default());
        };
        let parents = |n: &Name| st.vers.get(n).map_or(&[][..], |v| &v.parents);
        // Any version beneath an in-force version has been superseded, not fallen over it.
        let mut below_inforce: HashSet<&Name> = HashSet::new();
        let mut walk: Vec<&Name> = a.inforce.iter().flat_map(&parents).collect();
        while let Some(n) = walk.pop() {
            if below_inforce.insert(n) {
                walk.extend(parents(n));
            }
        }
        let revoked_38 = ndn_refusal::Reason::new(ndn_refusal::NextStep::AskOwner, 38);
        let is_fallen = |n: &Name| {
            !a.inforce.contains(n)
                && !below_inforce.contains(n)
                && matches!(
                    a.st7.get(n),
                    Some(Err(Unmet::Refused(e))) if e.reason == revoked_38
                )
        };
        let mut over: Vec<&Name> = Vec::new();
        for n in st.pols.get(p).into_iter().flatten() {
            if !is_fallen(n) {
                continue;
            }
            let mut seen: HashSet<&Name> = HashSet::new();
            let mut stack: Vec<&Name> = parents(n).iter().collect();
            let mut reaches = false;
            while let Some(q) = stack.pop() {
                if heads.contains(q) {
                    reaches = true;
                    break;
                }
                if seen.insert(q) {
                    stack.extend(parents(q));
                }
            }
            if reaches {
                over.push(n);
            }
        }
        if over.is_empty() {
            return Ok(FallenAccess::default());
        }
        let me = self.inner.objects.writer();
        let fallen_of = |v: &Ver| match &v.body {
            Body::Full(b) => Fallen::of(b, me),
            Body::Tomb => v.fallen,
            Body::Plain | Body::Unread => Fallen::default(),
        };
        // Any fallen version over the in-force heads that removed this person keeps AskOwner,
        // even beneath another fallen version (`st7` skips D3.4 carries on fallen versions).
        if over
            .iter()
            .filter_map(|n| st.vers.get(*n))
            .any(|v| fallen_of(v).removed)
        {
            return Ok(FallenAccess::default());
        }
        let mut below_fallen: HashSet<&Name> = HashSet::new();
        let mut walk: Vec<&Name> = over.iter().copied().flat_map(&parents).collect();
        while let Some(n) = walk.pop() {
            if below_fallen.insert(n) {
                walk.extend(parents(n));
            }
        }
        let mut out = FallenAccess::default();
        for n in over.into_iter().filter(|n| !below_fallen.contains(n)) {
            let Some(v) = st.vers.get(n) else { continue };
            let f = fallen_of(v);
            out.writer |= f.writer;
            out.reader |= f.reader;
        }
        Ok(out)
    }

    /// Whether an in-force version carrying `P_CHECKPOINT(key)`, signed by a key outside its
    /// own checkpoint set, is held (A2).
    pub(crate) async fn holds_checkpoint_for(&self, key: &[u8; 32]) -> bool {
        let ps: Vec<PolicyId> = self.st().pols.keys().cloned().collect();
        for p in ps {
            if self.ensure_auth(&p).await.is_err() {
                continue;
            }
            let st = self.st();
            let Some(a) = st.auth.get(&p) else { continue };
            for n in &a.inforce {
                if let Some(v) = st.vers.get(n)
                    && let Body::Full(b) = &v.body
                    && b.checkpoints.iter().any(|c| c.key_digest == *key)
                    && !b
                        .checkpoints
                        .iter()
                        .any(|c| c.key_digest == v.signer.key_digest)
                {
                    return true;
                }
            }
        }
        false
    }

    /// The parents `change` would name for `p` and their union (A2's gate): the newest in-force
    /// versions that may be merged. One may that this device signed, or that was admitted before
    /// the last fresh fetch of `O`'s context began ([`refreshed`](Self::refreshed)), and whose
    /// key no held checkpoint covers; the newest are those no other such version comes after,
    /// through whatever lies between, and any head: a head left out would stay one for good. So
    /// a head that may not be merged, a thief's perhaps, holds back no change: what it was made
    /// from is changed instead, beside it. Canonical order, ≤ 8, while the union fits.
    pub async fn merge_base(
        &self,
        p: &PolicyId,
    ) -> Result<(Vec<VersionName>, PolicyBody), Refused> {
        self.ensure_auth(p).await?;
        let own = self.inner.objects.key_digest();
        let gate = {
            let held = self.inner.trust.context_version(&p.owner);
            let gate = self.st().gate.get(&p.owner).copied();
            gate.filter(|(_, version)| held.is_some_and(|h| h >= *version))
                .map_or(0, |(at, _)| at)
        };
        let mut may: BTreeMap<[u8; 32], Vec<(VersionName, Arc<PolicyBody>)>> = BTreeMap::new();
        {
            let st = self.st();
            for n in st.auth.get(p).into_iter().flat_map(|a| &a.inforce) {
                if let Some(v) = st.vers.get(n)
                    && let Body::Full(b) = &v.body
                    && (v.signer.key_digest == own || v.at <= gate)
                {
                    let of = may.entry(v.signer.key_digest).or_default();
                    of.push((v.v.clone(), Arc::clone(b)));
                }
            }
        }
        let keys: Vec<[u8; 32]> = may.keys().copied().collect();
        for k in keys {
            if self.holds_checkpoint_for(&k).await {
                may.remove(&k);
            }
        }
        let mut eligible: Vec<(VersionName, Arc<PolicyBody>)> =
            may.into_values().flatten().collect();
        let heads: BTreeSet<VersionName> = self.heads_of(p).into_iter().collect();
        {
            let st = self.st();
            let up = |n: &Name| st.vers.get(n).into_iter().flat_map(|v| v.parents.clone());
            let mut below: HashSet<Name> = HashSet::new();
            let mut next: Vec<Name> = eligible.iter().flat_map(|(v, _)| up(v.name())).collect();
            while let Some(n) = next.pop() {
                if !below.contains(&n) {
                    next.extend(up(&n));
                    below.insert(n);
                }
            }
            eligible.retain(|(v, _)| heads.contains(v) || !below.contains(v.name()));
        }
        eligible.sort_by(|a, b| a.0.cmp(&b.0));
        let mut parents: Vec<VersionName> = Vec::new();
        let mut bodies: Vec<Arc<PolicyBody>> = Vec::new();
        for (h, b) in eligible {
            if parents.len() >= PARENTS {
                break;
            }
            let mut tried: Vec<&PolicyBody> = bodies.iter().map(|x| &**x).collect();
            tried.push(&b);
            // What `change` asks of its parents: one whose entry differs from another's for the
            // same removal stays beside, or no change could ever carry both.
            let u = merged(&self.st(), &tried, Vec::new());
            if restates(&u, &tried).is_ok() && keeps_removals(&u, &tried) {
                parents.push(h);
                bodies.push(b);
            }
        }
        let refs: Vec<&PolicyBody> = bodies.iter().map(|x| &**x).collect();
        let u = merged(&self.st(), &refs, Vec::new());
        Ok((parents, u))
    }

    /// A new policy `(O, oid.pid())` with `body`, signed under `claim`; refused while an
    /// in-force version of it is held (A3).
    pub async fn create(
        &self,
        claim: &Claim,
        oid: Oid,
        body: PolicyBody,
    ) -> Result<PolicyId, Refused> {
        let p = PolicyId {
            owner: self.inner.objects.writer().clone(),
            pid: oid.pid(),
        };
        self.ensure_auth(&p).await?;
        if self
            .st()
            .auth
            .get(&p)
            .is_some_and(|a| !a.inforce.is_empty())
        {
            return Err(refusal::dropped(format_args!(
                "the policy {} already has a version in force; change it instead",
                p.pid
            )));
        }
        let b = PolicyBody::decode(&body.encode(), &p)?;
        let v = self.put_pol(claim, &p, Vec::new(), &b).await?;
        self.show(&p, &[], &[v], false).await?;
        Ok(p)
    }

    /// A version of `p` with `body` over A2's parents (`merge_base`); refused locally
    /// (`RetryLater` 38) while versions of `p` are or may come in force and none may be merged,
    /// (34) when it does not carry them (D3.4), (36) when it does not encode, and (49) when the
    /// parents name different lists and its `P_ACL` does not supersede them (P1).
    ///
    /// Once this returns the version is durable, and nobody was told of it before.
    pub async fn change(
        &self,
        claim: &Claim,
        p: &PolicyId,
        body: PolicyBody,
    ) -> Result<VersionName, Refused> {
        self.change_over(claim, p, body, &[]).await
    }

    /// As [`change`](Self::change), when `body` rests on `with`: lists and key packets this
    /// device put and has not admitted yet. They become known here together with the change,
    /// once all of it is durable by one sync.
    pub async fn change_over(
        &self,
        claim: &Claim,
        p: &PolicyId,
        body: PolicyBody,
        with: &[VersionName],
    ) -> Result<VersionName, Refused> {
        // First: a body made from what `merge_base` answered then is refused for what it lacks.
        let (parents, _) = self.merge_base(p).await?;
        if parents.is_empty() && self.may_stand(p) {
            return Err(refusal::refresh_first(&p.pid));
        }
        let b = PolicyBody::decode(&body.encode(), p)?;
        if !b.checkpoints.is_empty() {
            return Err(refusal::malformed("only ratify writes P_CHECKPOINT"));
        }
        for q in &parents {
            if let Body::Full(qb) = &self.st().vers[q.name()].body {
                carries(&b, qb)?;
            }
        }
        self.lists_merge(&parents, b.acl.as_ref(), with)?;
        let v = self.put_pol(claim, p, parents, &b).await?;
        self.show(p, with, std::slice::from_ref(&v), false).await?;
        Ok(v)
    }

    /// Whether a held version of `p` is in force or may come to be: `p` is on hold, or one is
    /// not decided, or refused only for its certificate.
    fn may_stand(&self, p: &PolicyId) -> bool {
        let st = self.st();
        let Some(a) = st.auth.get(p) else {
            return false;
        };
        !a.inforce.is_empty()
            || a.hold.is_some()
            || (st.pols.get(p).into_iter().flatten())
                .filter_map(|n| st.vers.get(n))
                .any(|v| {
                    matches!(
                        v.auth,
                        Authentic::Unproven(_) | Authentic::Refused(_, Some(_))
                    ) || matches!(v.body, Body::Unread)
                })
    }

    /// P1: where `parents` name different `P_ACL`s (a missing one counting as different),
    /// `acl` must name a held list version superseding every one they name. The lists among
    /// `with` are held and not indexed yet.
    fn lists_merge(
        &self,
        parents: &[VersionName],
        acl: Option<&Name>,
        with: &[VersionName],
    ) -> Result<(), Refused> {
        let mut new: HashMap<&Name, Vec<Name>> = HashMap::new();
        for v in with.iter().filter(|v| v.keyword() == b"acl") {
            if let Some(w) = self.inner.objects.store().fetch(v.name())? {
                new.insert(v.name(), envelope(&w)?.parents);
            }
        }
        let st = self.st();
        let lists: BTreeSet<Option<&Name>> = parents
            .iter()
            .filter_map(|q| st.vers.get(q.name()))
            .map(|v| v.acl.as_ref())
            .collect();
        if lists.len() < 2 {
            return Ok(());
        }
        let Some(a) = acl.and_then(|a| VersionName::parse(a.clone()).ok()) else {
            return Err(refusal::lists_differ("the version names no list"));
        };
        let named = crate::lineage::to_reach(a.name(), &lists);
        let parents_of = |x: &Name| list_parents(&st, &a, x).or_else(|| new.get(x).cloned());
        if supersedes(a.name(), &named, parents_of) {
            Ok(())
        } else {
            Err(refusal::lists_differ(format_args!(
                "{} is not a held list version superseding every list the parents name \
                 (within {} O_PARENT steps)",
                a.name(),
                crate::lineage::SUPERSEDE_STEPS
            )))
        }
    }

    /// Sign and store one `pol` version, for [`show`](Self::show) to tell of.
    async fn put_pol(
        &self,
        claim: &Claim,
        p: &PolicyId,
        parents: Vec<VersionName>,
        b: &PolicyBody,
    ) -> Result<VersionName, Refused> {
        self.inner
            .objects
            .put(Draft {
                oid: Some(oid_of(&p.pid)?),
                kind: KIND_POL,
                parents,
                policy: None,
                claim: claim.clone(),
                value: Value::Plain(b.encode()),
                path: None,
            })
            .await
    }

    /// Index what this device stored for one change of `p`: `with`, then its `pol` versions.
    /// The first of them awaits the sync that covers all.
    async fn show(
        &self,
        p: &PolicyId,
        with: &[VersionName],
        pols: &[VersionName],
        own_ratify: bool,
    ) -> Result<(), Refused> {
        for v in with {
            self.index_stored(v.name(), false).await?;
        }
        for v in pols {
            self.index_stored(v.name(), own_ratify).await?;
        }
        let held_back = (with.iter().chain(pols)).find(|v| !self.known(v));
        if let Some(v) = held_back {
            self.inner.objects.store().barrier().await?;
            return Err(refusal::held_back(v.name()));
        }
        self.ensure_auth(p).await
    }

    /// D3.9: restate what the keys `revoking` signed before their bounds, under this
    /// device's key, as checkpoint versions of `p`; report what is not restated.
    pub async fn ratify(
        &self,
        claim: &Claim,
        p: &PolicyId,
        revoking: &[([u8; 32], RecordBound)],
    ) -> Result<Ratified, Refused> {
        self.ratify_without(claim, p, revoking, &|_| false).await
    }

    /// [`ratify`](Self::ratify), and nothing is built on what a key in doubt signed, though it
    /// isn't marked: whether one is is asked at the very versions that are restated, so that none
    /// can come after the last look. `doubtful` must ask nothing of this policy.
    pub async fn ratify_without(
        &self,
        claim: &Claim,
        p: &PolicyId,
        revoking: &[([u8; 32], RecordBound)],
        doubtful: &(dyn Fn(&Signer) -> bool + Send + Sync),
    ) -> Result<Ratified, Refused> {
        if revoking.len() > CHECKPOINTS_MAX {
            return Err(refusal::too_many_keys(format_args!(
                "{} keys",
                revoking.len()
            )));
        }
        let own = self.inner.objects.key_digest();
        let ks: BTreeSet<[u8; 32]> = revoking.iter().map(|(k, _)| *k).collect();
        if ks.contains(&own) {
            return Err(refusal::too_many_keys(
                "this device's own key is among them",
            ));
        }
        if let Some(k) = ks.iter().find(|k| !self.inner.trust.marked(k)) {
            return Err(refusal::unmarked_key(format_args!(
                "the key {} is not marked on this device",
                k[..8]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )));
        }
        self.ensure_auth(p).await?;
        // Kpre: p's versions of a key in 𝒦 recorded before its bound and its mark.
        let mut kpre: BTreeSet<Name> = BTreeSet::new();
        let mut cps = Vec::new();
        let mut record_full = Vec::new();
        for (k, bound) in revoking {
            let signer = {
                let st = self.st();
                st.vers
                    .values()
                    .find(|v| v.signer.key_digest == *k)
                    .map(|v| v.signer.clone())
            };
            let Some(signer) = signer else {
                cps.push(Checkpoint {
                    key_digest: *k,
                    bound_ms: bound.held_before_ms.unwrap_or(0),
                });
                continue;
            };
            let (cands, ms) = self.inner.trust.recorded(&signer.key, *bound)?;
            cps.push(Checkpoint {
                key_digest: *k,
                bound_ms: ms,
            });
            if self.inner.trust.record_full(&signer.key) {
                record_full.push(*k);
            }
            let st = self.st();
            for c in cands {
                let n = bare(&c.full_name);
                if st.pols.get(p).is_some_and(|s| s.contains(&n))
                    && matches!(st.vers.get(&n).map(|v| &v.body), Some(Body::Full(_)))
                {
                    kpre.insert(n);
                }
            }
        }
        cps.sort();
        // H: the heads with every version of a key in 𝒦 out of force.
        let (h, kpre_tops, outside) = {
            let st = self.st();
            let a = st.auth.get(p).cloned().unwrap_or_default();
            let inforce: BTreeSet<Name> = a
                .inforce
                .iter()
                .filter(|n| {
                    let signer = &st.vers[*n].signer;
                    !ks.contains(&signer.key_digest) && !doubtful(signer)
                })
                .cloned()
                .collect();
            let h: Vec<Name> = inforce
                .iter()
                .filter(|n| {
                    !st.children
                        .get(*n)
                        .into_iter()
                        .flatten()
                        .any(|c| inforce.contains(c))
                })
                .cloned()
                .collect();
            let tops: Vec<Name> = kpre
                .iter()
                .filter(|n| {
                    !st.children
                        .get(*n)
                        .into_iter()
                        .flatten()
                        .any(|c| kpre.contains(c))
                })
                .cloned()
                .collect();
            let outside: Vec<Name> = st
                .pols
                .get(p)
                .into_iter()
                .flatten()
                .filter(|n| ks.contains(&st.vers[*n].signer.key_digest) && !kpre.contains(*n))
                .cloned()
                .collect();
            (h, tops, outside)
        };
        let mut sources: Vec<Name> = h.clone();
        sources.sort();
        let mut kt = kpre_tops.clone();
        kt.sort();
        sources.extend(kt);
        let body_of = |n: &Name| -> Option<Arc<PolicyBody>> {
            match &self.st().vers.get(n)?.body {
                Body::Full(b) => Some(Arc::clone(b)),
                _ => None,
            }
        };
        let mut out = Ratified {
            record_full,
            ..Ratified::default()
        };
        // H's members (sorted, first in `sources`) are the unrevoked parents a checkpoint
        // must carry (D3.4); `Kpre` tops are revoked.
        let in_h = |n: &Name| sources[..h.len()].binary_search(n).is_ok();
        // The union a group would sign, checked as `judge` would check it, carrying every
        // member's removal entries byte-identical (a revoked source's too, V5).
        let plan = |g: &[Name]| -> Option<PolicyBody> {
            let bs: Vec<(bool, Arc<PolicyBody>)> = g
                .iter()
                .filter_map(|n| Some((in_h(n), body_of(n)?)))
                .collect();
            let refs: Vec<&PolicyBody> = bs.iter().map(|(_, x)| &**x).collect();
            let u = merged(&self.st(), &refs, cps.clone());
            let unrevoked: Vec<&PolicyBody> =
                bs.iter().filter(|(h, _)| *h).map(|(_, x)| &**x).collect();
            (restates(&u, &unrevoked).is_ok() && keeps_removals(&u, &refs)).then_some(u)
        };
        // Plan the whole tree before the first signature: groups of ≤ 8 sources whose union
        // fits and carries every member (conflicting entries stay apart), then pairwise
        // merges. A source no checkpoint can restate is reported, never a run cut short.
        let mut groups: Vec<Vec<Name>> = Vec::new();
        for s in &sources {
            if body_of(s).is_none() {
                continue;
            }
            let joins = |g: &Vec<Name>| {
                g.len() < PARENTS && {
                    let mut with = g.clone();
                    with.push(s.clone());
                    plan(&with).is_some()
                }
            };
            match groups.iter_mut().find(|g| joins(g)) {
                Some(g) => g.push(s.clone()),
                None => groups.push(vec![s.clone()]),
            }
        }
        // Each planned checkpoint: its parents (sources, or two planned checkpoints).
        enum Of {
            Sources(Vec<Name>),
            Merge(usize, usize),
        }
        let mut planned: Vec<(Of, PolicyBody)> = Vec::new();
        let mut unfit: Vec<Name> = Vec::new();
        for g in groups {
            match plan(&g) {
                Some(u) => planned.push((Of::Sources(g), u)),
                None => unfit.extend(g),
            }
        }
        let mut tops: Vec<usize> = (0..planned.len()).collect();
        loop {
            let mut merge = None;
            'pairs: for a in 0..tops.len() {
                for b in a + 1..tops.len() {
                    let (x, y) = (&planned[tops[a]].1, &planned[tops[b]].1);
                    let u = merged(&self.st(), &[x, y], cps.clone());
                    if restates(&u, &[x, y]).is_ok() {
                        merge = Some((a, b, u));
                        break 'pairs;
                    }
                }
            }
            let Some((a, b, u)) = merge else { break };
            let (i, j) = (tops[a], tops[b]);
            tops.remove(b);
            tops.remove(a);
            planned.push((Of::Merge(i, j), u));
            tops.push(planned.len() - 1);
        }
        let mut names: Vec<VersionName> = Vec::with_capacity(planned.len());
        for (of, u) in &planned {
            let parents = match of {
                Of::Sources(g) => g
                    .iter()
                    .filter_map(|n| VersionName::parse(n.clone()).ok())
                    .collect(),
                Of::Merge(i, j) => vec![names[*i].clone(), names[*j].clone()],
            };
            names.push(self.put_pol(claim, p, parents, u).await?);
        }
        self.show(p, &[], &names, true).await?;
        out.checkpoints = tops.iter().map(|&i| names[i].clone()).collect();
        out.checkpoints.sort();
        // Not adopted: what a key in 𝒦 signed outside Kpre, a source no checkpoint can
        // restate, and source disagreements.
        let all: Vec<&PolicyBody> = tops.iter().map(|&i| &planned[i].1).collect();
        let carried = merged(&self.st(), &all, Vec::new());
        for n in outside.iter().chain(&unfit) {
            out.not_adopted.push(NotAdopted {
                version: n.clone(),
                content: body_of(n).map(|b| beyond(&b, &carried)),
            });
        }
        let first = sources.first().and_then(&body_of);
        for s in sources.iter().skip(1) {
            if let (Some(f), Some(b)) = (&first, body_of(s))
                && (b.scope != f.scope || b.acl != f.acl)
            {
                out.not_adopted.push(NotAdopted {
                    version: s.clone(),
                    content: Some(beyond(&b, f)),
                });
            }
        }
        // The root report: a durable flag on every held version with an ancestor signed by
        // a key in 𝒦 outside Kpre (one pass over the edges), and `tainted` for H.
        let run = Run {
            p: p.clone(),
            keys: ks.clone(),
            kpre: kpre.iter().cloned().collect(),
        };
        let id =
            Name::root().append_component(NameComponent::generic(Bytes::copy_from_slice(&sha(&[
                &p.owner.encode_to_tlv(),
                &p.pid.encode_to_tlv(),
                &ks.iter().flatten().copied().collect::<Vec<u8>>(),
            ]))));
        {
            let mut w = W::new();
            for k in &run.keys {
                w = w.bytes(1, k);
            }
            for n in &run.kpre {
                w = w.name(2, n);
            }
            w = w.name(3, &p.owner).name(4, &p.pid);
            self.inner.records.insert(key("run", Some(&id)), w.finish());
            self.st().runs.push(run);
        }
        let names: Vec<Name> = self
            .st()
            .pols
            .get(p)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        for n in &names {
            self.flag_new(n);
        }
        for t in &h {
            let has = self
                .st()
                .flags
                .get(t)
                .is_some_and(|f| f.iter().any(|k| ks.contains(k)));
            if has && let Some(carries) = self.carries_beyond(t) {
                out.tainted.push(Tainted {
                    policy: p.clone(),
                    version: t.clone(),
                    carries,
                });
            }
        }
        // The run is done for p: durable, then the root converts what it kept for it (A4).
        let mut w = W::new();
        for k in &ks {
            w = w.bytes(1, k);
        }
        self.inner.records.insert(
            key("done", Some(&id)),
            w.name(2, &p.owner).name(3, &p.pid).finish(),
        );
        let owned: Vec<PolicyId> = {
            let mut st = self.st();
            for k in &ks {
                st.done.entry(*k).or_default().insert(p.clone());
            }
            st.pols
                .keys()
                .filter(|q| q.owner == p.owner)
                .cloned()
                .collect()
        };
        for q in &owned {
            self.recompute(q, true);
        }
        Ok(out)
    }

    /// RK4 is done for the run keys `keys` (ndn-access's `reissue` re-signed their key
    /// packets): durable, then the root converts the `acl` and `key` bodies it kept for RK4
    /// to tombstones (A4).
    pub fn reissued(&self, keys: &[[u8; 32]]) -> Result<(), Refused> {
        for k in keys {
            let id =
                Name::root().append_component(NameComponent::generic(Bytes::copy_from_slice(k)));
            self.inner
                .records
                .insert(key("rsd", Some(&id)), Bytes::copy_from_slice(k));
        }
        let all: Vec<PolicyId> = {
            let mut st = self.st();
            st.reissued.extend(keys.iter().copied());
            st.pols.keys().cloned().collect()
        };
        for q in &all {
            self.recompute(q, true);
        }
        Ok(())
    }

    /// Root device: flag `n` from its held parents (a parent signed by a checkpointed key
    /// outside that run's `Kpre`, or flagged), push the flags to its held descendants, and
    /// report every in-force flagged version once (A2).
    pub(crate) fn flag_new(&self, n: &Name) {
        let mut queue = vec![n.clone()];
        let mut ops = Vec::new();
        let mut report = Vec::new();
        {
            let mut st = self.st();
            if st.runs.is_empty() {
                return;
            }
            while let Some(x) = queue.pop() {
                let Some(v) = st.vers.get(&x) else { continue };
                let mut f: BTreeSet<[u8; 32]> = st.flags.get(&x).cloned().unwrap_or_default();
                let before = f.len();
                for q in &v.parents {
                    let Some(qv) = st.vers.get(q) else { continue };
                    f.extend(st.flags.get(q).into_iter().flatten().copied());
                    if st.runs.iter().any(|r| r.left_out(qv)) {
                        f.insert(qv.signer.key_digest);
                    }
                }
                if f.len() != before || (x == *n && !f.is_empty()) {
                    ops.push(StoreOp::Insert(
                        key("flag", Some(&x)),
                        Bytes::from(f.iter().flatten().copied().collect::<Vec<u8>>()),
                    ));
                    st.flags.insert(x.clone(), f);
                    report.push(x.clone());
                    queue.extend(st.children.get(&x).into_iter().flatten().cloned());
                }
            }
        }
        self.put_record(ops);
        for x in report {
            let p = {
                let st = self.st();
                st.vers.get(&x).and_then(Ver::policy_id)
            };
            let Some(p) = p else { continue };
            let inforce = self
                .st()
                .auth
                .get(&p)
                .is_some_and(|a| a.inforce.contains(&x) || a.dirty.contains(&x));
            if inforce && !self.st().tainted.contains_key(&x) {
                let mut st = self.st();
                st.tainted.insert(x.clone(), p.clone());
                Self::alert(
                    &mut st,
                    PolicyAlert::Tainted {
                        policy: p.clone(),
                        version: x.clone(),
                    },
                );
                drop(st);
                self.inner.records.insert(
                    key("tainted", Some(&x)),
                    W::new().name(1, &p.owner).name(2, &p.pid).finish(),
                );
            }
        }
    }

    /// What flagged `v` carries that its unflagged held parents do not.
    fn carries_beyond(&self, v: &Name) -> Option<PolicyBody> {
        let st = self.st();
        let ver = st.vers.get(v)?;
        let Body::Full(b) = &ver.body else {
            return None;
        };
        let clean: Vec<Arc<PolicyBody>> = ver
            .parents
            .iter()
            .filter(|q| st.flags.get(*q).is_none_or(|f| f.is_empty()))
            .filter_map(|q| st.vers.get(q))
            .filter(|q| !st.runs.iter().any(|r| r.left_out(q)))
            .filter_map(|q| match &q.body {
                Body::Full(b) => Some(Arc::clone(b)),
                _ => None,
            })
            .collect();
        let refs: Vec<&PolicyBody> = clean.iter().map(|x| &**x).collect();
        let base = merged(&st, &refs, Vec::new());
        Some(beyond(b, &base))
    }
}

/// The Name an `ndn_object::Admitted` speaks of.
fn stored_name(a: &ndn_object::Admitted) -> &Name {
    match a {
        ndn_object::Admitted::New(v)
        | ndn_object::Admitted::Same(v)
        | ndn_object::Admitted::Equivocation(v) => v.name(),
    }
}

/// Count `name`'s tombstone (of `kind`) against (`owner`, `k`, `kind`): the durable record
/// of the count (the kind is the indexed version's own).
pub(crate) fn count_tomb(
    st: &mut State,
    name: &Name,
    owner: &Name,
    k: [u8; 32],
    kind: u64,
) -> StoreOp {
    let tk = (owner.clone(), k, kind);
    if st.counted.insert(name.clone(), tk.clone()).is_none() {
        *st.tombs.entry(tk).or_default() += 1;
    }
    StoreOp::Insert(
        key("tomb", Some(name)),
        W::new().name(1, owner).bytes(2, &k).finish(),
    )
}

/// Uncount `name`'s tombstone, if it was counted: the record to remove.
pub(crate) fn uncount_tomb(st: &mut State, name: &Name) -> Option<StoreOp> {
    let k = st.counted.remove(name)?;
    if let Some(c) = st.tombs.get_mut(&k) {
        *c = c.saturating_sub(1);
    }
    Some(StoreOp::Remove(key("tomb", Some(name))))
}

/// Take `name` out of the verified set and its (owner, key, kind) queue: the record to
/// remove.
pub(crate) fn unverify(st: &mut State, name: &Name) -> Option<StoreOp> {
    let v = st.verified.remove(name)?;
    if let Some(q) = st.vset.get_mut(&(v.owner, v.signer.key_digest, v.kind)) {
        q.retain(|x| x != name);
    }
    Some(StoreOp::Remove(key("vset", Some(name))))
}

fn is_tomb(st: &State, name: &Name) -> bool {
    (st.vers.get(name)).is_some_and(|v| matches!(v.body, Body::Tomb))
}

/// Count a data version into (or out of) those written by the rules it names.
fn written_key(st: &mut State, v: &Ver, add: bool) {
    let Some(rules) = v.policy.as_ref().filter(|_| v.kind >= KIND_DATA_MIN) else {
        return;
    };
    if add {
        *st.written_by.entry(rules.clone()).or_default() += 1;
    } else if let Some(n) = st.written_by.get_mut(rules) {
        *n -= 1;
        if *n == 0 {
            st.written_by.remove(rules);
        }
    }
}

/// Add `v` to the in-memory index; a verified Name it was is taken out of the set (the
/// record to remove is returned).
pub(crate) fn index(st: &mut State, v: Ver) -> Option<StoreOp> {
    let name = v.v.name().clone();
    if v.kind != KIND_POL {
        if let Some(p) = v.policy_id() {
            st.members.entry(p).or_default().insert(name.clone());
        }
        st.by_key
            .entry(v.signer.key_digest)
            .or_default()
            .insert(name.clone());
    } else if let Some(p) = v.policy_id() {
        st.pols.entry(p).or_default().insert(name.clone());
        for q in &v.parents {
            st.children
                .entry(q.clone())
                .or_default()
                .insert(name.clone());
        }
    }
    if v.kind >= KIND_DATA_MIN {
        st.oids.entry(v.v.pid()).or_default().insert(name.clone());
    }
    if let Some(w) = &v.wprev {
        st.wprev_of
            .entry(w.clone())
            .or_default()
            .insert(name.clone());
    }
    let at = st
        .streams
        .entry(v.stream.clone())
        .or_default()
        .entry(v.wseq)
        .or_default();
    // §4.6 (M4): another version at this (stream, `WSEQ`) is equivocation; both stay held
    // as evidence. Re-indexing a held version (another copy, a body change) is not.
    let other = at.iter().find(|x| **x != name).cloned();
    if at.insert(name.clone())
        && let Some(old) = other
    {
        Policy::alert(
            st,
            PolicyAlert::Equivocation {
                stream: v.stream.clone(),
                wseq: v.wseq,
                names: [old, name.clone()],
            },
        );
    }
    *st.stream_gen.entry(v.stream.clone()).or_default() += 1;
    let unverified = unverify(st, &name);
    if let Some(old) = st.vers.remove(&name) {
        pol_key(st, &old, false);
        list_key(st, &old, false);
        piece_key(st, &old, false);
        written_key(st, &old, false);
    }
    pol_key(st, &v, true);
    list_key(st, &v, true);
    piece_key(st, &v, true);
    written_key(st, &v, true);
    crate::said_again::moved(st, &v);
    st.vers.insert(name, v);
    unverified
}

/// The list version a key packet names by `<A vd>`: `/<O>/32=acl/<lid>/162=<A vd>`.
fn packet_list(v: &VersionName) -> Option<Name> {
    let vd = v.readable().first().filter(|c| c.value.len() == 32)?;
    Some(
        v.writer()
            .append_component(NameComponent::keyword(Bytes::from_static(b"acl")))
            .append_component(NameComponent::generic(Bytes::copy_from_slice(&v.root().0)))
            .append_component(NameComponent::new(
                tlv_type::VERSION_DIGEST,
                vd.value.clone(),
            )),
    )
}

/// The parents of the held list version `x` of `a`'s list; `None` for anything else.
fn list_parents(st: &State, a: &VersionName, x: &Name) -> Option<Vec<Name>> {
    let v = st.vers.get(x)?;
    (v.kind == KIND_ACL
        && !matches!(v.body, Body::Tomb)
        && v.v.writer() == a.writer()
        && v.v.root() == a.root())
    .then(|| v.parents.clone())
}

/// The union of `bodies` with the list among theirs that supersedes the others, since the older
/// ones may list a reader dropped since; the first one named when none does.
pub(crate) fn merged(
    st: &State,
    bodies: &[&PolicyBody],
    checkpoints: Vec<Checkpoint>,
) -> PolicyBody {
    let named: BTreeSet<Name> = bodies.iter().filter_map(|b| b.acl.clone()).collect();
    let newest = named.iter().find(|a| {
        let others = named.iter().filter(|x| x != a).cloned().collect();
        VersionName::parse((*a).clone())
            .is_ok_and(|v| supersedes(a, &others, |x| list_parents(st, &v, x)))
    });
    let acl = (newest.cloned()).or_else(|| bodies.iter().find_map(|b| b.acl.clone()));
    union(bodies, acl, checkpoints)
}

/// The persons an entry of `bodies` names that its own body does not lift.
fn removed_in(bodies: &[(VersionName, Arc<PolicyBody>)]) -> BTreeSet<Name> {
    (bodies.iter())
        .flat_map(|(_, b)| b.removes.iter().filter(|e| !b.lifts(e)))
        .map(|e| e.person.clone())
        .collect()
}

/// The held `pol`, `acl` and `key` versions of `p` (what A4 reduces), tombstones included.
fn a4_names<'a>(st: &'a State, p: &PolicyId) -> impl Iterator<Item = &'a Name> {
    st.pols.get(p).into_iter().flatten().chain(
        st.lists
            .get(p)
            .into_iter()
            .flat_map(|m| m.values().flat_map(|x| x.names.iter())),
    )
}

/// Count an `acl` or `key` version into (or out of) its policy's per-key index, and a key
/// packet into (or out of) the references of the list version it names (A4).
fn list_key(st: &mut State, v: &Ver, add: bool) {
    if v.kind != KIND_ACL && v.kind != KIND_KEY {
        return;
    }
    let Some(p) = v.policy_id() else {
        return;
    };
    let name = v.v.name();
    let k = v.signer.key_digest;
    let a = (v.kind == KIND_KEY).then(|| packet_list(&v.v)).flatten();
    if add {
        st.lists
            .entry(p)
            .or_default()
            .entry(k)
            .or_insert_with(|| PolKey {
                signer: v.signer.clone(),
                names: BTreeSet::new(),
                full: 0,
            })
            .names
            .insert(name.clone());
        if let Some(a) = a {
            st.packets.entry(a).or_default().insert(name.clone());
        }
        return;
    }
    if let Some(keys) = st.lists.get_mut(&p) {
        if let Some(m) = keys.get_mut(&k) {
            m.names.remove(name);
            if m.names.is_empty() {
                keys.remove(&k);
            }
        }
        if keys.is_empty() {
            st.lists.remove(&p);
        }
    }
    if let Some(a) = a
        && let Some(s) = st.packets.get_mut(&a)
    {
        s.remove(name);
        if s.is_empty() {
            st.packets.remove(&a);
        }
    }
}

/// Count `v`, whose value is in pieces, into (or out of) those of its policy at their base.
fn piece_key(st: &mut State, v: &Ver, add: bool) {
    let (Some(digest), Some(p)) = (&v.payload, v.policy_id()) else {
        return;
    };
    let at = (p, pieces_base(&v.v.object_prefix(), digest));
    if add {
        *st.pieces.entry(at).or_default() += 1;
    } else if let Some(n) = st.pieces.get_mut(&at) {
        *n -= 1;
        if *n == 0 {
            st.pieces.remove(&at);
        }
    }
}

/// The base of the piece name `n` (`…/seg=<i>` or `…/32=manifest/seg=<k>`), as
/// [`pieces_base`] makes it, if it is one.
fn base_of_piece(n: &Name) -> Option<Name> {
    let (last, c) = n.components().split_last()?;
    let node = |c: &NameComponent| c.typ == tlv_type::KEYWORD && c.value.as_ref() == b"manifest";
    let c = match c.split_last() {
        Some((x, base)) if node(x) => base,
        _ => c,
    };
    (last.typ == tlv_type::SEGMENT).then(|| Name::from_components(c.iter().cloned()))
}

/// Count `v` into (or out of) its policy's signers and, a `pol` version, per-key index.
fn pol_key(st: &mut State, v: &Ver, add: bool) {
    if let Some(p) = v.policy_id() {
        let of = st.signers.entry(p.clone()).or_default();
        let (_, n) = (of.entry(v.signer.key.clone())).or_insert_with(|| (v.signer.clone(), 0));
        *n = if add { *n + 1 } else { n.saturating_sub(1) };
        if *n == 0 {
            of.remove(&v.signer.key);
            if of.is_empty() {
                st.signers.remove(&p);
            }
        }
    }
    if v.kind != KIND_POL {
        return;
    }
    let p = PolicyId::of(&v.v);
    let body = usize::from(matches!(v.body, Body::Full(_) | Body::Unread));
    let name = v.v.name();
    let k = v.signer.key_digest;
    if add {
        let m = st
            .pol_keys
            .entry(p)
            .or_default()
            .entry(k)
            .or_insert_with(|| PolKey {
                signer: v.signer.clone(),
                names: BTreeSet::new(),
                full: 0,
            });
        if m.names.insert(name.clone()) {
            m.full += body;
        }
        return;
    }
    let Some(keys) = st.pol_keys.get_mut(&p) else {
        return;
    };
    if let Some(m) = keys.get_mut(&k)
        && m.names.remove(name)
    {
        m.full -= body;
        if m.names.is_empty() {
            keys.remove(&k);
        }
    }
    if keys.is_empty() {
        st.pol_keys.remove(&p);
    }
}

/// Replace the body of the held version `name`, keeping the per-key counts.
fn set_body(st: &mut State, name: &Name, body: Body) {
    let Some(mut v) = st.vers.remove(name) else {
        return;
    };
    pol_key(st, &v, false);
    v.body = body;
    pol_key(st, &v, true);
    st.vers.insert(name.clone(), v);
}

/// The `pol` envelopes of `p` with a body signed by keys unrevoked when last computed (A4).
fn full_unrevoked(st: &State, p: &PolicyId) -> usize {
    let revoked = st.auth.get(p).map(|a| &a.revoked);
    st.pol_keys
        .get(p)
        .into_iter()
        .flatten()
        .filter(|(k, _)| revoked.and_then(|r| r.get(*k)).is_none_or(Option::is_none))
        .map(|(_, m)| m.full)
        .sum()
}

/// `name` is one of `p`'s and `k`'s versions no more.
fn disown(st: &mut State, name: &Name, p: Option<&PolicyId>, k: &[u8; 32]) {
    if let Some(p) = p
        && let Some(s) = st.members.get_mut(p)
    {
        s.remove(name);
        if s.is_empty() {
            st.members.remove(p);
        }
    }
    if let Some(s) = st.by_key.get_mut(k) {
        s.remove(name);
        if s.is_empty() {
            st.by_key.remove(k);
            st.keys.remove(k);
        }
    }
}

/// The stored version `name` is not looked at again.
fn drop_unindexed(st: &mut State, name: &Name) {
    if let Some(u) = st.unindexed.remove(name) {
        disown(st, name, u.policy.as_ref(), &u.key);
        st.waits.clear(&Waiter::Version(name.clone()));
        st.due.remove(name);
    }
}

/// A copy's implicit digest and signed-region digest.
fn copy_of(wire: &Bytes, name: &Name) -> Result<([u8; 32], [u8; 32]), Refused> {
    let data =
        Data::decode(wire.clone()).map_err(|_| refusal::bad_signature(name, "not a Data"))?;
    Ok((data.implicit_digest(), signed_region_digest(&data)))
}

/// What the `pol` version `n` of `p`, standing as `r`, waits for.
fn await_pol(st: &mut State, p: &PolicyId, n: &Name, r: &Result<(), Unmet>) {
    let who = Waiter::Version(n.clone());
    st.waits.clear(&who);
    let Some(v) = st.vers.get(n) else { return };
    let needs: Vec<(Need, Name)> = match r {
        Err(Unmet::Unproven(want)) => {
            let why = if matches!(v.auth, Authentic::Unproven(_)) && !want.contains(n) {
                Need::Signer
            } else {
                Need::Policy
            };
            want.iter().map(|w| (why, w.clone())).collect()
        }
        Err(Unmet::Refused(_)) => match &v.auth {
            Authentic::Refused(_, Some(cert)) => vec![(Need::Signer, cert.clone())],
            _ => Vec::new(),
        },
        Ok(()) => (v.wprev.iter())
            .filter(|w| !st.vers.contains_key(*w))
            .map(|w| {
                let own = VersionName::parse(w.clone()).is_ok_and(|x| x.writer() == p.owner);
                let why = if own { Need::Before } else { Need::Quiet };
                (why, w.clone())
            })
            .collect(),
    };
    for (why, name) in needs {
        st.waits.add(who.clone(), p, &p.owner, why, name);
    }
}

/// Remove `name` from the in-memory index.
pub(crate) fn unindex(st: &mut State, name: &Name) {
    let Some(v) = st.vers.remove(name) else {
        return;
    };
    crate::heads::forget(st, &v);
    changes::gone(st, &v);
    crate::said_again::moved(st, &v);
    st.cache.remove(name);
    disown(st, name, v.policy_id().as_ref(), &v.signer.key_digest);
    if let Some(s) = st.oids.get_mut(&v.v.pid()) {
        s.remove(name);
    }
    *st.stream_gen.entry(v.stream.clone()).or_default() += 1;
    if let Some(p) = v.policy_id().filter(|_| v.kind == KIND_POL)
        && let Some(s) = st.pols.get_mut(&p)
    {
        s.remove(name);
        st.unnamed.extend(v.parents.iter().cloned());
    }
    pol_key(st, &v, false);
    list_key(st, &v, false);
    piece_key(st, &v, false);
    written_key(st, &v, false);
    for q in &v.parents {
        if let Some(c) = st.children.get_mut(q) {
            c.remove(name);
        }
    }
    if let Some(w) = &v.wprev
        && let Some(c) = st.wprev_of.get_mut(w)
    {
        c.remove(name);
    }
    if let Some(s) = st.streams.get_mut(&v.stream)
        && let Some(at) = s.get_mut(&v.wseq)
    {
        at.remove(name);
    }
}

/// Steps 1–3, 5 and 6 (`WPREV`, key revocation) of a held `pol` version.
fn basic(st: &State, revoked: &HashMap<[u8; 32], Option<Refused>>, v: &Ver) -> Result<(), Unmet> {
    match &v.auth {
        Authentic::Passed => {}
        Authentic::Named => return Err(refusal::revoked(&v.signer.key).into()),
        Authentic::Refused(e, _) => return Err(e.clone().into()),
        Authentic::Unproven(want) => return Err(Unmet::Unproven(want.clone())),
    }
    if let Some(wp) = &v.wprev
        && let Some(t) = st.vers.get(wp)
        && (t.stream != v.stream || t.wseq >= v.wseq)
    {
        return Err(refusal::bad_chain(v.v.name()).into());
    }
    if let Some(Some(e)) = revoked.get(&v.signer.key_digest) {
        let e = if e.reason.next() == ndn_refusal::NextStep::FixLocal {
            e.clone()
        } else {
            refusal::revoked(v.v.name())
        };
        return Err(e.into());
    }
    if matches!(v.body, Body::Tomb) {
        return Err(refusal::revoked(v.v.name()).into());
    }
    Ok(())
}

/// Step 7 of a held `pol` version: `basic`, then D3.4 against its held parents that pass
/// `basic` (one level).
fn st7(st: &State, revoked: &HashMap<[u8; 32], Option<Refused>>, n: &Name) -> Result<(), Unmet> {
    let Some(v) = st.vers.get(n) else {
        return Err(Unmet::Unproven(vec![n.clone()]));
    };
    basic(st, revoked, v)?;
    let Body::Full(b) = &v.body else {
        // Its value is in pieces not held here: once they are, it is admitted again.
        return Err(Unmet::Unproven(vec![n.clone()]));
    };
    for q in &v.parents {
        if let Some(qv) = st.vers.get(q)
            && basic(st, revoked, qv).is_ok()
            && let Body::Full(qb) = &qv.body
        {
            carries(b, qb)?;
        }
    }
    Ok(())
}
