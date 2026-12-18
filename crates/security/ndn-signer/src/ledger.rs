//! The writer ledger's interface (`docs/specs/signer.md`, StreamLedger): streams, claims on
//! them, reservations of positions, and the stage-7 ticket's input. No I/O here; the
//! in-process ledger is `ndn-object`'s `LocalLedger`.

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::Refused;

use crate::BoxFuture;

/// One writer stream: (SHA-256 of the signing public key, `pid`, lane). `pid` is the policy's
/// object id, `ObjectRoot` ‖ readable components, with no writer and no `VersionDigest`.
/// Ordered by key digest, then `pid`, then lane.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamKey {
    pub key_digest: [u8; 32],
    pub pid: Name,
    pub lane: u16,
}

/// A live hold of one stream by one instance, at one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub stream: StreamKey,
    pub epoch: u64,
    pub instance: [u8; 16],
}

/// Positions `first..first + n` of a claim's stream, never issued again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub claim: Claim,
    pub first: u64,
    pub n: u8,
    /// The stream's last signed Name when `reserve` returned: a hint the writer re-checks.
    pub wprev: Option<Name>,
    pub not_after_ms: u64,
}

/// One signed version of a claim's stream, for [`StreamLedger::signed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub wseq: u64,
    pub name: Name,
    pub wire: Bytes,
}

/// The ledger of writer streams, as offered to writers (local or remote).
pub trait StreamLedger: Send + Sync {
    /// The caller's live claim on (key, `pid`), or the lowest free lane at a new epoch.
    fn claim<'a>(
        &'a self,
        key_digest: [u8; 32],
        pid: &'a Name,
        instance: [u8; 16],
    ) -> BoxFuture<'a, Result<Claim, Refused>>;

    /// `n` (1 to 64) positions of the claim's stream, durable before it returns.
    fn reserve<'a>(&'a self, c: &'a Claim, n: u8) -> BoxFuture<'a, Result<Reservation, Refused>>;

    /// Records the signed versions of the claim's stream, in one `apply`, before they are
    /// stored.
    fn signed<'a>(&'a self, c: &'a Claim, batch: Vec<Signed>)
    -> BoxFuture<'a, Result<(), Refused>>;

    /// Frees the claim's lane.
    fn release<'a>(&'a self, c: &'a Claim) -> BoxFuture<'a, Result<(), Refused>>;
}

/// The input of a reservation's stage-7 ticket, `HMAC-SHA256(k, ticket_input)[..16]`:
/// `"ndn-signer/ticket/1"` ‖ key digest ‖ `pid` Name TLV ‖ lane u16 ‖ epoch u64 ‖ first u64
/// ‖ n u8 ‖ instance ‖ `not_after_ms` u64, integers big-endian. It binds no `WPREV`.
pub fn ticket_input(r: &Reservation) -> Vec<u8> {
    let s = &r.claim.stream;
    let pid = s.pid.encode_to_tlv();
    let mut out = Vec::with_capacity(19 + 32 + pid.len() + 2 + 8 + 8 + 1 + 16 + 8);
    out.extend_from_slice(b"ndn-signer/ticket/1");
    out.extend_from_slice(&s.key_digest);
    out.extend_from_slice(&pid);
    out.extend_from_slice(&s.lane.to_be_bytes());
    out.extend_from_slice(&r.claim.epoch.to_be_bytes());
    out.extend_from_slice(&r.first.to_be_bytes());
    out.push(r.n);
    out.extend_from_slice(&r.claim.instance);
    out.extend_from_slice(&r.not_after_ms.to_be_bytes());
    out
}
