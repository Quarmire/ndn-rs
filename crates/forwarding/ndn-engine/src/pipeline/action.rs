use smallvec::SmallVec;

use ndn_transport::FaceId;

// Defined in ndn-transport so ndn-strategy can use them without depending
// on ndn-engine (which would be circular).
pub use ndn_transport::{ForwardingAction, NackReason};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    MalformedPacket,
    UnknownFace,
    LoopDetected,
    Suppressed,
    RateLimited,
    HopLimitExceeded,
    ScopeViolation,
    /// Awaiting more fragments; not an error.
    FragmentCollect,
    ValidationFailed,
    /// Parked while the signing certificate is fetched; not a failure. The
    /// Data is re-validated once the certificate arrives, or dropped with
    /// [`ValidationTimeout`](Self::ValidationTimeout).
    ValidationPending,
    ValidationTimeout,
    /// `SubscriptionRequest` sub-TLV present but out of range
    /// (wrong version, zero count/lifetime, or lifetime above max).
    InvalidPersistentRequest,
    /// A private answer (answer token + `PrivateAnswer` marker) names no
    /// pending Interest: its entry, or the in-record with its nonce, is gone
    /// (expired, satisfied, or retransmitted with a new nonce). Not
    /// unsolicited Data: never cached.
    AnswerTokenStale,
    /// A private answer names a PIT entry no Interest of which went out of
    /// the face it came from: a producer must echo only the token of an
    /// Interest it received.
    AnswerTokenNotIssued,
    /// A private answer names a PIT entry its Data name cannot satisfy.
    AnswerTokenNameMismatch,
    Other,
}

/// `Continue` returns the context to the runner; every other variant
/// consumes it so use-after-hand-off is a compile error.
pub enum Action {
    Continue(super::context::PacketContext),
    Send(super::context::PacketContext, SmallVec<[FaceId; 4]>),
    Satisfy(super::context::PacketContext),
    Drop(DropReason),
    Nack(super::context::PacketContext, NackReason),
    /// The validation stage refused this Data with a final verdict: its
    /// local downstreams are told why (a refusal Nack), the others get
    /// nothing. Never cached, never forwarded.
    Refuse(super::context::PacketContext, ndn_packet::Refusal),
}
