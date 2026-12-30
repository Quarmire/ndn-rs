//! Identity lifecycle on top of `ndn-security::KeyChain`: creation,
//! NDNCERT enrollment, persistent storage, background renewal.
//!
//! ```rust,no_run
//! use ndn_identity::Identity;
//! # async fn example() -> Result<(), ndn_identity::IdentityError> {
//! let identity = Identity::ephemeral("/com/example/alice")?;
//! let signer = identity.signer()?;
//! # Ok(()) }
//! ```

pub mod adopt;
pub mod approval;
pub mod ca;
pub mod context_sync;
pub mod delegation;
pub mod device;
pub mod email;
mod engine_exchange;
pub mod enroll;
pub mod error;
pub mod facade;
pub mod identity_ref;
pub mod invite;
pub mod recovery_bundle;
pub mod renewal;
pub mod revocation;
pub mod signed_delegation;
pub mod transition;

pub use adopt::{
    adopt_anchor_link_via_engine, adopt_scoped_via_engine, confirm_lineage_via_engine,
    last_of_these_roots, read_line_over_link, refresh_context_over_link,
    refresh_context_via_engine,
};
pub use approval::{
    ask_again_via_engine, fetch_pending_via_engine, poll_approval_via_engine,
    poll_via_engine_budget, push_decision_via_engine, request_status_via_engine,
};
pub use ca::{NdncertCa, NdncertCaBuilder};
pub use delegation::{Delegation, DelegationError};
pub use device::{DeviceConfig, FactoryCredential, RenewalPolicy};
pub use email::LoggingEmailSender;
pub use engine_exchange::Asking;
pub use enroll::{ChallengeParams, NdncertClient};
pub use error::IdentityError;
pub use facade::Identity;
pub use identity_ref::{CapabilitySet, IdentityLifetime, IdentityRef};
pub use invite::{enroll_via_engine_budget, enroll_with_invite_via_engine};
pub use renewal::{
    RenewBefore, backoff_delay, certified_again_over_link, renew_via_engine,
    renew_via_engine_budget,
};
// The Custodian trait + KeyId live in `ndn_security::custodian` (wasm-safe).
// Re-exported so `ndn_identity::Custodian` / `KeyId` paths resolve.
pub use ndn_security::custodian::{
    BrowserExtensionCustodian, Custodian, CustodianError, CustodianRef, CustodianRegistry,
    InPageCustodian, KeyId, RemoteCustodian, UnlockContext, UnwrappedKey, WrappedKey,
};
pub use revocation::{RevocationError, RevocationRecord};
pub use signed_delegation::{DelegatedSigner, SignedDelegation};
pub use transition::{
    AuthorityOutcome, CertRotation, ChainError, DidDocumentRotation, KeyRecovery, KeyState,
    RecoveryProof, RecoverySignature, TransitionAuthority, TransitionProof, TransitionVerifier,
    resolve_chain,
};
