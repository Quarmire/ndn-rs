//! Enrolling a device key with an `ndn-trust://invite` link through an
//! engine — the one call both the `ndn-fwd` daemon (`security/enroll`) and an
//! app's embedded engine (ndn-mobile) make.
//!
//! The protocol logic is [`ndn_cert::enroll_with_invite`]; this binds it to
//! an engine: Interests go out on a short-lived in-process consumer face (so
//! the engine's FIB forwards them toward the CA), and the engine's own
//! data-path validator is told to expect the trust context while it is
//! adopted.

use std::sync::Arc;

use ndn_app::ForwarderEngine;
use ndn_cert::{InviteEnrollFailure, InviteEnrollment, InviteLink};
use ndn_security::{Keyring, Signer};

use crate::engine_exchange::{Asking, EngineExchange};

/// The longest [`enroll_with_invite_via_engine`] can take: every exchange it
/// may make ([`ndn_cert::INVITE_ENROLL_MAX_EXCHANGES`]) timing out at the
/// engine consumer's per-Interest timeout, and the time it goes on asking.
pub fn enroll_via_engine_budget() -> std::time::Duration {
    ndn_app::DEFAULT_TIMEOUT * ndn_cert::INVITE_ENROLL_MAX_EXCHANGES
        + crate::engine_exchange::ASKING_FOR
}

/// Enroll `device_key` with the CA `invite` names, through `engine`: adopt
/// the invite's trust context into `keyring` if it is not held, run NDNCERT
/// with the invite's token, fetch and check the issued certificate (its
/// chain is checked against `keyring`). The CA's policy decides the
/// certificate's lifetime. Storing the key's certificate, persisting an
/// adopted context and selecting the identity are the caller's. Where nothing
/// leads to the CA or it doesn't answer, it is asked again as long as `asking`
/// lasts before that is the outcome. See [`ndn_cert::enroll_with_invite`].
pub async fn enroll_with_invite_via_engine(
    engine: &ForwarderEngine,
    keyring: &Arc<Keyring>,
    invite: &InviteLink,
    device_key: Arc<dyn Signer>,
    enc_delivery: Option<bytes::Bytes>,
    asking: &Asking,
) -> Result<InviteEnrollment, InviteEnrollFailure> {
    let validator = engine.validator();
    let mut exchange = EngineExchange::asking(engine, asking);
    ndn_cert::enroll_with_invite(
        keyring,
        validator.as_deref(),
        &mut exchange,
        invite,
        device_key,
        enc_delivery,
    )
    .await
}
