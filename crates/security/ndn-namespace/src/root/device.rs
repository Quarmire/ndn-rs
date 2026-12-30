//! The running device that uses the PIB a root operation works on, and
//! handing it the versions signed here.
//!
//! The host reaches it ([`RunningDevice`]: `ndn-fwd` over the daemon's
//! management socket); the rules are here: the device must use the same PIB
//! ([`ensure_same_pib`]) — a version made from the context stored there,
//! handed to a device of another PIB holding the same namespace, would be
//! adopted there while this PIB stays behind, and the next version made here
//! would be a second, different one with the same number; with no device
//! running the version is kept for its next start; the retry and undo rules
//! of [`crate::admin::hand_over`].

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use ndn_cert::ContextBump;
use ndn_cert::report::{ContextRefreshInfo, code};
use ndn_packet::{Data, Name};
use ndn_security::Certificate;
use ndn_security::stood::Listing;
use ndn_trust_envelope::TrustEnvelope;

use super::RootError;
use super::collections::{KeptOfKey, LostKey, OtherDevice};
use super::stood::StoodAsk;
use crate::admin::{ContextUpdateSink, HandedOver, NotTaken, SinkError};
use crate::host::PibContextStore;

/// What reaching the running device found.
pub enum Reach {
    /// A device runs: one exchange session with it.
    Running(Box<dyn DeviceSession>),
    /// No device runs there (nothing listens); `error` says what the
    /// attempt found.
    NotRunning { error: String },
}

/// The running device (a daemon) that takes the versions a root operation
/// signs, as the host reaches it.
#[async_trait::async_trait]
pub trait RunningDevice: Send + Sync {
    /// Where it is reached (`ndn-fwd`: the management socket's path): a fact
    /// for refusals (`address` params).
    fn address(&self) -> String;

    /// The host's name for it, starting a sentence: what the neutral
    /// sentences of [`crate::admin::HandOverError`] call it.
    fn peer(&self) -> String {
        format!("the running device at {}", self.address())
    }

    /// Reach it afresh (a session that timed out is not reused). A refusal
    /// (`device-unreachable`: it runs but cannot be used) means nothing was
    /// handed over.
    async fn reach(&self) -> Result<Reach, RootError>;

    /// Called before `version` is handed over again after it got no answer
    /// in time (to tell a person waiting).
    fn no_answer_yet(&self, _version: u64) {}

    /// The keys of the person's other devices in `namespace` that signed
    /// anything in their shared collections: a recovery whose old root is
    /// compromised, lost at `lost_at` (ms since the Unix epoch), revokes
    /// them with its own old keys. Their certificates end with the old root,
    /// and what they signed is signed anew here. Those devices are paired
    /// again, with new keys. None for a device without such a program.
    async fn other_devices(
        &self,
        _namespace: &Name,
        _lost_at: u64,
    ) -> Result<Vec<OtherDevice>, RootError> {
        Ok(Vec::new())
    }

    /// Every certificate this device knows of a device key of `namespace`,
    /// ended and doubtful ones too: what tells whether a device's name has a
    /// second key, and gives a key's public half ([`super::in_hand::offered`]).
    /// Those its PIB recorded are known without it.
    async fn device_certificates(&self, _namespace: &Name) -> Result<Vec<Certificate>, RootError> {
        Ok(Vec::new())
    }

    /// A version is about to be signed that revokes `lost`, device keys of
    /// the person, and lists the encryption key of `new_enc` (its
    /// certificate; `None`: the namespace lists none). The program that
    /// keeps the person's shared collections makes ready for it: what of
    /// theirs rests on these keys is signed anew, and what must stay
    /// readable is named here, for the keys' cuts. The host shows the person
    /// what they would lose; a refusal signs nothing. Called after the new
    /// key is certified and before the root's secret is asked for. Nothing
    /// for a device without such a program. In a recovery `lost` also has
    /// the keys this device had until now: that program can sign nothing
    /// anew then, stops writing, and does the rest under the new key.
    async fn collections(
        &self,
        lost: &[LostKey],
        new_enc: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError>;

    /// What apps on the person's devices signed before a key ended, for the
    /// list that keeps it counting ([`super::stood`]): what is to be added,
    /// per key, oldest first; what is listed already doesn't matter. Called
    /// once for every version the root (or a kit) is about to sign, after
    /// [`Self::collections`] and before the secret is asked for. An error
    /// holds nothing up: the version is signed with the list there is, and
    /// the result says why. A listing's public key is taken for the key's
    /// where the cut doesn't say one: it must come from a certificate checked
    /// here, never from what another device offers. Nothing for a device that
    /// keeps no such record.
    async fn stood(&self, _ask: &StoodAsk<'_>) -> Result<Vec<Listing>, RootError> {
        Ok(Vec::new())
    }

    /// Once after every call of [`Self::collections`], whatever came of it:
    /// whether the version was signed and may be in force. `false` also when
    /// the operation was given up. Tells it, and waits for nothing.
    fn collections_done(&self, signed: bool);
}

/// One session with the running device.
#[async_trait::async_trait]
pub trait DeviceSession: Send + Sync {
    /// The PIB directory the device uses.
    async fn pib(&self) -> Result<PathBuf, RootError>;

    /// Hand it `data`, a signed version, once (`security/context-update`).
    async fn take(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>>;

    /// Refresh its held version of `namespace` by name; `None` when it holds
    /// none (`security/context-refresh`).
    async fn refresh(&self, namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError>;

    /// Adopt a namespace it holds none of (`security/context-adopt`): the
    /// version adopted. A refusal keeps the device's code and params
    /// (`context-unreachable`: nothing answered).
    async fn adopt(&self, adoption: &Adoption<'_>) -> Result<u64, RootError>;

    /// Forget `namespace` (`security/context-forget`): what a recovery
    /// adopted, undone when the recovery is refused after it.
    async fn forget(&self, namespace: &Name) -> Result<(), RootError>;

    /// Route `namespace` toward `endpoints` (the person's Hub, a file kit's
    /// `Endpoints`: R42 QUIC link addresses): a link to each of them dialled
    /// as a first contact, and a route of each of
    /// [`ndn_cert::recovery_prefixes`] over each (the namespace: its trust
    /// contexts, its encryption packets and their issuers, which the
    /// adoption keeps before it answers). Hints only: what is fetched over
    /// them verifies on its own. The links made, for [`Self::unroute`];
    /// refused when none links.
    async fn route(
        &self,
        namespace: &Name,
        endpoints: &[SocketAddr],
    ) -> Result<Vec<RecoveryLink>, RootError>;

    /// Take down the links [`Self::route`] made, once the recovery knows
    /// its newest version (or was refused): whoever answered there was a
    /// stranger, and keeps no route of the namespace. A link that went, or
    /// that showed a certificate this device holds, stays as it is.
    async fn unroute(&self, namespace: &Name, links: &[RecoveryLink]);
}

/// A link [`DeviceSession::route`] made: the device's own handle of it (for
/// a daemon, the key the link's handshake proved, in hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryLink(pub String);

/// What a device holding none of a namespace is asked to adopt.
#[derive(Debug, Clone, Copy)]
pub enum Adoption<'a> {
    /// From the network: a self-certifying namespace by its name alone
    /// (version 1 checked as the genesis the name hashes, then the newest
    /// reached from it).
    Network { namespace: &'a Name },
    /// With no network, from a file kit's lineage of a self-certifying
    /// namespace (oldest first, its last the kit's version), checked as an
    /// introduction's is — walked from the genesis the name hashes — and
    /// marked offline.
    Lineage {
        namespace: &'a Name,
        lineage: &'a [Data],
    },
}

impl Adoption<'_> {
    pub fn namespace(&self) -> &Name {
        match self {
            Adoption::Network { namespace, .. } | Adoption::Lineage { namespace, .. } => namespace,
        }
    }

    /// The anchor link `security/context-adopt` carries: the namespace by
    /// name, and for a lineage its last version inline.
    pub fn link(&self) -> TrustEnvelope {
        let (namespace, presented) = match self {
            Adoption::Network { namespace } => (namespace, None),
            Adoption::Lineage { namespace, lineage } => (namespace, lineage.last()),
        };
        TrustEnvelope::Anchor {
            namespace: Some(namespace.to_string()),
            fingerprint: None,
            version: presented.and_then(|d| {
                d.name
                    .components()
                    .last()
                    .and_then(ndn_packet::NameComponent::as_version)
            }),
            context_data: presented.map(|d| d.raw().clone()),
            context_content: None,
        }
    }

    /// The lineage before the version presented, as an introduction carries
    /// it (`ContextLineage`); `None` for an adoption from the network.
    pub fn introduced(&self) -> Option<Vec<Bytes>> {
        match self {
            Adoption::Network { .. } => None,
            Adoption::Lineage { lineage, .. } => Some(
                lineage[..lineage.len().saturating_sub(1)]
                    .iter()
                    .map(|d| d.raw().clone())
                    .collect(),
            ),
        }
    }
}

/// Refuse (`device-other-pib`) unless the device of `session`, at
/// `address`, uses the PIB at `pib_dir`.
pub async fn ensure_same_pib(
    session: &dyn DeviceSession,
    address: &str,
    pib_dir: &Path,
) -> Result<(), RootError> {
    let theirs = session.pib().await?;
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if canonical(&theirs) != canonical(pib_dir) {
        return Err(RootError::new(
            code::DEVICE_OTHER_PIB,
            "the running device uses another PIB: what is made from this one must go to the \
             device that uses it",
        )
        .with("address", address)
        .with("device_pib", theirs.display())
        .with("pib", pib_dir.display()));
    }
    Ok(())
}

/// [`RunningDevice::reach`], a refusal naming `pib_dir` (`pib` param): the
/// PIB whose device was to be reached.
async fn reach_for(device: &dyn RunningDevice, pib_dir: &Path) -> Result<Reach, RootError> {
    device
        .reach()
        .await
        .map_err(|e| e.with("pib", pib_dir.display()))
}

/// Before the root is unlocked: refuse when the running device uses another
/// PIB (it must not take a version made from this one) or cannot be used.
/// No device running is no refusal: the version is kept for its next start.
pub async fn check_device(device: &dyn RunningDevice, pib_dir: &Path) -> Result<(), RootError> {
    match reach_for(device, pib_dir).await? {
        Reach::Running(session) => ensure_same_pib(&*session, &device.address(), pib_dir).await,
        Reach::NotRunning { .. } => Ok(()),
    }
}

/// A session with the running device that uses `pib_dir`, for an operation
/// that needs it running (`device-not-running` otherwise).
pub async fn session_on(
    device: &dyn RunningDevice,
    pib_dir: &Path,
) -> Result<Box<dyn DeviceSession>, RootError> {
    match reach_for(device, pib_dir).await? {
        Reach::Running(session) => {
            ensure_same_pib(&*session, &device.address(), pib_dir).await?;
            Ok(session)
        }
        Reach::NotRunning { error } => Err(RootError::new(
            code::DEVICE_NOT_RUNNING,
            "no device runs to do it: start it and retry",
        )
        .with("address", device.address())
        .with("error", error)),
    }
}

/// The running device that uses `pib_dir`, as the sink of
/// [`crate::admin::hand_over`]: each exchange reaches it afresh and checks
/// the PIB first.
struct SamePib<'a> {
    device: &'a dyn RunningDevice,
    pib_dir: &'a Path,
}

#[async_trait::async_trait]
impl ContextUpdateSink for SamePib<'_> {
    type Error = RootError;

    fn peer(&self) -> String {
        self.device.peer()
    }

    async fn hand_over(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        let session = match reach_for(self.device, self.pib_dir).await {
            Ok(Reach::Running(session)) => session,
            Ok(Reach::NotRunning { .. }) => return Err(SinkError::NotRunning),
            Err(e) => return Err(SinkError::NotReached(e)),
        };
        ensure_same_pib(&*session, &self.device.address(), self.pib_dir)
            .await
            .map_err(SinkError::NotReached)?;
        session.take(data).await
    }

    fn no_answer_yet(&self, version: u64) {
        self.device.no_answer_yet(version);
    }
}

/// Hand `bump`, signed here, to the running device that uses `pib_dir`,
/// which adopts it by the continuity rule, stores and publishes it; with no
/// device running, keep it in `pib_dir` for its next start
/// ([`crate::admin::hand_over`]: the same version again while unanswered,
/// undo only on a refusal).
pub async fn hand_over(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    bump: &ContextBump,
) -> Result<HandedOver, NotTaken<RootError>> {
    let sink = SamePib { device, pib_dir };
    crate::admin::hand_over(&sink, &PibContextStore::new(pib_dir), bump).await
}

/// A hand-over's outcome for an operation that signed `version` after
/// `held_version`: refused → `version-not-taken`, unknown →
/// `hand-over-unknown`, both wrapping why; `params` are the operation's,
/// for the person to retry with.
pub(crate) fn settle(
    handed: Result<HandedOver, NotTaken<RootError>>,
    version: u64,
    held_version: u64,
    params: &[(&str, String)],
) -> Result<HandedOver, RootError> {
    handed.map_err(|not| not_taken(not, version, held_version, params))
}

/// A version not taken, as [`settle`] words it.
pub(crate) fn not_taken(
    not: NotTaken<RootError>,
    version: u64,
    held_version: u64,
    params: &[(&str, String)],
) -> RootError {
    let refused = match not {
        NotTaken::Refused(e) => RootError::wrapping(
            code::VERSION_NOT_TAKEN,
            "the running device did not take the new version: nothing changed",
            e,
        ),
        NotTaken::Unknown(e) => RootError::wrapping(
            code::HAND_OVER_UNKNOWN,
            "whether the running device took the new version is not known; once it is idle, \
             asking again settles it",
            e,
        ),
    };
    let mut refused = refused
        .with("version", version)
        .with("held_version", held_version);
    for (key, value) in params {
        refused = refused.with(key, value);
    }
    refused
}
