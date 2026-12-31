//! Making a replacement device the root device of a namespace whose root
//! device is lost, with a recovery kit ([`ndn_cert::recovery`]) — also on a
//! device that holds nothing of the person yet.
//!
//! On the replacement device, its running device (the one that uses the
//! PIB recovered into):
//!
//! 1. **The newest version** ([`RecoverRequest::from`]), routed first toward
//!    the endpoints given (the person's Hub, a file kit's `Endpoints`: each
//!    linked, every link taken down again once the newest is known):
//!    - a device holding the namespace refreshes it by name
//!      ([`crate::admin::newest_of`]). Recovering from an older version
//!      than the namespace serves would fork it, so a failed refresh stops
//!      here; when nothing answers, the person may vouch that the held
//!      version is the newest (`from_held`). A file kit's version is a
//!      floor of what is held too (`kit-newer-than-network`);
//!    - a device holding none adopts it from the network
//!      ([`RecoverFrom::Network`]): only a self-certifying namespace, by its
//!      name (a word kit's namespace line) — any other needs its anchor
//!      link adopted first (`kit-needs-anchor-link`): nothing a kit file
//!      says beside its sealed key authenticates it. The newest then came
//!      from the endpoints given alone, which may withhold a version, so
//!      the recovery **jumps**:
//!      the kit signs `M + 64` ([`JUMP`]), a holder of a version the
//!      endpoints withheld taking it directly, and the old root's
//!      certificates (of keys that version revoked) chain no more. A file
//!      kit's version is a floor (`kit-newer-than-network`) and its lineage
//!      must be the one fetched (`genesis-fork`). Something that answered
//!      and then stalled is not "nothing answered" (`newest-not-reached`);
//!    - nothing answering, with [`RecoverFrom::NetworkElseKit`] and the
//!      person's yes to the kit's copy at the version they were shown
//!      (`kit_copy`; else `newest-unconfirmed` names it and its date): a
//!      file kit carrying its lineage from version 1
//!      (`kit-alone-needs-file-kit` for words, `kit-without-lineage` for an
//!      old file kit) is adopted offline from that lineage, and the recovery
//!      keeps nothing but the kit used and jumps to
//!      `V_kit + 64`; a kit-alone mark ([`ndn_cert::KitAloneMark`]) is kept,
//!      so a refresh that meets another line of the namespace says so
//!      (`kit-line-diverged`, [`crate::refresh`]).
//!
//!    Any refusal after the device adopted the namespace here forgets it
//!    again: a failed attempt leaves the device as empty as it was. A
//!    recovery stopped before its first version is handed over (the
//!    process ended) leaves a recovery-adoption mark, and the next recovery
//!    forgets what it adopted first: it never starts from that copy as if
//!    held.
//! 2. **The kit**: its key must be a recovery anchor of that version (which
//!    must verify under its own anchors), else nothing is signed.
//! 3. **The new root device** ([`ndn_cert::recover_namespace_in_pib`]): a
//!    new root in the store chosen (never on the kit's token), a new CA key
//!    and admin identity, version `N+1` (or the jump's) signed by the
//!    recovery key — the old root removed
//!    and revoked with the old root device's keys, those this device had
//!    until now, and every kit but the one
//!    used and those kept — and the version after it, the
//!    same content signed by the new root.
//! 4. **Hand-over**: the kit's version, then the root's. Only the running
//!    device's refusal of the first removes what step 3 wrote (and what step
//!    1 adopted). Once the root's is taken, the newest version is signed by
//!    the new root, so its fingerprint is the namespace's expected
//!    fingerprint again ([`Recovered::anchor_links`]).
//!
//! Both versions carry every revocation cut of `N`, except orphan cuts and
//! cuts naming packets outside their key's device log, which `N` (perhaps
//! signed by whoever held a compromised root) may hold and `N+1` drops
//! ([`ndn_cert::RecoveryVersion::dropped_cuts`]). `N+1` may add a cut for each key it newly revokes
//! ([`RecoverRequest::cuts`]): each from a cut file bounded at or before
//! the time the person says the key was lost and carrying its manifest or
//! its tips (a cut with ranges, its whole manifest; a cut of tips, none),
//! checked before anything is asked; a manifest's packets are stored
//! beside the contexts before `N+1` is handed over, so the running
//! device serves them with it. Then, only once the person has seen the cuts
//! carried and confirmed ([`RecoverRequest::recertify`]), the new CA
//! certifies again each key revoked with a cut whose certificate with the
//! public key the cut names this PIB holds (the old CA's certificates no
//! longer chain, and such a key cannot renew), recorded in the CA's store
//! and served from the CA's next start. A key of none held is listed; once
//! such a certificate is at hand, [`recertify`] certifies it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ndn_cert::report::code;
use ndn_cert::{
    BeforeLoss, CutFile, CutKeyCertificates, FileKit, GivenCut, KitAloneMark, LostKeys,
    NewRootStore, RecoveredNamespace, RootStore, anchor_fingerprint, kit_anchor,
    read_stored_context, recertify_cut_keys_in_pib, recover_namespace_in_pib,
};
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, FilePib, KeyRole, RevocationCut};
use ndn_trust_envelope::TrustEnvelope;

use super::collections::Told;
use super::device::{Adoption, DeviceSession, hand_over, not_taken, session_on};
use super::in_hand::{self, InHand};
use super::init::{RootStoreChoice, absolute, anchor_link, new_root_store};
use super::kit::{KitSpec, kit_public_key, open_read_kit};
use super::{RootError, RunningDevice, SecretPurpose, SecretSource, create_pib, new_keys_store};
use crate::admin::{HandedOver, NewestRefusal, NotTaken, newest_of};

/// How far a recovery jumps past the version it recovers from when that
/// version came from the endpoints given alone, or from the kit's own copy
/// (recovery-kit.md §6.6): a holder of a version the source did not know,
/// whose anchors still list the kit, takes the jump directly; a namespace
/// refuses walks over 128 versions, so one gap stays walkable.
pub const JUMP: u64 = 64;

/// Where the newest version comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverFrom {
    /// The device holds the namespace: refreshed by name.
    Held,
    /// As [`Held`](Self::Held) when the device holds the namespace; else it
    /// adopts it from the network first, over routes toward `endpoints`
    /// (the person's Hub; none given: a file kit's `Endpoints`, else the
    /// device's own routes).
    Network { endpoints: Vec<SocketAddr> },
    /// [`Network`](Self::Network); when nothing answers (not when something
    /// answered and was refused), from a file kit's own copy of the
    /// namespace — only at `kit_copy`, the kit's version the person said yes
    /// to (shown with its date by the `newest-unconfirmed` refusal that
    /// asks; `None`: not asked yet).
    NetworkElseKit {
        endpoints: Vec<SocketAddr>,
        kit_copy: Option<u64>,
    },
}

impl RecoverFrom {
    fn endpoints(&self) -> &[SocketAddr] {
        match self {
            RecoverFrom::Held => &[],
            RecoverFrom::Network { endpoints } | RecoverFrom::NetworkElseKit { endpoints, .. } => {
                endpoints
            }
        }
    }
}

/// Where the version recovered from came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewestSource {
    /// A node answered with `version` as the newest, over the device's routes
    /// and those toward `via`. `jumped_to`: the version the kit signed when
    /// the device adopted the namespace from `via` alone (`version + 64`).
    Network {
        version: u64,
        via: Vec<SocketAddr>,
        jumped_to: Option<u64>,
    },
    /// Nothing answered: the person vouched that the held `version` is the
    /// newest.
    Vouched { version: u64 },
    /// Nothing answered: the file kit's own copy, its version `v_kit` (the
    /// one the person said yes to), its lineage written at `written_secs`
    /// (Unix seconds, as the file says); the kit signed `jumped_to`
    /// (`v_kit + 64`), keeping nothing else.
    Kit {
        v_kit: u64,
        written_secs: Option<u64>,
        jumped_to: u64,
    },
}

/// What [`recover`] does.
pub struct RecoverRequest {
    /// The PIB of the replacement device (its running device's).
    pub pib_dir: PathBuf,
    pub kit: KitSpec,
    /// The namespace (a word kit's namespace line); else the one a file kit
    /// names, else (from what is held) the only one held.
    pub namespace: Option<Name>,
    /// This device's name (`<ns>/admin/<device>`).
    pub device: String,
    /// The other kits to keep (none from
    /// the kit's own copy, nor when the recovery jumps).
    pub kept_kits: Vec<Name>,
    /// The cut files of some of the keys
    /// `N+1` newly revokes (the old root's, the old root device's, the kits
    /// not kept), at most one per key, each with when the person says the
    /// key was lost: it must be bounded at or before then and carry its
    /// manifest or its tips (a cut with ranges, its whole manifest;
    /// [`ndn_cert::CutFile::check_bound`],
    /// [`ndn_cert::CutFile::check_manifest`]; `cut-refused` otherwise). None
    /// from the kit's own copy.
    pub cuts: Vec<GivenCut>,
    /// When the person says the old root device was lost (ms since the Unix epoch), signed for
    /// each device key `N+1` newly revokes whose cut says no time
    /// ([`ndn_cert::with_loss_times`]). `None`: the moment the recovery began. Not for the keys
    /// this device had until now: theirs is the moment [`RunningDevice::collections`] returned,
    /// for what was saved until then is the person's.
    pub lost: Option<u64>,
    /// The keys of the devices the person says they have in their hand, of those
    /// [`in_hand::offered`] gives for the time lost; one it doesn't is refused
    /// (`device-not-offered`), without [`lost`](Self::lost) all are
    /// (`loss-time-missing`), and so is any when the newest version came from the
    /// endpoints given or the kit alone. The new CA certifies them in the same
    /// run ([`RecoveredNamespace::again`]), and they aren't revoked, whatever they
    /// signed: such a device needs no pairing. A Hub that is known and not here is revoked by
    /// name.
    pub in_hand: Vec<Name>,
    /// Where the newest version comes from.
    pub from: RecoverFrom,
    /// Nothing answers: the person vouches for the held version, that no
    /// newer one exists (the kit's own copy is said yes to by
    /// [`RecoverFrom::NetworkElseKit`]'s `kit_copy`).
    pub from_held: bool,
    pub root: RootStoreChoice,
    /// Whether the keys `N+1` revokes with a
    /// cut are certified again by the new CA, asked once `N+1` is taken.
    pub recertify: Recertify,
    /// The process's OS keychain (as [`super::init::InitRequest::keeper`]).
    pub keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    /// Where the PIB keeps new keys (as [`super::init::InitRequest::key_store`]).
    pub key_store: Option<ndn_security::KeyStore>,
    /// Recover with a kit made with escrow without opening anything
    /// through escrow: the person's choice once told what
    /// `escrow-grants-missing` named. The recovery proceeds and keeps no
    /// escrow secret; what was sealed to the old person keys stays closed
    /// until a recovery that reaches the escrow packets
    /// ([`super::enc::WITHOUT_ESCROW_WARNING`]). Default `false`.
    pub without_escrow: bool,
}

/// The question a recovery asks before certifying the keys
/// revoked with a cut again: shown the cuts `N+1` carries, `true` certifies.
pub type AskRecertify = Box<dyn Fn(&[RevocationCut]) -> bool + Send + Sync>;

/// Whether a recovery certifies the keys revoked with a cut
/// again ([`RecoverRequest::recertify`]).
pub enum Recertify {
    /// Not now (`ndn-fwd recertify` does it later).
    No,
    /// Yes, without asking (the person said so beforehand).
    Yes,
    /// Ask the person ([`AskRecertify`]).
    Ask(AskRecertify),
}

/// What an anchor of `N+1` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorKind {
    NewRoot,
    /// The recovery kit that signed `N+1`.
    KitUsed,
    RecoveryKit,
}

/// What a key `N+1` revokes was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedKind {
    /// A recovery kit not kept.
    UnkeptKit,
    OldRoot,
    /// A key of the old root device.
    OldRootDeviceKey,
    /// A key this device had until now.
    OwnOldKey,
    /// The key of another device of the person's, to be paired again.
    OtherDevice,
}

/// A namespace recovered onto this device.
pub struct Recovered {
    pub namespace: Name,
    pub kit_format: ndn_cert::KitFormat,
    /// Where the version recovered from came from.
    pub source: NewestSource,
    pub recovered: RecoveredNamespace,
    /// Where `N+1` went.
    pub handed: HandedOver,
    /// Where `N+2` went, or why it is not (known to be) taken.
    pub root_handed: Result<HandedOver, NotTaken<RootError>>,
    /// The new root's anchor fingerprint: the namespace's expected
    /// fingerprint once `N+2` is taken.
    pub anchor_fingerprint: [u8; 32],
    /// The PIB, absolute.
    pub pib_abs: PathBuf,
    /// Every anchor of `N+1`, by key name.
    pub anchors: Vec<(Name, AnchorKind)>,
    /// Every key `N+1` revokes.
    pub revoked: Vec<(Name, RevokedKind)>,
    /// The cut files `N+1` signed the cuts of, as given: with the bound
    /// each used and the entries it left out (refused with the rest; a
    /// genuine one is re-admitted by its full name, [`super::readmit`]).
    pub cuts: Vec<CutFile>,
    /// The keys revoked with a cut certified
    /// again by the new CA (recorded in its store), or why not — `None`
    /// when the person did not confirm it.
    pub recertified: Option<Result<CutKeyCertificates, RootError>>,
    /// The person encryption key's rotation in `N+1` (`None`: the
    /// namespace listed no key).
    pub enc: Option<super::enc::EncRotated>,
    /// What the keys `N+1` revokes had signed for apps before and goes on
    /// counting ([`super::stood`]).
    pub stood: super::stood::Stood,
    /// The keys of the lost root device for which this device had verified
    /// something by another public key than the kit's own copy says: tell
    /// the person that somebody else may have used that name. The kit's
    /// counts.
    pub keys_otherwise: Vec<Name>,
}

impl Recovered {
    /// The anchor links of the namespace (full, fingerprint-only), once the
    /// newest version is the new root's (`N+2` taken); `None` before — a
    /// link with the recovery key's fingerprint would stop working as soon
    /// as the root signs anything.
    pub fn anchor_links(&self) -> Option<(TrustEnvelope, TrustEnvelope)> {
        self.root_handed.as_ref().ok()?;
        let version = self.recovered.root_version.context.version();
        let link = |data| anchor_link(&self.namespace, self.anchor_fingerprint, version, data);
        Some((
            link(Some(self.recovered.root_version.data.raw().clone())),
            link(None),
        ))
    }
}

/// Refuse a recovery into a PIB that holds the root of `namespace` already
/// (`store`); the roots of other namespaces stay beside the recovered one.
fn no_root_here(
    pib_dir: &Path,
    namespace: &Name,
    store: Option<RootStore>,
) -> Result<(), RootError> {
    match store {
        None => Ok(()),
        Some(store) => Err(RootError::new(
            code::ALREADY_ROOT_DEVICE,
            "this device holds the namespace's root already: recover on a replacement device \
             whose key storage holds no root of it",
        )
        .with("pib", pib_dir.display())
        .with("namespace", namespace)
        .with("store", store.kind())),
    }
}

/// Where the recovery starts: the version, how it was reached, and whether
/// this recovery adopted the namespace on the device.
struct Start {
    version: u64,
    source: NewestSource,
    adopted_here: bool,
}

/// The namespace a recovery acts on, before anything is asked: the one
/// named (a word kit's namespace line), else a file kit's; else, from what
/// is held, the only one the PIB holds. A word kit names none, so a
/// recovery from the network needs the namespace line; a file kit's names
/// its own, and another one named is refused (`kit-other-namespace`)
/// before anything is adopted.
fn namespace_of(
    named: Option<Name>,
    kit: &KitSpec,
    file_kit: Option<&FileKit>,
    from: &RecoverFrom,
    pib_dir: &Path,
) -> Result<Name, RootError> {
    if let Some(file_kit) = file_kit {
        if let Some(named) = named
            && named != file_kit.namespace
        {
            return Err(RootError::new(
                code::KIT_OTHER_NAMESPACE,
                "the kit recovers another namespace than the one named: name the kit's, or use \
                 the kit of the namespace named",
            )
            .with("path", file_kit.path().display())
            .with("kit", &file_kit.namespace)
            .with("namespace", named));
        }
        return Ok(file_kit.namespace.clone());
    }
    if let Some(named) = named {
        return Ok(named);
    }
    if *from == RecoverFrom::Held {
        return Ok(ndn_cert::kit_namespace(pib_dir)?);
    }
    Err(RootError::new(
        code::KIT_NAMES_NO_NAMESPACE,
        "a word kit names no namespace: enter the namespace line printed on the kit sheet",
    )
    .with("format", kit.format()))
}

/// Recover the namespace of `request` onto this device (see the
/// [module docs](self)). Refusals: `cut-refused` (a cut file unbounded,
/// bounded after its loss time, with ranges and without its whole manifest,
/// or not the cut of a key `N+1` newly revokes; its manifest packets cannot
/// be stored; any cut from the kit's own copy), `kit-names-no-namespace`,
/// `kit-needs-anchor-link`, `kit-alone-needs-file-kit`,
/// `kit-without-lineage`, `kit-newer-than-network`, `genesis-fork` (the
/// network's line is not the file kit's), the anti-fork ones of
/// [`crate::admin::NewestRefusal`], the device's adoption's, the kit's, the
/// running device's, `version-not-taken` (`N+1` refused: everything
/// written was removed) and `hand-over-unknown` (whether `N+1` was taken is
/// not known; nothing was removed — params `root_key`, `ca_key`,
/// `device_key`).
pub async fn recover(
    request: RecoverRequest,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<Recovered, RootError> {
    let RecoverRequest {
        pib_dir,
        kit,
        namespace,
        device: device_name,
        kept_kits,
        cuts,
        lost,
        in_hand,
        from,
        from_held,
        root: root_choice,
        recertify: recertify_choice,
        keeper,
        key_store,
        without_escrow,
    } = request;
    if !in_hand.is_empty() && lost.is_none() {
        return Err(RootError::new(
            code::LOSS_TIME_MISSING,
            "which devices may be certified again depends on when the computer was lost: say \
             when; nothing was signed",
        ));
    }
    let lost_at = super::revoke::loss_time(lost, cuts.iter().map(|c| c.lost))?;
    // A cut file is checked before anything is asked: bounded at or before
    // the loss time, so it cannot accept what a thief wrote after it, and
    // carrying its manifest or its tips.
    for given in &cuts {
        given
            .file
            .check_bound(given.lost)
            .and_then(|()| given.file.check_manifest())?;
    }
    let cut_files: Vec<CutFile> = cuts
        .into_iter()
        .map(ndn_cert::GivenCut::into_signed_file)
        .collect();
    let cuts: Vec<RevocationCut> = cut_files.iter().map(|file| file.cut.clone()).collect();
    let file_kit = kit.read()?;
    let namespace = namespace_of(namespace, &kit, file_kit.as_ref(), &from, &pib_dir)?;
    let record = new_keys_store(&pib_dir, keeper.as_deref(), key_store)?;
    let pib = create_pib(&pib_dir, keeper.clone(), record)?;
    no_root_here(&pib_dir, &namespace, RootStore::open_for(&pib, &namespace)?)?;

    // 1. The newest version — from the running device that uses this PIB,
    //    which is also the one the new versions go to. Routed toward the
    //    endpoints given, else a file kit's own `Endpoints`.
    let session = session_on(device, &pib_dir).await?;
    // A recovery stopped after the device adopted the namespace for it
    // left the copy it adopted: forgotten first, never taken for one held.
    undo_unfinished(&*session, &pib_dir, &namespace).await?;
    let from = match (from, &file_kit) {
        (RecoverFrom::Network { endpoints }, Some(k)) if endpoints.is_empty() => {
            RecoverFrom::Network {
                endpoints: k.public.endpoints.clone(),
            }
        }
        (
            RecoverFrom::NetworkElseKit {
                endpoints,
                kit_copy,
            },
            Some(k),
        ) if endpoints.is_empty() => RecoverFrom::NetworkElseKit {
            endpoints: k.public.endpoints.clone(),
            kit_copy,
        },
        (from, _) => from,
    };
    let links = match from.endpoints() {
        [] => Vec::new(),
        endpoints => match session.route(&namespace, endpoints).await {
            Ok(links) => links,
            // No Hub endpoint linked: the kit's own copy may still be asked
            // for, once the device's own routes answer nothing either.
            Err(_) if matches!(from, RecoverFrom::NetworkElseKit { .. }) => Vec::new(),
            Err(e) => return Err(e),
        },
    };
    let start = newest(
        &*session,
        &pib_dir,
        &namespace,
        &from,
        from_held,
        &kit,
        file_kit.as_ref(),
    )
    .await;
    // The newest is known (or refused): whoever answered over the links
    // made for it keeps no route of the namespace.
    if !links.is_empty() {
        session.unroute(&namespace, &links).await;
    }
    let start = start?;
    let adopted_here = start.adopted_here;
    let forget = |e: RootError| forget_if(adopted_here, &*session, &pib_dir, &namespace, e);
    let kit_alone = matches!(start.source, NewestSource::Kit { .. });
    let (kept_kits, at) = match &start.source {
        NewestSource::Kit { jumped_to, .. } => {
            if !cuts.is_empty() {
                let refused = RootError::new(
                    code::CUT_REFUSED,
                    "a recovery from the kit's own copy keeps nothing and carries no cut: \
                     recover without cut files",
                )
                .with(
                    "error",
                    "cut files given to a recovery from the kit's own copy",
                );
                return Err(forget(refused).await);
            }
            (Vec::new(), Some(*jumped_to))
        }
        // The newest came from the endpoints alone, which may have withheld
        // a version revoking keys: a holder of it takes the jump directly,
        // so no other kit is kept (the withheld
        // version may have revoked the one named), as from the kit's copy.
        NewestSource::Network {
            jumped_to: Some(jumped_to),
            ..
        } => (Vec::new(), Some(*jumped_to)),
        NewestSource::Network {
            jumped_to: None, ..
        }
        | NewestSource::Vouched { .. } => (kept_kits, None),
    };
    let ticked = if in_hand.is_empty() {
        Ok(Vec::new())
    } else {
        let offered = match at {
            None => in_hand::offered(device, &pib_dir, &namespace, lost_at).await,
            // What is known here came from whoever answered.
            Some(_) => Ok(Vec::new()),
        };
        offered.and_then(|offered| in_hand::ticked(offered, &in_hand))
    };
    let ticked = match ticked {
        Ok(ticked) => ticked,
        Err(e) => return Err(forget(e).await),
    };
    let prepared = prepare(
        device,
        &pib,
        &pib_dir,
        &namespace,
        start.version,
        &kit,
        file_kit.as_ref(),
        secrets,
        root_choice,
        keeper.as_deref(),
        &device_name,
        &kept_kits,
        &cuts,
        lost_at,
        &ticked,
        at,
        &cut_files,
        without_escrow,
    )
    .await;
    let (recovered, enc, (told, stood), (own_keys, keys_otherwise)) = match prepared {
        Ok(prepared) => prepared,
        Err(e) => return Err(forget(e).await),
    };
    if kit_alone {
        let mark = KitAloneMark {
            namespace: namespace.clone(),
            v_kit: start.version,
            jumped_to: recovered.version.bump.context.version(),
        };
        if let Err(e) = ndn_cert::persist_kit_alone_mark(&pib_dir, &mark) {
            recovered.undo(&pib);
            return Err(forget(RootError::from(e)).await);
        }
    }

    // 4. Hand N+1, then N+2. Only the running device's refusal of N+1
    //    undoes steps 1 and 3: without an answer it may still adopt N+1,
    //    which names the new root.
    let next = recovered.version.bump.context.version();
    // Once it is taken a device that wasn't ticked asks here by itself, and if this process ends
    // before it hears so.
    let now = super::enc::now_ms() / 1000;
    if let Err(e) =
        ndn_cert::asked_again::open_after_recovery(&pib_dir, &namespace, start.version, lost, now)
    {
        tracing::warn!(target: "security", %namespace, error = %e, "devices can't ask to be let in again after this recovery: each needs a code");
    }
    let handed = hand_over(device, &pib_dir, &recovered.version.bump).await;
    told.handed(&handed);
    let handed = match handed {
        Ok(handed) => handed,
        Err(not) => {
            let refused = not.is_refused();
            let params = [
                ("root_key", recovered.anchor.key_name().to_string()),
                ("ca_key", recovered.ca_key.to_string()),
                ("device_key", recovered.device_key.to_string()),
                ("pib", pib_dir.display().to_string()),
            ];
            let e = not_taken(not, next, recovered.previous_version, &params);
            if !refused {
                // Not known to be taken: the root stays in the PIB, so a
                // recovery run again is refused (`already-root-device`)
                // before it would forget what this one adopted.
                return Err(e);
            }
            recovered.undo(&pib);
            if let Err(e) = ndn_cert::asked_again::not_recovered(&pib_dir, &namespace) {
                tracing::warn!(target: "security", %namespace, error = %e, "that devices may ask again after a recovery not taken was not taken back");
            }
            if kit_alone && let Err(e) = ndn_cert::remove_kit_alone_mark(&pib_dir, &namespace) {
                tracing::warn!(target: "security", %namespace, error = %e, "the kit-alone mark of a recovery not taken was not removed");
            }
            return Err(forget(e).await);
        }
    };
    if adopted_here && let Err(e) = ndn_cert::remove_recovery_adoption(&pib_dir, &namespace) {
        tracing::warn!(target: "security", %namespace, error = %e, "the recovery-adoption mark of a recovery taken was not removed: the next recovery of it is refused as the root device's");
    }
    drop(session);
    // N+1 is the namespace's from here on: nothing is undone any more. Ticked
    // admin and member devices were approved by the person here, so note them
    // for older keys and queue the root device's delivery key before N+2 is
    // handed over (which drains the outbox onto the publisher).
    let mut approved_older = false;
    for one in &ticked {
        if !super::enc::is_target_role(&namespace, &one.key) {
            continue;
        }
        match crate::older::approve(&pib_dir, &namespace, &one.key) {
            Ok(()) => approved_older = true,
            Err(e) => {
                tracing::warn!(target: "security", device = %one.key, error = %e, "a ticked device was not noted for older keys; let it read older things on this device");
            }
        }
    }
    if approved_older && let Err(e) = crate::older::publish_own(&pib, &namespace).await {
        tracing::warn!(target: "security", %namespace, error = %e.refusal.reason, "the root device's delivery key was not queued for older keys; the next pass publishes it");
    }
    // N+2 makes the new root the signer of the newest version.
    let root_handed = hand_over(device, &pib_dir, &recovered.root_version).await;
    // N+1 is taken: the keys it revokes with
    // a cut are certified again by the new CA — once the person has seen
    // the cuts carried and confirmed.
    let n1 = &recovered.version.bump.context;
    let cut_keys: Vec<RevocationCut> = ndn_cert::revoked_cuts(n1).cloned().collect();
    let confirmed = !cut_keys.is_empty()
        && match &recertify_choice {
            Recertify::No => false,
            Recertify::Yes => true,
            Recertify::Ask(ask) => ask(&cut_keys),
        };
    let recertified = if confirmed {
        Some(
            recertify_cut_keys_in_pib(&pib, &namespace, &[])
                .await
                .map_err(RootError::from),
        )
    } else {
        None
    };

    let v = &recovered.version;
    let new_root = recovered.anchor.key_name();
    let mut anchor_keys: Vec<Name> = v
        .bump
        .context
        .anchors()
        .iter()
        .map(|a| a.value().key_name())
        .collect();
    anchor_keys.sort();
    anchor_keys.dedup();
    let anchors = anchor_keys
        .into_iter()
        .map(|key| {
            let kind = if key == new_root {
                AnchorKind::NewRoot
            } else if key == v.recovery_key {
                AnchorKind::KitUsed
            } else {
                AnchorKind::RecoveryKit
            };
            (key, kind)
        })
        .collect();
    let revoked = v
        .bump
        .added
        .iter()
        .map(|key| {
            let kind = if v.removed_kits.contains(key) {
                RevokedKind::UnkeptKit
            } else if v.old_root_keys.contains(key) {
                RevokedKind::OldRoot
            } else if v.old_root_device_keys.contains(key) {
                RevokedKind::OldRootDeviceKey
            } else if own_keys.contains(key) {
                RevokedKind::OwnOldKey
            } else {
                RevokedKind::OtherDevice
            };
            (key.clone(), kind)
        })
        .collect();
    Ok(Recovered {
        namespace,
        kit_format: kit.format(),
        source: start.source,
        anchor_fingerprint: anchor_fingerprint(&recovered.anchor),
        pib_abs: absolute(&pib_dir),
        anchors,
        cuts: cut_files,
        revoked,
        recovered,
        handed,
        root_handed,
        recertified,
        enc,
        stood,
        keys_otherwise,
    })
}

/// Step 1: where the recovery starts ([module docs](self)).
#[allow(
    clippy::too_many_arguments,
    reason = "the recovery's inputs, passed on from its one caller"
)]
async fn newest(
    session: &dyn DeviceSession,
    pib_dir: &Path,
    namespace: &Name,
    from: &RecoverFrom,
    from_held: bool,
    kit: &KitSpec,
    file_kit: Option<&FileKit>,
) -> Result<Start, RootError> {
    if let Some(refresh) = session.refresh(namespace).await? {
        let newest = newest_of(namespace, &refresh, from_held)?;
        // A file kit's version is a floor here too: what is held (or what
        // answered) older than the kit's own copy is never recovered from.
        if let Some(file_kit) = file_kit {
            same_line(pib_dir, namespace, file_kit, newest.version)?;
        }
        let source = if newest.confirmed {
            NewestSource::Network {
                version: newest.version,
                via: from.endpoints().to_vec(),
                jumped_to: None,
            }
        } else {
            NewestSource::Vouched {
                version: newest.version,
            }
        };
        return Ok(Start {
            version: newest.version,
            source,
            adopted_here: false,
        });
    }
    if *from == RecoverFrom::Held {
        return Err(NewestRefusal::NotHeld {
            namespace: namespace.clone(),
        }
        .into());
    }
    let self_certifying = ndn_security::self_certifying::self_certifying_digest(namespace)
        .ok()
        .flatten()
        .is_some();
    if !self_certifying {
        return Err(RootError::new(
            code::KIT_NEEDS_ANCHOR_LINK,
            "this device holds nothing of the namespace, and nothing it could fetch for the kit \
             can be checked: the namespace's name does not certify it, and what a kit file says \
             about it beside the sealed key anyone who can write the file could have written. \
             Adopt the namespace with its anchor link first (from another of your devices, or \
             the one printed when it was made), then recover",
        )
        .with("namespace", namespace)
        .with("format", kit.format()));
    }
    let adopted = adopt_marked(session, pib_dir, &Adoption::Network { namespace }).await;
    let unreachable = match adopted {
        Ok(version) => {
            let start = Start {
                version,
                source: NewestSource::Network {
                    version,
                    via: from.endpoints().to_vec(),
                    jumped_to: Some(jump(namespace, version)?),
                },
                adopted_here: true,
            };
            if let Some(file_kit) = file_kit
                && let Err(e) = same_line(pib_dir, namespace, file_kit, version)
            {
                return Err(forget_adopted(session, pib_dir, namespace, e).await);
            }
            return Ok(start);
        }
        // Nothing answered — not "answered, then stalled" (`newest-not-reached`).
        Err(e) if e.is(code::CONTEXT_UNREACHABLE) => e,
        Err(e) => return Err(e),
    };
    // Nothing answered: the kit's own copy, only when asked for.
    if !matches!(from, RecoverFrom::NetworkElseKit { .. }) {
        return Err(unreachable);
    }
    let Some(file_kit) = file_kit else {
        return Err(RootError::wrapping(
            code::KIT_ALONE_NEEDS_FILE_KIT,
            "nothing of the namespace answered, and a word kit carries no version to recover \
             from: connect this device to your Hub or another of your devices, then retry",
            unreachable,
        )
        .with("namespace", namespace)
        .with("format", kit.format()));
    };
    let Some(v_kit) = file_kit
        .v_kit()
        .filter(|_| file_kit.carries_lineage_from_genesis())
    else {
        return Err(RootError::wrapping(
            code::KIT_WITHOUT_LINEAGE,
            "nothing of the namespace answered, and this kit file carries no copy of the \
             namespace to recover from (made before kits carried one, or its lineage was too \
             long to carry): connect this device to your Hub or another of your devices, then \
             retry; refresh the kit file from a device when you have one",
            unreachable,
        )
        .with("namespace", namespace));
    };
    // The person's yes names the copy: the kit's version they were shown.
    let confirmed = match from {
        RecoverFrom::NetworkElseKit { kit_copy, .. } => *kit_copy,
        _ => None,
    };
    if confirmed != Some(v_kit) {
        let mut refused = RootError::wrapping(
            code::NEWEST_UNCONFIRMED,
            "nothing of the namespace answered: recovering from the kit's own copy (its version \
             and the date written in the file, shown) replaces newer changes and needs your \
             devices paired again; say yes to that copy, or connect this device to your Hub or \
             another of your devices, then retry",
            unreachable,
        )
        .with("namespace", namespace)
        .with("v_kit", v_kit)
        .with(
            "written_secs",
            file_kit
                .public
                .written_secs
                .map_or_else(String::new, |s| s.to_string()),
        );
        if let Some(confirmed) = confirmed {
            refused = refused.with("confirmed", confirmed);
        }
        return Err(refused);
    }
    let version = adopt_marked(
        session,
        pib_dir,
        &Adoption::Lineage {
            namespace,
            lineage: &file_kit.public.lineage,
        },
    )
    .await?;
    Ok(Start {
        version,
        source: NewestSource::Kit {
            v_kit: version,
            written_secs: file_kit.public.written_secs,
            jumped_to: jump(namespace, version)?,
        },
        adopted_here: true,
    })
}

/// The version a recovery from `version` jumps to.
fn jump(namespace: &Name, version: u64) -> Result<u64, RootError> {
    version.checked_add(JUMP).ok_or_else(|| {
        RootError::new(
            code::ROOT_BAD_REQUEST,
            "the namespace's versions are exhausted",
        )
        .with("namespace", namespace)
        .with("version", version)
    })
}

/// A file kit's version is a floor of the newest fetched or held
/// (`kit-newer-than-network`), and every version its lineage carries must be
/// the one the device stores at that number (`genesis-fork`).
fn same_line(
    pib_dir: &Path,
    namespace: &Name,
    file_kit: &FileKit,
    newest: u64,
) -> Result<(), RootError> {
    if let Some(v_kit) = file_kit.v_kit()
        && newest < v_kit
    {
        return Err(RootError::new(
            code::KIT_NEWER_THAN_NETWORK,
            "what answered, or what this device holds, is an older version than the kit's own: \
             it is behind, or withholds the newest. Try another source (your Hub, another of \
             your devices); a device holding an older version forgets it first to recover from \
             the kit's own copy",
        )
        .with("namespace", namespace)
        .with("v_kit", v_kit)
        .with("newest", newest));
    }
    let stored = ndn_cert::read_stored_versions(pib_dir, namespace)?;
    for carried in &file_kit.public.lineage {
        let at = ndn_cert::context_version_path(pib_dir, namespace, version_of(carried));
        let differs = stored.iter().any(|(path, read)| {
            *path == at && read.as_ref().is_ok_and(|(_, d)| d.raw() != carried.raw())
        });
        if differs {
            return Err(RootError::new(
                code::GENESIS_FORK,
                "what answered serves another line of the namespace than the one the kit \
                 carries (a fork): it is not recovered from. Ask, by another channel, which \
                 line is yours; recover from a source you trust",
            )
            .with("namespace", namespace)
            .with("version", version_of(carried)));
        }
    }
    Ok(())
}

fn version_of(data: &ndn_packet::Data) -> u64 {
    data.name
        .components()
        .last()
        .and_then(ndn_packet::NameComponent::as_version)
        .unwrap_or_default()
}

/// Ask the device to adopt `adoption`, the namespace marked as adopted by
/// this recovery first ([`ndn_cert::persist_recovery_adoption`]): a
/// recovery stopped before its first version is handed over leaves the
/// mark, and the next one forgets what was adopted ([`undo_unfinished`]).
/// A refused adoption adopted nothing: its mark goes again. An exchange
/// that failed (`device-failed`: no answer, which a device that adopted
/// may still have kept) leaves the mark, so the next recovery forgets
/// first whatever was adopted.
async fn adopt_marked(
    session: &dyn DeviceSession,
    pib_dir: &Path,
    adoption: &Adoption<'_>,
) -> Result<u64, RootError> {
    let namespace = adoption.namespace();
    ndn_cert::persist_recovery_adoption(pib_dir, namespace)?;
    let adopted = session.adopt(adoption).await;
    if adopted.as_ref().is_err_and(|e| !e.is(code::DEVICE_FAILED))
        && let Err(e) = ndn_cert::remove_recovery_adoption(pib_dir, namespace)
    {
        tracing::warn!(target: "security", %namespace, error = %e, "the recovery-adoption mark of a refused adoption was not removed: the next recovery forgets the namespace first");
    }
    adopted
}

/// A recovery of `namespace` stopped after the device adopted it (the mark
/// [`adopt_marked`] keeps): the device forgets it, then the mark goes, so
/// this recovery starts from nothing again instead of from the copy left
/// behind — which would skip the jump, the kit-alone rule and the floor.
/// Refused when it cannot be forgotten.
async fn undo_unfinished(
    session: &dyn DeviceSession,
    pib_dir: &Path,
    namespace: &Name,
) -> Result<(), RootError> {
    if !ndn_cert::recovery_adoption_kept(pib_dir, namespace)? {
        return Ok(());
    }
    session.forget(namespace).await.map_err(|e| {
        e.with(
            "unfinished_recovery",
            "a recovery stopped earlier adopted the namespace here; it must be forgotten before \
             recovering again",
        )
    })?;
    ndn_cert::remove_recovery_adoption(pib_dir, namespace)?;
    Ok(())
}

/// Undo an adoption this recovery made, refused by `e`: the device forgets
/// the namespace, then its recovery-adoption mark goes; when it cannot be
/// forgotten, the refusal says so (`not_forgotten`) and the mark stays, so
/// the next recovery forgets it first.
async fn forget_adopted(
    session: &dyn DeviceSession,
    pib_dir: &Path,
    namespace: &Name,
    e: RootError,
) -> RootError {
    match session.forget(namespace).await {
        Ok(()) => {
            if let Err(not) = ndn_cert::remove_recovery_adoption(pib_dir, namespace) {
                tracing::warn!(target: "security", %namespace, error = %not, "the recovery-adoption mark of a forgotten adoption was not removed");
            }
            e
        }
        Err(not) => {
            tracing::warn!(target: "security", %namespace, error = %not.refusal.reason, "the namespace a refused recovery adopted was not forgotten");
            e.with("not_forgotten", &not.refusal.reason)
        }
    }
}

/// [`forget_adopted`] when this recovery adopted the namespace (`adopted`),
/// else `e` as it is.
async fn forget_if(
    adopted: bool,
    session: &dyn DeviceSession,
    pib_dir: &Path,
    namespace: &Name,
    e: RootError,
) -> RootError {
    if adopted {
        forget_adopted(session, pib_dir, namespace, e).await
    } else {
        e
    }
}

/// Certifies the new person encryption key by the new CA, and tells the program that keeps the
/// person's collections of the device keys the recovery revokes ([`Told::tell`]).
struct Asking<'a, 'd> {
    device: &'d dyn RunningDevice,
    held: &'a ndn_security::SignedTrustContext,
    /// The keys lost from the moment the collections answered.
    until_answered: &'a [Name],
    /// The new encryption key and its public key.
    new_enc: Option<(&'a Name, &'a [u8; 32])>,
    pib_dir: &'a Path,
    /// The version to be signed.
    version: u64,
    /// When the old root device was lost.
    lost_at: u64,
    /// What came of it: the certificate, who hears whether the version was signed, and the list
    /// of what stood before.
    done: parking_lot::Mutex<Option<(Option<Data>, Told<'d>, super::stood::Stood)>>,
}

impl ndn_cert::BeforeRecovery for Asking<'_, '_> {
    fn cuts<'a>(
        &'a self,
        ca: std::sync::Arc<dyn ndn_security::Signer>,
        revoking: &'a [Name],
        mut cuts: Vec<RevocationCut>,
    ) -> ndn_cert::CutsAsked<'a> {
        Box::pin(async move {
            let cert = match self.new_enc {
                Some((key, public)) => Some(super::enc::certify_by(ca, key, public).await?),
                None => None,
            };
            let told =
                Told::tell(self.device, self.held, revoking, &mut cuts, cert.as_ref()).await?;
            // This device's own wrote until the collections answered, and the others' too.
            let now = super::enc::now_ms();
            let own = |c: &&mut RevocationCut| {
                self.until_answered.contains(c.key())
                    && !self.held.has_key_role(c.key(), KeyRole::ROOT_DEVICE)
            };
            for cut in cuts.iter_mut().filter(own) {
                cut.set_lost_at(now);
            }
            // The kit is open: nothing is refused for its secret any more.
            let list = super::stood::prepare(
                self.device,
                self.pib_dir,
                self.held,
                self.version,
                revoking,
                &mut cuts,
                Some(self.lost_at),
            )
            .await;
            let (list, stood) = list.keep(self.pib_dir, self.held.namespace());
            let asked = ndn_cert::AskedCuts { cuts, stood: list };
            *self.done.lock() = Some((cert, told, stood));
            Ok(asked)
        })
    }
}

/// What [`prepare`] made: the recovered namespace, the encryption key's rotation, who hears
/// whether the version was signed with the list of what stood before, the keys this device
/// had until now, and [`Recovered::keys_otherwise`].
type Prepared<'a> = (
    RecoveredNamespace,
    Option<super::enc::EncRotated>,
    (Told<'a>, super::stood::Stood),
    (Vec<Name>, Vec<Name>),
);

/// Steps 2 and 3, from the stored version `version` the device holds.
#[allow(
    clippy::too_many_arguments,
    reason = "the recovery's inputs, passed on from its one caller"
)]
async fn prepare<'a>(
    device: &'a dyn RunningDevice,
    pib: &FilePib,
    pib_dir: &Path,
    namespace: &Name,
    version: u64,
    kit: &KitSpec,
    file_kit: Option<&FileKit>,
    secrets: &dyn SecretSource,
    root_choice: RootStoreChoice,
    keeper: Option<&dyn ndn_security::SecretKeeper>,
    device_name: &str,
    kept_kits: &[Name],
    cuts: &[RevocationCut],
    lost_at: u64,
    ticked: &[InHand],
    at: Option<u64>,
    cut_files: &[CutFile],
    without_escrow: bool,
) -> Result<Prepared<'a>, RootError> {
    let mismatch = || {
        RootError::new(
            code::DEVICE_STORE_MISMATCH,
            "the running device holds another version than its PIB stores",
        )
        .with("namespace", namespace)
        .with("version", version)
        .with("pib", pib_dir.display())
    };
    let (held, held_data) = read_stored_context(pib_dir, namespace)?.ok_or_else(mismatch)?;
    if held.version() != version {
        return Err(mismatch().with("stored", held.version()));
    }
    // The stored version verifies under its own anchors (self-consistent).
    ndn_security::SignedTrustContext::open_signed(&held_data)
        .await
        .map_err(|e| {
            RootError::new(
                code::HELD_CONTEXT_INVALID,
                "the stored version does not verify",
            )
            .with("namespace", namespace)
            .with("version", version)
            .caused_by(e)
        })?;

    // 2. The kit: its key must be a recovery anchor of the newest version.
    let mut opened = open_read_kit(
        kit,
        file_kit,
        namespace,
        SecretPurpose::Recover {
            namespace: namespace.clone(),
        },
        secrets,
    )
    .await?;
    let kit_public = kit_public_key(&opened)?;
    let kit_key = kit_anchor(&held, &kit_public)?;
    let kits: Vec<&Name> = kept_kits.iter().chain([&kit_key]).collect();
    let encrypts = super::enc::listed(&held).is_some();
    if !kept_kits.is_empty() {
        ndn_cert::judge_kits(pib_dir, &held, &held_data)?;
    }
    let (held, _) = ndn_cert::recovered_from(held, &kits);
    // A kit named to stay is one that counts: whoever had the root may have listed his.
    let counting = held.kits();
    let counts = |kit: &&Name| {
        let mut anchors = held.anchors().iter();
        anchors.any(|a| a.value().key_name() == **kit && counting.counts(&a.value().public_key))
    };
    if let Some(kit) = kept_kits.iter().find(|kit| !counts(kit)) {
        return Err(RootError::new(
            code::KIT_NOT_AN_ANCHOR,
            "a kit named to stay is none that counts here: whoever had the lost root may have \
             listed it. Recover without it, then make a new one",
        )
        .with("key", kit)
        .with("namespace", namespace)
        .with("version", version));
    }
    // A kit made with escrow opens every key sealed to its escrow key from
    // the grants this device keeps: checked now, opened and stored only
    // once the recovery version is signed, so a refused recovery keeps
    // nothing of it.
    let seed = opened.seed.take();
    let escrow = match &seed {
        Some(_) if without_escrow => {
            tracing::warn!(target: "security", %namespace, "recovering without escrow, as the person chose: {}", super::enc::WITHOUT_ESCROW_WARNING);
            None
        }
        Some(seed) => super::enc::escrow_opening(pib, &held, seed, &kit_public).await?,
        None => None,
    };
    // The recovery version rotates the person key whenever one is listed
    // (rule 5, schema rule G or not) and revokes the old one.
    let rotation = match encrypts {
        true => {
            let (key, public) = super::enc::new_key(pib, namespace)?;
            let grant_set = super::enc::next_set(pib.root(), namespace, &key, 0)?;
            Some((
                ndn_cert::EncRotation {
                    new_key: key,
                    retire: super::enc::listed(&held),
                    revoke: true,
                    grant_set,
                },
                public,
            ))
        }
        false => None,
    };
    // 3. The new root device: never on the kit's token, which must sign
    //    N+1 after the new root exists.
    let mut root = new_root_store(&root_choice, secrets, keeper).await?;
    if let (NewRootStore::YubikeyPiv { guard, .. }, Some(serial)) = (&mut root, opened.token) {
        guard.not_on = Some((serial, "the recovery kit used here".to_string()));
    }
    let own_keys = ndn_cert::own_device_keys(pib, namespace)?;
    let given = |key: &Name| cuts.iter().any(|c| c.key() == key);
    let to_name = |key: &Name| {
        !(held.is_revoked(key)
            || own_keys.contains(key)
            || given(key)
            || held.has_key_role(key, KeyRole::ROOT_DEVICE)
            || ticked.iter().any(|t| t.key == *key))
    };
    let mut known = device.other_devices(namespace, lost_at).await?;
    for hub in in_hand::hubs(device, pib_dir, &held, lost_at, to_name).await {
        if !known.iter().any(|o| o.key == hub.key) {
            known.push(hub);
        }
    }
    known.retain(|o| to_name(&o.key));
    let mut cuts = cuts.to_vec();
    let mut until_answered = own_keys.clone();
    for other in &known {
        let mut cut = RevocationCut::new(other.key.clone());
        cut.set_key_digest(other.digest);
        match other.lost_at {
            Some(at) => cut.set_lost_at(at.min(lost_at)),
            None => until_answered.push(other.key.clone()),
        }
        cuts.push(cut);
    }
    let others: Vec<Name> = known.into_iter().map(|o| o.key).collect();
    // The lost root device's own: without the public key in it, a cut says no time that readers
    // count by, and nothing the device made can be listed.
    let lost = held.keys_with_role(KeyRole::ROOT_DEVICE).filter(|key| {
        let device = ndn_cert::roles::parse_device_key(namespace, key).is_some();
        device && !held.is_revoked(key) && !own_keys.contains(key) && !given(key)
    });
    let lost: Vec<Name> = lost.cloned().collect();
    let known = in_hand::root_device_digests(pib_dir, &held, file_kit, lost_at, &lost).await;
    let keys_otherwise = known.otherwise;
    for (key, digest) in known.digests {
        let mut cut = RevocationCut::new(key);
        cut.set_key_digest(digest);
        cut.set_lost_at(lost_at);
        cuts.push(cut);
    }
    let asking = Asking {
        device,
        held: &held,
        until_answered: &until_answered,
        new_enc: rotation.as_ref().map(|(r, public)| (&r.new_key, public)),
        pib_dir,
        version: at.unwrap_or(version.saturating_add(1)),
        lost_at,
        done: parking_lot::Mutex::default(),
    };
    // Not when the recovery jumps: then only the network knows what there was.
    let before = match at {
        None => in_hand::before(pib_dir, namespace, held.version(), lost_at)?,
        Some(_) => None,
    };
    let before = before
        .as_ref()
        .map(|(version, keys)| BeforeLoss { version, keys });
    let earlier = in_hand::earlier(pib_dir, namespace, held.version(), file_kit);
    let again: Vec<_> = (ticked.iter())
        .map(|t| (t.key.clone(), t.public_key.clone()))
        .collect();
    let lost = LostKeys {
        cuts: &cuts,
        lost_at,
        others: &others,
        again: &again,
        before,
        earlier: Some(&earlier),
        asked: Some(&asking),
    };
    let recovered = recover_namespace_in_pib(
        pib,
        &held_data,
        opened.signer.as_ref(),
        device_name,
        kept_kits,
        lost,
        &root,
        at,
        rotation.as_ref().map(|(r, _)| r),
    )
    .await;
    // Both keys signed what they sign here: drop them now.
    drop(root);
    drop(opened);
    let recovered = recovered?;
    let (new_cert, told, stood) =
        (asking.done.into_inner()).expect("asked before the version was signed");
    // The cuts' manifest packets go beside the contexts before N+1 is
    // handed over, so the running device serves them with it.
    for file in cut_files {
        if let Err(e) = super::revoke::store_manifest(pib_dir, namespace, file) {
            recovered.undo(pib);
            return Err(e);
        }
    }
    if let (Some(escrow), Some(seed)) = (escrow, &seed)
        && let Err(e) = escrow.open(pib, seed)
    {
        recovered.undo(pib);
        return Err(e);
    }
    drop(seed);
    // The new CA certified the key; the recovered root's own delivery key is
    // made and granted, the rest of the devices by the catch-up pass at its
    // start (a library operation reaches no device).
    let enc = match rotation {
        Some((rotation, _)) => {
            let cert = new_cert.expect("a new key was certified");
            let n1 = &recovered.version.bump.context;
            let prepared = async {
                super::enc::ensure_own_delivery(pib, namespace).await?;
                super::enc::sealed(pib, n1, rotation, cert, &[]).await
            }
            .await;
            match prepared {
                Ok(prepared) => Some(super::enc::commit(pib, prepared).await),
                Err(e) => {
                    recovered.undo(pib);
                    return Err(e);
                }
            }
        }
        None => None,
    };
    super::stood::note_unread(pib_dir, namespace, &stood);
    Ok((recovered, enc, (told, stood), (own_keys, keys_otherwise)))
}

/// The person dismissed the kit-alone mark of `namespace` (the line the
/// kit recovered is theirs): its divergence is no longer reported. Whether
/// one was kept.
pub fn dismiss_kit_line(pib_dir: &Path, namespace: &Name) -> Result<bool, RootError> {
    Ok(ndn_cert::remove_kit_alone_mark(pib_dir, namespace)?)
}

/// On the root device of `namespace` (else the only namespace whose root
/// the PIB at `pib_dir` holds): certify again, with the namespace CA's key,
/// every key the held version revokes with a cut naming its public key
/// (CutKeyDigest) that this CA has not certified for it yet, from a
/// certificate of it with exactly that public key in `certificates` (ones
/// the operator vouches for, e.g. a device's certificate file) or stored in
/// the PIB ([`ndn_cert::recertify_cut_keys_in_pib`]) — what a compromised
/// recovery lists as held nowhere. Recorded in the CA's store: the CA serves
/// them from its next start. Keys still without such a certificate are
/// listed in [`CutKeyCertificates::unheld`], cuts naming no public key in
/// [`CutKeyCertificates::no_key_digest`]. Signs no version; the root is not
/// unlocked. A host shows the cuts ([`cut_keys`]) and asks before calling it.
pub async fn recertify(
    pib_dir: &Path,
    keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
    certificates: &[Certificate],
) -> Result<(Name, CutKeyCertificates), RootError> {
    let pib = super::open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "keys are re-certified")?;
    let namespace = root.context.namespace().clone();
    let done = recertify_cut_keys_in_pib(&pib, &namespace, certificates).await?;
    Ok((namespace, done))
}

/// The cuts re-certification on the root device of `namespace` (else the
/// only namespace whose root the PIB at `pib_dir` holds) considers — those
/// of keys the held version revokes that name something
/// ([`ndn_cert::revoked_cuts`]) — for a host to show before it asks to
/// [`recertify`]; with the namespace.
pub fn cut_keys(
    pib_dir: &Path,
    keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
) -> Result<(Name, Vec<RevocationCut>), RootError> {
    let pib = super::open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "keys are re-certified")?;
    let ctx = &root.context;
    let cuts = ndn_cert::revoked_cuts(ctx).cloned().collect();
    Ok((ctx.namespace().clone(), cuts))
}
