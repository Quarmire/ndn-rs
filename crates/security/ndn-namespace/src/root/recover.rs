//! Making a replacement device the root device of a namespace whose root
//! device is lost, with a recovery kit ([`ndn_cert::recovery`]) — also on a
//! device that holds nothing of the person yet.
//!
//! On the replacement device, its running device (the one that uses the
//! PIB recovered into):
//!
//! 1. **The newest version** ([`RecoverRequest::from`]), routed first toward
//!    the endpoints given (the person's Hub, a file kit's `Endpoints`):
//!    - a device holding the namespace refreshes it by name
//!      ([`crate::admin::newest_of`]). Recovering from an older version
//!      than the namespace serves would fork it, so a failed refresh stops
//!      here; when nothing answers, the person may vouch that the held
//!      version is the newest (`from_held`);
//!    - a device holding none adopts it from the network
//!      ([`RecoverFrom::Network`]): a self-certifying namespace by its name
//!      (a word kit's namespace line), any other with a file kit's expected
//!      fingerprint (`kit-needs-anchor-link` without one). The newest then
//!      came from the endpoints given alone, so the recovery **jumps**: the
//!      kit signs `M + 64` ([`JUMP`]), a holder of a version the endpoints
//!      withheld taking it directly. A file kit's version is a floor
//!      (`kit-newer-than-network`) and its lineage must be the one fetched
//!      (`genesis-fork`);
//!    - nothing answering, with [`RecoverFrom::NetworkElseKit`] and the
//!      person's yes (`from_held`): a file kit carrying its lineage
//!      (`kit-alone-needs-file-kit` for words, `kit-without-lineage` for an
//!      old file kit) is adopted offline from that lineage, and the recovery
//!      is compromised, keeps nothing but the kit used and jumps to
//!      `V_kit + 64`; a kit-alone mark ([`ndn_cert::KitAloneMark`]) is kept,
//!      so a refresh that meets another line of the namespace says so
//!      (`kit-line-diverged`, [`crate::refresh`]).
//!
//!    Any refusal after the device adopted the namespace here forgets it
//!    again: a failed attempt leaves the device as empty as it was.
//! 2. **The kit**: its key must be a recovery anchor of that version (which
//!    must verify under its own anchors), else nothing is signed.
//! 3. **The new root device** ([`ndn_cert::recover_namespace_in_pib`]): a
//!    new root in the store chosen (never on the kit's token), a new CA key
//!    and admin identity, version `N+1` (or the jump's) signed by the
//!    recovery key — the old root kept as an anchor (destroyed) or removed
//!    and revoked with the old root device's keys and every kit but the one
//!    used and those kept (compromised) — and the version after it, the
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
//! ([`ndn_cert::RecoveryVersion::dropped_cuts`]). With the old root
//! compromised, `N+1` may add a cut for each key it newly revokes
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
    CutFile, CutKeyCertificates, FileKit, GivenCut, KitAloneMark, NewRootStore, OldRoot,
    RecoveredNamespace, RootStore, anchor_fingerprint, kit_anchor, read_stored_context,
    recertify_cut_keys_in_pib, recover_namespace_in_pib,
};
use ndn_packet::Name;
use ndn_security::{Certificate, FilePib, RevocationCut};
use ndn_trust_envelope::TrustEnvelope;

use super::device::{Adoption, DeviceSession, hand_over, not_taken, session_on};
use super::init::{RootStoreChoice, absolute, anchor_link, new_root_store};
use super::kit::{KitSpec, kit_namespace, kit_public_key, open_kit};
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
    /// answered and was refused), and the person said yes (`from_held`),
    /// from a file kit's own copy of the namespace.
    NetworkElseKit { endpoints: Vec<SocketAddr> },
}

impl RecoverFrom {
    fn endpoints(&self) -> &[SocketAddr] {
        match self {
            RecoverFrom::Held => &[],
            RecoverFrom::Network { endpoints } | RecoverFrom::NetworkElseKit { endpoints } => {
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
    /// Nothing answered: the file kit's own copy, its version `v_kit`, its
    /// lineage written at `written_secs` (Unix seconds); the kit signed
    /// `jumped_to` (`v_kit + 64`), compromised, keeping nothing else.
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
    /// The old root; a recovery from the kit's own copy is compromised
    /// whatever this says.
    pub old_root: OldRoot,
    /// With the old root compromised: the other kits to keep (none from
    /// the kit's own copy).
    pub kept_kits: Vec<Name>,
    /// With the old root compromised: the cut files of some of the keys
    /// `N+1` newly revokes (the old root's, the old root device's, the kits
    /// not kept), at most one per key, each with when the person says the
    /// key was lost: it must be bounded at or before then and carry its
    /// manifest or its tips (a cut with ranges, its whole manifest;
    /// [`ndn_cert::CutFile::check_bound`],
    /// [`ndn_cert::CutFile::check_manifest`]; `cut-refused` otherwise). None
    /// from the kit's own copy.
    pub cuts: Vec<GivenCut>,
    /// Where the newest version comes from.
    pub from: RecoverFrom,
    /// Nothing answers: the person vouches — for the held version, that no
    /// newer one exists; with [`RecoverFrom::NetworkElseKit`] and nothing
    /// held, for the kit's own copy (its date and version shown).
    pub from_held: bool,
    pub root: RootStoreChoice,
    /// With the old root compromised: whether the keys `N+1` revokes with a
    /// cut are certified again by the new CA, asked once `N+1` is taken.
    pub recertify: Recertify,
    /// The process's OS keychain (as [`super::init::InitRequest::keeper`]).
    pub keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    /// Where the PIB keeps new keys (as [`super::init::InitRequest::key_store`]).
    pub key_store: Option<ndn_security::KeyStore>,
}

/// The question a compromised recovery asks before certifying the keys
/// revoked with a cut again: shown the cuts `N+1` carries, `true` certifies.
pub type AskRecertify = Box<dyn Fn(&[RevocationCut]) -> bool + Send + Sync>;

/// Whether a compromised recovery certifies the keys revoked with a cut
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
    /// The old root (its certificates stay valid).
    OldRoot,
}

/// What a key `N+1` revokes was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedKind {
    /// A recovery kit not kept.
    UnkeptKit,
    OldRoot,
    /// A key of the old root device.
    OldRootDeviceKey,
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
    /// With the old root compromised: the keys revoked with a cut certified
    /// again by the new CA (recorded in its store), or why not — `None`
    /// when the person did not confirm it (or the old root was destroyed).
    pub recertified: Option<Result<CutKeyCertificates, RootError>>,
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
/// recovery from the network needs the namespace line.
fn namespace_of(
    named: Option<Name>,
    kit: &KitSpec,
    file_kit: Option<&FileKit>,
    from: &RecoverFrom,
    pib_dir: &Path,
) -> Result<Name, RootError> {
    if let Some(named) = named {
        return Ok(named);
    }
    if let Some(file_kit) = file_kit {
        return Ok(file_kit.namespace.clone());
    }
    if *from == RecoverFrom::Held {
        return kit_namespace(None, Some(kit), pib_dir);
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
        old_root,
        kept_kits,
        cuts,
        from,
        from_held,
        root: root_choice,
        recertify: recertify_choice,
        keeper,
        key_store,
    } = request;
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
    let file_kit = match &kit {
        KitSpec::File(path) => Some(FileKit::read(path)?),
        _ => None,
    };
    let namespace = namespace_of(namespace, &kit, file_kit.as_ref(), &from, &pib_dir)?;
    let record = new_keys_store(&pib_dir, keeper.as_deref(), key_store)?;
    let pib = create_pib(&pib_dir, keeper.clone(), record)?;
    no_root_here(&pib_dir, &namespace, RootStore::open_for(&pib, &namespace)?)?;

    // 1. The newest version — from the running device that uses this PIB,
    //    which is also the one the new versions go to. Routed toward the
    //    endpoints given, else a file kit's own `Endpoints`.
    let session = session_on(device, &pib_dir).await?;
    let from = match (from, &file_kit) {
        (RecoverFrom::Network { endpoints }, Some(k)) if endpoints.is_empty() => {
            RecoverFrom::Network {
                endpoints: k.public.endpoints.clone(),
            }
        }
        (RecoverFrom::NetworkElseKit { endpoints }, Some(k)) if endpoints.is_empty() => {
            RecoverFrom::NetworkElseKit {
                endpoints: k.public.endpoints.clone(),
            }
        }
        (from, _) => from,
    };
    if !from.endpoints().is_empty()
        && let Err(e) = session.route(&namespace, from.endpoints()).await
    {
        // No Hub endpoint linked: the kit's own copy may still be asked for,
        // once the device's own routes answer nothing either.
        if !matches!(from, RecoverFrom::NetworkElseKit { .. }) {
            return Err(e);
        }
    }
    let start = newest(
        &*session,
        &pib_dir,
        &namespace,
        &from,
        from_held,
        &kit,
        file_kit.as_ref(),
    )
    .await?;
    let adopted_here = start.adopted_here;
    let forget = |e: RootError| forget_if(adopted_here, &*session, &namespace, e);
    let kit_alone = matches!(start.source, NewestSource::Kit { .. });
    let (old_root, kept_kits, at) = match &start.source {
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
            (OldRoot::Compromised, Vec::new(), Some(*jumped_to))
        }
        NewestSource::Network { jumped_to, .. } => (old_root, kept_kits, *jumped_to),
        NewestSource::Vouched { .. } => (old_root, kept_kits, None),
    };
    let prepared = prepare(
        &pib,
        &pib_dir,
        &namespace,
        start.version,
        &kit,
        secrets,
        root_choice,
        keeper.as_deref(),
        &device_name,
        old_root,
        &kept_kits,
        &cuts,
        at,
        &cut_files,
    )
    .await;
    let recovered = match prepared {
        Ok(recovered) => recovered,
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
    let handed = match hand_over(device, &pib_dir, &recovered.version.bump).await {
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
                return Err(e);
            }
            recovered.undo(&pib);
            if kit_alone && let Err(e) = ndn_cert::remove_kit_alone_mark(&pib_dir, &namespace) {
                tracing::warn!(target: "security", %namespace, error = %e, "the kit-alone mark of a recovery not taken was not removed");
            }
            return Err(forget(e).await);
        }
    };
    drop(session);
    // N+1 is the namespace's from here on: nothing is undone any more. N+2
    // makes the new root the signer of the newest version.
    let root_handed = hand_over(device, &pib_dir, &recovered.root_version).await;
    // N+1 is taken: with the old root compromised, the keys it revokes with
    // a cut are certified again by the new CA — once the person has seen
    // the cuts carried and confirmed.
    let cut_keys = v_cuts(&recovered);
    let confirmed = old_root == OldRoot::Compromised
        && !cut_keys.is_empty()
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
            } else if v.kept_kits.contains(&key) {
                AnchorKind::RecoveryKit
            } else {
                AnchorKind::OldRoot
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
            } else {
                RevokedKind::OldRootDeviceKey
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
    let fingerprint = file_kit.and_then(|k| k.public.fingerprint);
    if !self_certifying && fingerprint.is_none() {
        return Err(RootError::new(
            code::KIT_NEEDS_ANCHOR_LINK,
            "nothing checks a version of this namespace fetched for the kit: its name does not \
             certify it, and the kit carries no expected fingerprint. Use your file kit, or \
             adopt the namespace with its anchor link first",
        )
        .with("namespace", namespace)
        .with("format", kit.format()));
    }
    let adopted = session
        .adopt(&Adoption::Network {
            namespace,
            fingerprint,
        })
        .await;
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
                return Err(forget_adopted(session, namespace, e).await);
            }
            return Ok(start);
        }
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
    let Some(v_kit) = file_kit.v_kit() else {
        return Err(RootError::wrapping(
            code::KIT_WITHOUT_LINEAGE,
            "nothing of the namespace answered, and this kit file carries no copy of the \
             namespace (made before kits carried one): connect this device to your Hub or \
             another of your devices, then retry; refresh the kit file from a device when you \
             have one",
            unreachable,
        )
        .with("namespace", namespace));
    };
    if !from_held {
        return Err(RootError::wrapping(
            code::NEWEST_UNCONFIRMED,
            "nothing of the namespace answered: recovering from the kit's own copy replaces \
             newer changes and needs your devices paired again; say yes to it, or connect this \
             device to your Hub or another of your devices, then retry",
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
        ));
    }
    let version = session
        .adopt(&Adoption::Lineage {
            namespace,
            fingerprint,
            lineage: &file_kit.public.lineage,
        })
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

/// A file kit's version is a floor of the newest fetched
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
            "what answered serves an older version than the kit's own: it is behind, or \
             withholds the newest. Try another source (your Hub, another of your devices)",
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

/// Undo an adoption this recovery made, refused by `e`: the device forgets
/// the namespace; when it cannot, the refusal says so (`not_forgotten`).
async fn forget_adopted(session: &dyn DeviceSession, namespace: &Name, e: RootError) -> RootError {
    match session.forget(namespace).await {
        Ok(()) => e,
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
    namespace: &Name,
    e: RootError,
) -> RootError {
    if adopted {
        forget_adopted(session, namespace, e).await
    } else {
        e
    }
}

/// Steps 2 and 3, from the stored version `version` the device holds.
#[allow(
    clippy::too_many_arguments,
    reason = "the recovery's inputs, passed on from its one caller"
)]
async fn prepare(
    pib: &FilePib,
    pib_dir: &Path,
    namespace: &Name,
    version: u64,
    kit: &KitSpec,
    secrets: &dyn SecretSource,
    root_choice: RootStoreChoice,
    keeper: Option<&dyn ndn_security::SecretKeeper>,
    device_name: &str,
    old_root: OldRoot,
    kept_kits: &[Name],
    cuts: &[RevocationCut],
    at: Option<u64>,
    cut_files: &[CutFile],
) -> Result<RecoveredNamespace, RootError> {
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
    let opened = open_kit(
        kit,
        namespace,
        SecretPurpose::Recover {
            namespace: namespace.clone(),
        },
        secrets,
    )
    .await?;
    kit_anchor(&held, &kit_public_key(&opened)?)?;

    // 3. The new root device: never on the kit's token, which must sign
    //    N+1 after the new root exists.
    let mut root = new_root_store(&root_choice, secrets, keeper).await?;
    if let (NewRootStore::YubikeyPiv { guard, .. }, Some(serial)) = (&mut root, opened.token) {
        guard.not_on = Some((serial, "the recovery kit used here".to_string()));
    }
    let recovered = recover_namespace_in_pib(
        pib,
        &held_data,
        opened.signer.as_ref(),
        device_name,
        old_root,
        kept_kits,
        cuts,
        &root,
        at,
    )
    .await;
    // Both keys signed what they sign here: drop them now.
    drop(root);
    drop(opened);
    let recovered = recovered?;
    // The cuts' manifest packets go beside the contexts before N+1 is
    // handed over, so the running device serves them with it.
    for file in cut_files {
        if let Err(e) = super::revoke::store_manifest(pib_dir, namespace, file) {
            recovered.undo(pib);
            return Err(e);
        }
    }
    Ok(recovered)
}

/// The person dismissed the kit-alone mark of `namespace` (the line the
/// kit recovered is theirs): its divergence is no longer reported. Whether
/// one was kept.
pub fn dismiss_kit_line(pib_dir: &Path, namespace: &Name) -> Result<bool, RootError> {
    Ok(ndn_cert::remove_kit_alone_mark(pib_dir, namespace)?)
}

/// The cuts of keys `N+1` revokes (what re-certification considers).
fn v_cuts(recovered: &RecoveredNamespace) -> Vec<RevocationCut> {
    let ctx = &recovered.version.bump.context;
    ctx.revocation_cuts()
        .iter()
        .filter(|c| ctx.revocations().contains(c.key()))
        .cloned()
        .collect()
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
/// of keys the held version revokes — for a host to show before it asks to
/// [`recertify`]; with the namespace.
pub fn cut_keys(
    pib_dir: &Path,
    keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
) -> Result<(Name, Vec<RevocationCut>), RootError> {
    let pib = super::open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "keys are re-certified")?;
    let ctx = &root.context;
    let cuts = ctx
        .revocation_cuts()
        .iter()
        .filter(|c| ctx.revocations().contains(c.key()))
        .cloned()
        .collect();
    Ok((ctx.namespace().clone(), cuts))
}
