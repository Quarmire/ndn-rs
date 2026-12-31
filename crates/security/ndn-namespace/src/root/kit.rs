//! Recovery kits of a namespace ([`ndn_cert::recovery`]).
//!
//! A kit holds a separate **recovery key**, never a copy of the root. On the
//! root device, [`create`] makes the key (24 words shown once, a
//! passphrase-sealed file, or a key generated on a second YubiKey) and the
//! root — unlocked for this one signature — signs a new version listing it
//! as a recovery anchor; [`revoke`] signs a version without it, revoking its
//! key. Both hand the version to the running device that uses the same PIB
//! ([`super::device::hand_over`]). [`list`] and [`check`] read the held
//! context only and sign nothing.
//!
//! A kit recovers for everybody who follows the namespace only if it counts
//! (`docs/specs/trust-context.md` §5.2): one that the root adds beside another, or
//! after another, doesn't. So several are made at once ([`create_several`]), and a
//! new one is made with the old one in hand ([`KitsRequest::signed_by`]), which is
//! revoked after. [`list`] says which count and whether a new one would.
//!
//! A YubiKey kit is never made on the root's own token, nor over an
//! occupied slot unless the person says the slot's key is not needed
//! ([`ndn_cert::SlotGuard`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ndn_cert::report::code;
use ndn_cert::{
    FileKit, KitFormat, KitText, RecoverySeed, RootStore, SlotGuard, YubikeyKit,
    add_recovery_anchors, anchor_fingerprint, held_context, kit_anchor, recovery_anchor,
    remove_recovery_anchor, seal_file_kit,
};
use ndn_packet::Name;
use ndn_security::{KeyRole, Signer};

use super::collections::Told;
use super::device::{hand_over, not_taken, settle};
use super::end_keys::{Ending, ended_param, prepare};
use super::secret::{kit_secret, kit_words};
use super::{
    RootError, RunningDevice, SecretKind, SecretPurpose, SecretSource, VersionChange, open_pib,
    unlock_root,
};
use crate::admin::{HandedOver, NotTaken};

/// What `operation` the root device does, for `not-root-device`.
const KIT_WORK: &str = "recovery kits are made and revoked";

/// A kit to open: its words, a YubiKey (token and slot), or a kit file, by
/// its path or by what it holds.
#[derive(Debug, Clone)]
pub enum KitSpec {
    Words,
    Yubikey(YubikeyKit),
    File(PathBuf),
    Text(KitText),
}

impl KitSpec {
    pub fn format(&self) -> KitFormat {
        match self {
            KitSpec::Words => KitFormat::Words,
            KitSpec::Yubikey(_) => KitFormat::Yubikey,
            KitSpec::File(_) | KitSpec::Text(_) => KitFormat::File,
        }
    }

    /// The kit file, read; `None`: the kit is none.
    pub(crate) fn read(&self) -> Result<Option<FileKit>, RootError> {
        Ok(match self {
            KitSpec::File(path) => Some(FileKit::read(path)?),
            KitSpec::Text(text) => Some(FileKit::given(text)?),
            KitSpec::Words | KitSpec::Yubikey(_) => None,
        })
    }
}

/// An opened kit: its key and, for a YubiKey kit, its token's serial.
pub struct OpenedKit {
    pub signer: Arc<dyn Signer>,
    pub token: Option<u32>,
    /// A word or file kit's seed: a recovery imports its escrow key from
    /// it. Never handed out of the crate.
    pub(crate) seed: Option<RecoverySeed>,
}

/// Open the kit `spec` as the recovery key of `namespace`, its words,
/// passphrase or PIN asked for `purpose`. Nothing is signed.
pub async fn open_kit(
    spec: &KitSpec,
    namespace: &Name,
    purpose: SecretPurpose,
    secrets: &dyn SecretSource,
) -> Result<OpenedKit, RootError> {
    let read = spec.read()?;
    open_read_kit(spec, read.as_ref(), namespace, purpose, secrets).await
}

/// [`open_kit`], a file kit's file read already (`read`): what was read
/// once is what is opened, whatever the file holds now.
pub(crate) async fn open_read_kit(
    spec: &KitSpec,
    read: Option<&FileKit>,
    namespace: &Name,
    purpose: SecretPurpose,
    secrets: &dyn SecretSource,
) -> Result<OpenedKit, RootError> {
    Ok(match (spec, read) {
        (KitSpec::Words, _) => {
            let seed = kit_words(secrets, purpose).await?;
            OpenedKit {
                signer: Arc::new(seed.signer(namespace)),
                token: None,
                seed: Some(seed),
            }
        }
        (KitSpec::File(_) | KitSpec::Text(_), None) => {
            return Err(RootError::new(
                code::ROOT_LOCAL_FAILURE,
                "the kit file was not read before it was opened",
            )
            .with("error", "the kit file was not read before it was opened"));
        }
        (KitSpec::File(_) | KitSpec::Text(_), Some(kit)) => {
            if kit.namespace != *namespace {
                return Err(RootError::new(
                    code::KIT_OTHER_NAMESPACE,
                    "the kit recovers another namespace",
                )
                .with("path", kit.path().display())
                .with("kit", &kit.namespace)
                .with("namespace", namespace));
            }
            let passphrase = kit_secret(secrets, SecretKind::KitPassphrase, purpose, false).await?;
            let seed = kit.open(&passphrase)?;
            OpenedKit {
                signer: Arc::new(seed.signer(namespace)),
                token: None,
                seed: Some(seed),
            }
        }
        (KitSpec::Yubikey(kit), _) => {
            let pin = kit_secret(secrets, SecretKind::KitPin, purpose, false).await?;
            let (signer, serial) = kit.signer(namespace, &pin).await?;
            OpenedKit {
                signer,
                token: Some(serial),
                seed: None,
            }
        }
    })
}

/// The public key of an opened kit.
pub(crate) fn kit_public_key(kit: &OpenedKit) -> Result<bytes::Bytes, RootError> {
    kit.signer.public_key().ok_or_else(|| {
        RootError::new(
            code::ROOT_LOCAL_FAILURE,
            "the kit's key reports no public key",
        )
        .with("error", "the kit's key reports no public key")
    })
}

/// Where a new kit is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitLocation {
    /// The words, shown once ([`KitCreated::words`]).
    Words,
    /// A sealed file.
    File(PathBuf),
    /// Generated on a token, never leaving it.
    Yubikey { serial: u32, slot: String },
}

/// What [`create`] makes.
pub struct KitRequest {
    pub pib_dir: PathBuf,
    /// The process's keeper: an `os-keyring` root opens through it.
    pub keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    /// The namespace whose root signs; `None`: the only one whose root the
    /// PIB holds (several: `several-namespaces`, listing them).
    pub namespace: Option<Name>,
    pub format: KitFormat,
    /// A file kit: where to write it (never over an existing file).
    pub out: Option<PathBuf>,
    /// A YubiKey kit: its token and slot.
    pub yubikey: YubikeyKit,
    /// A YubiKey kit: generate even over a slot holding a key.
    pub replace_slot: bool,
    /// List an escrow key derived from the kit's seed (word and file kits
    /// only; off by default): whoever holds the kit can then open
    /// everything sealed to the person ([`super::enc::escrow_warning`]).
    pub escrow: bool,
}

/// A recovery kit made, and the version listing it.
pub struct KitCreated {
    pub namespace: Name,
    pub format: KitFormat,
    /// The recovery key.
    pub key: Name,
    /// Its anchor's fingerprint.
    pub fingerprint: [u8; 32],
    pub kit: KitLocation,
    /// A word kit's seed: [`RecoverySeed::to_words`] gives the 24 words to
    /// show once (zeroed on drop).
    pub words: Option<RecoverySeed>,
    /// A file kit's [`ndn_cert::KitPublic::recovers_alone`]; false for the others, which carry no copy.
    pub alone: bool,
    pub held_version: u64,
    /// The new version listing the kit (`held_version + 1`).
    pub version: u64,
    /// The root key that signed.
    pub root_key: Name,
    /// The keys to end carried into this version, each with its cut.
    pub ended: Ending,
    /// Where the version went, and the recovery kits it lists; Err
    /// (`hand-over-unknown`): whether the running device took it is not
    /// known — the kit is kept, as that version may still be taken.
    pub handed: Result<(HandedOver, usize), RootError>,
    /// The escrow key the version lists, when the kit was made with escrow.
    pub escrow: Option<Name>,
    /// The person encryption key's rotation (when the version ends a key).
    pub enc: Option<super::enc::EncRotated>,
    /// As [`super::revoke::Revoked::stood`].
    pub stood: super::stood::Stood,
}

/// One kit of [`create_several`]; its fields are [`KitRequest`]'s.
#[derive(Debug, Clone)]
pub struct NewKit {
    pub format: KitFormat,
    pub out: Option<PathBuf>,
    pub yubikey: YubikeyKit,
    pub replace_slot: bool,
    /// At most one, the first, may be.
    pub escrow: bool,
}

/// What [`create_several`] makes.
pub struct KitsRequest {
    pub pib_dir: PathBuf,
    /// As [`KitRequest::keeper`].
    pub keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    /// As [`KitRequest::namespace`].
    pub namespace: Option<Name>,
    pub kits: Vec<NewKit>,
    /// A kit there is already, which signs the version in the root's place, so
    /// that the new ones count as it does; the root then signs the same content as the version
    /// after it. `None`: the root signs.
    pub signed_by: Option<KitSpec>,
}

/// One of the kits made; its fields are [`KitCreated`]'s.
pub struct MadeKit {
    pub format: KitFormat,
    pub key: Name,
    pub fingerprint: [u8; 32],
    pub kit: KitLocation,
    pub words: Option<RecoverySeed>,
    pub alone: bool,
    pub escrow: Option<Name>,
}

/// Recovery kits made, and the one version listing them; its fields are
/// [`KitCreated`]'s.
pub struct KitsCreated {
    pub namespace: Name,
    pub kits: Vec<MadeKit>,
    /// Whether they recover for everybody who follows the namespace. If not, a
    /// recovery with one works on the device it is done on, and everybody else
    /// needs a new code or link after it.
    pub count: bool,
    pub held_version: u64,
    /// The newest version signed.
    pub version: u64,
    /// The key that signed the version listing them: the root's, or the kit's.
    pub signer: Name,
    /// Whether the newest version is the root's. A code, an invite and a link name the root as
    /// who signs it, so while it is a kit's none of them works, until the root signs one.
    pub root_signed: bool,
    pub ended: Ending,
    pub handed: Result<(HandedOver, usize), RootError>,
    pub enc: Option<super::enc::EncRotated>,
    /// As [`super::revoke::Revoked::stood`].
    pub stood: super::stood::Stood,
}

/// Make a recovery kit of the namespace `request` names (else of the only
/// one whose root the PIB of `request` holds), and a version listing it,
/// ending `ending` ([`super::end_keys::plan`]; checked before the kit is
/// made: `cut-refused`, `part` `ending`) in the same version.
/// Refusals before the root signs leave nothing behind; from then on
/// (`kit-not-added`) the kit file written is removed and nothing changed.
/// The other namespaces whose roots the PIB holds are not touched.
pub async fn create(
    request: KitRequest,
    ending: Ending,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<KitCreated, RootError> {
    let one = NewKit {
        format: request.format,
        out: request.out,
        yubikey: request.yubikey,
        replace_slot: request.replace_slot,
        escrow: request.escrow,
    };
    let request = KitsRequest {
        pib_dir: request.pib_dir,
        keeper: request.keeper,
        namespace: request.namespace,
        kits: vec![one],
        signed_by: None,
    };
    let mut made = create_several(request, ending, device, secrets).await?;
    let kit = made.kits.remove(0);
    Ok(KitCreated {
        namespace: made.namespace,
        format: kit.format,
        key: kit.key,
        fingerprint: kit.fingerprint,
        kit: kit.kit,
        words: kit.words,
        alone: kit.alone,
        held_version: made.held_version,
        version: made.version,
        root_key: made.signer,
        ended: made.ended,
        handed: made.handed,
        escrow: kit.escrow,
        enc: made.enc,
        stood: made.stood,
    })
}

/// A kit whose key is made, before it is listed.
struct Fresh {
    format: KitFormat,
    seed: Option<RecoverySeed>,
    kit: KitLocation,
    anchor: ndn_security::Certificate,
}

/// [`create`] several kits in one version, or with a kit there is already as
/// its signer.
pub async fn create_several(
    request: KitsRequest,
    ending: Ending,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<KitsCreated, RootError> {
    let KitsRequest {
        pib_dir,
        keeper,
        namespace,
        kits,
        signed_by,
    } = request;
    let bad = |why: &str| RootError::new(code::ROOT_BAD_REQUEST, why.to_owned()).with("error", why);
    if kits.is_empty() {
        return Err(bad("no kit is asked for"));
    }
    if kits.iter().skip(1).any(|k| k.escrow) {
        return Err(bad("only the first kit may be one with escrow"));
    }
    let escrow = kits[0].escrow;
    if escrow && kits[0].format == KitFormat::Yubikey {
        return Err(RootError::new(
            code::ESCROW_UNSUPPORTED_KIT,
            "a YubiKey kit holds no seed an escrow key derives from: make a word or file kit \
             with escrow, or this one without; nothing was made",
        )
        .with("format", "yubikey"));
    }
    let mut files: Vec<&PathBuf> = Vec::new();
    for kit in kits.iter().filter(|k| k.format == KitFormat::File) {
        let out = kit.out.as_ref().ok_or_else(|| {
            RootError::new(
                code::ROOT_BAD_REQUEST,
                "a file kit needs a path to write it to",
            )
            .with("error", "no kit file path")
        })?;
        if out.exists() || files.contains(&out) {
            return Err(RootError::new(
                code::KIT_FILE_EXISTS,
                "a file exists where the kit would be written",
            )
            .with("path", out.display()));
        }
        files.push(out);
    }
    let pib = open_pib(&pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace.as_ref(), KIT_WORK)?;
    let mut to_end = prepare(&pib_dir, &root, &ending)?;
    let ndn_cert::RootDevice {
        store,
        context: ctx,
        data: held_data,
    } = root;
    let namespace = store.namespace().clone();
    ndn_cert::judge_kits(&pib_dir, &ctx, &held_data)?;
    if escrow {
        if let Some(listed) = ctx.keys_with_role(KeyRole::ESCROW).next() {
            return Err(RootError::new(
                code::ESCROW_EXISTS,
                "the namespace lists an escrow key already: revoke the escrow kit first; nothing \
                 was made",
            )
            .with("escrow", listed));
        }
        if !super::enc::has_rule_g(&ctx) || super::enc::listed(&ctx).is_none() {
            return Err(RootError::new(
                code::ENC_SCHEMA_OUTDATED,
                "the namespace lists no encryption key yet: update its schema first; nothing was \
                 made",
            )
            .with("namespace", &namespace));
        }
    }
    let rotation = super::enc::rotation_for(&pib, &ctx, &to_end.keys).await?;

    // The old kit is opened first: with none of the new ones made if it can't be.
    let old_kit = match &signed_by {
        None => None,
        Some(spec) => {
            let purpose = SecretPurpose::SignVersion {
                change: VersionChange::AddKit {
                    namespace: namespace.clone(),
                },
                ending: ending.keys().iter().map(|(e, _)| e.key.clone()).collect(),
            };
            let kit = open_kit(spec, &namespace, purpose, secrets).await?;
            kit_anchor(&ctx, &kit_public_key(&kit)?)?;
            Some(kit)
        }
    };
    let signer_public = match &old_kit {
        Some(kit) => Some(kit_public_key(kit)?),
        None => {
            let root = ctx.anchor_for(store.key_name());
            root.map(|anchor| anchor.public_key)
        }
    };
    let count = signer_public.is_some_and(|by| ctx.kits().new_one_counts(&by));

    // Each recovery key: in memory (words, file) or on the token.
    let mut fresh: Vec<Fresh> = Vec::with_capacity(kits.len());
    for new in &kits {
        fresh.push(make_key(new, &namespace, &store, secrets).await?);
    }
    // The version names the grant set sealing the person key it lists to
    // the escrow key: after the rotation's first set, when it rotates.
    let anchor = &fresh[0].anchor;
    let escrowed = match (&fresh[0].seed, escrow) {
        (Some(seed), true) => {
            let (listed, after) = match &rotation {
                Some(r) => (
                    r.rotation.new_key.clone(),
                    super::enc::set_version(&r.rotation.grant_set).unwrap_or(0),
                ),
                None => (
                    super::enc::listed(&ctx).expect("checked above: a key is listed"),
                    0,
                ),
            };
            Some(
                super::enc::make_escrow(&pib, &namespace, seed, &anchor.public_key, &listed, after)
                    .await?,
            )
        }
        _ => None,
    };

    // A file kit is sealed with its passphrase before the root signs, and
    // written once the version listing it is signed — its lineage ends there
    // — before that version is handed over; removed again if the version
    // does not land: no anchor without its kit.
    let mut passphrases = Vec::with_capacity(fresh.len());
    for kit in &fresh {
        passphrases.push(match &kit.kit {
            KitLocation::File(_) => Some(
                kit_secret(
                    secrets,
                    SecretKind::KitPassphrase,
                    SecretPurpose::SealKit,
                    true,
                )
                .await?,
            ),
            _ => None,
        });
    }
    let not_added = |e: RootError| {
        let mut refused = RootError::wrapping(
            code::KIT_NOT_ADDED,
            "no recovery kit was added; the trust context is unchanged",
            e,
        );
        let removed = files.iter().filter(|out| std::fs::remove_file(out).is_ok());
        let removed: Vec<String> = removed.map(|out| out.display().to_string()).collect();
        if !removed.is_empty() {
            refused = refused.with("removed", removed.join(","));
        }
        refused
    };

    let new_enc = rotation.as_ref().map(|r| &r.cert);
    let told = Told::tell(device, &ctx, &to_end.keys, &mut to_end.cuts, new_enc)
        .await
        .map_err(not_added)?;
    let list = super::stood::of_version(device, &pib_dir, &ctx, &mut to_end).await;
    let signed = async {
        let change = VersionChange::AddKit {
            namespace: namespace.clone(),
        };
        let root = unlock_root(&store, secrets, change, &ending).await?;
        let stood = list.keep_for(&pib_dir, &namespace, &mut to_end);
        let by_a_kit = old_kit.is_some();
        let signer = match old_kit {
            Some(kit) => kit.signer,
            None => Arc::clone(&root),
        };
        let anchors: Vec<_> = fresh.iter().map(|kit| &kit.anchor).collect();
        let bump = add_recovery_anchors(
            signer.as_ref(),
            &held_data,
            &anchors,
            escrowed.as_ref().map(|e| &e.listing),
            &to_end,
            rotation.as_ref().map(|r| &r.rotation),
        )
        .await?;
        let by = signer.key_name().clone();
        let of_the_root = match by_a_kit {
            true => Some(ndn_cert::reissue_version(root.as_ref(), &bump.data).await?),
            false => None,
        };
        Ok::<_, RootError>((bump, by, of_the_root, stood))
    }
    .await;
    let (bump, signer, of_the_root, stood) = signed.map_err(not_added)?;
    let mut alone = vec![false; fresh.len()];
    for ((new, passphrase), alone) in fresh.iter().zip(&passphrases).zip(&mut alone) {
        let (KitLocation::File(out), Some(seed), Some(passphrase)) =
            (&new.kit, &new.seed, passphrase)
        else {
            continue;
        };
        let anchor = &new.anchor;
        let written = ndn_cert::kit_public(
            &pib_dir,
            &namespace,
            Some(&bump.data),
            &anchor.key_name(),
            &anchor.public_key,
        )
        .and_then(|public| {
            *alone = public.recovers_alone(&namespace);
            seal_file_kit(seed, anchor, &namespace, &public, passphrase)
        })
        .map_err(RootError::from)
        .and_then(|uri| {
            ndn_security::secure_fs::write_private(out, format!("{uri}\n")).map_err(|e| {
                RootError::new(
                    code::ROOT_LOCAL_FAILURE,
                    "the kit file could not be written",
                )
                .with("error", &e)
                .with("write", out.display())
                .caused_by(e)
            })
        });
        written.map_err(not_added)?;
    }
    drop(passphrases);
    let mut version = bump.context.version();
    let enc = match rotation {
        Some(rotation) => Some(super::enc::commit(&pib, rotation).await),
        None => None,
    };
    if let Some(escrowed) = &escrowed {
        super::enc::commit_escrow(&pib, &bump.context, escrowed).await;
    }
    let handed = hand_over(device, &pib_dir, &bump).await;
    told.handed(&handed);
    let handed = match handed {
        Ok(handed) => Ok((
            handed,
            bump.context
                .keys_with_role(KeyRole::RECOVERY_ANCHOR)
                .count(),
        )),
        Err(NotTaken::Refused(e)) => return Err(not_added(e)),
        // The version listing the kit may still be taken: the kit is kept,
        // so no anchor is left without its kit.
        Err(unknown) => {
            let keys = fresh.iter().map(|kit| kit.anchor.key_name().to_string());
            let mut params = vec![("key", keys.collect::<Vec<_>>().join(","))];
            params.extend(ended_param(&ending));
            Err(not_taken(unknown, version, ctx.version(), &params))
        }
    };
    let mut root_signed = of_the_root.is_none();
    if let (Ok(_), Some(next)) = (&handed, &of_the_root) {
        match hand_over(device, &pib_dir, next).await {
            Ok(_) => {
                version = next.context.version();
                root_signed = true;
            }
            Err(e) => {
                tracing::warn!(target: "security", %namespace, version = next.context.version(), error = ?e, "the kits are listed, but the version the root signed after it isn't known to be taken: no code, invite or link works until the root signs one");
            }
        }
    }
    let mut escrow = escrowed.map(|e| e.listing.key);
    let kits = fresh.into_iter().zip(alone).map(|(new, alone)| MadeKit {
        alone,
        format: new.format,
        key: new.anchor.key_name(),
        fingerprint: anchor_fingerprint(&new.anchor),
        kit: new.kit,
        words: new.seed.filter(|_| new.format == KitFormat::Words),
        escrow: escrow.take(),
    });
    Ok(KitsCreated {
        namespace,
        kits: kits.collect(),
        count,
        held_version: ctx.version(),
        version,
        signer,
        root_signed,
        ended: ending,
        handed,
        enc,
        stood,
    })
}

/// Have the root sign the newest version of `namespace` (else of the only one whose root the PIB
/// at `pib_dir` holds) once more, where a recovery kit signed it: the version it signed; `None`
/// when the newest is the root's, and then no secret is asked for. [`create_several`] and a
/// recovery end with such a version, so this has work only where one was stopped between its two
/// versions, or the second wasn't taken; and once where the newest lists another key under a kit's
/// name ([`ndn_cert::keys_under_kits_names`]), which ends it. Until then no code, invite or link
/// works: they name the root as who signs the newest version. For a host to call at its start, or
/// before it makes one.
pub async fn root_signs_newest(
    pib_dir: &std::path::Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<Option<u64>, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let ndn_cert::RootDevice {
        store,
        context,
        data,
    } = ndn_cert::root_device(&pib, namespace, KIT_WORK)?;
    let (_, by) = ndn_cert::open_signed_context(&data).map_err(|e| {
        RootError::new(
            code::HELD_CONTEXT_INVALID,
            "the stored version does not verify",
        )
        .with("namespace", context.namespace())
        .with("version", context.version())
        .caused_by(e)
    })?;
    // Or where it lists another key under a kit's name: what the root signs is without it.
    let namespace = context.namespace().clone();
    let change = if !ndn_cert::keys_under_kits_names(&context).is_empty() {
        VersionChange::EndKeyUnderKit { namespace }
    } else if context.has_key_role(&by.key_name(), KeyRole::RECOVERY_ANCHOR) {
        VersionChange::AddKit { namespace }
    } else {
        return Ok(None);
    };
    let root = unlock_root(&store, secrets, change, &Ending::none()).await?;
    let next = ndn_cert::reissue_version(root.as_ref(), &data).await?;
    drop(root);
    let version = next.context.version();
    let handed = hand_over(device, pib_dir, &next).await;
    settle(handed, version, context.version(), &[])?;
    Ok(Some(version))
}

/// Have the root sign one version that says which public keys the root device of `namespace` (else
/// of the only one whose root the PIB at `pib_dir` holds) has: the version it signed; `None` when
/// the newest says them ([`names_root_device_digests`]), and then no secret is asked for. Every
/// version the root signs says them, so this has work once, for a namespace whose newest version is
/// from before that. A recovery that has only the kit and the versions ends the lost device's key
/// by it, and only so can what that device made count again.
/// Bring a kit file up to date afterwards ([`ndn_cert::refresh_file_kit`]): its copy is asked first.
///
/// [`names_root_device_digests`]: ndn_security::SignedTrustContext::names_root_device_digests
pub async fn root_names_its_keys(
    pib_dir: &std::path::Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<Option<u64>, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, KIT_WORK)?;
    let digests = super::root_digests(pib_dir, &root)?;
    let held = &root.context;
    if (digests.iter()).all(|(key, digest)| held.key_digest(key) == Some(*digest)) {
        return Ok(None);
    }
    super::device::check_device(device, pib_dir).await?;
    let change = VersionChange::NameKeys {
        namespace: held.namespace().clone(),
    };
    let signer = unlock_root(&root.store, secrets, change, &Ending::none()).await?;
    let next = ndn_cert::bump_context_naming_keys(signer.as_ref(), &root.data, &digests).await;
    drop(signer);
    let Some(next) = next? else {
        return Ok(None);
    };
    let version = next.context.version();
    let handed = hand_over(device, pib_dir, &next).await;
    settle(handed, version, held.version(), &[])?;
    Ok(Some(version))
}
/// Make the key of the kit `new`: in memory, or on its token.
async fn make_key(
    new: &NewKit,
    namespace: &Name,
    store: &RootStore,
    secrets: &dyn SecretSource,
) -> Result<Fresh, RootError> {
    let (seed, signer, kit): (Option<RecoverySeed>, Arc<dyn Signer>, KitLocation) = match new.format
    {
        KitFormat::Words | KitFormat::File => {
            let seed = RecoverySeed::generate()?;
            let signer = Arc::new(seed.signer(namespace));
            let kit = match (&new.out, new.format) {
                (Some(out), KitFormat::File) => KitLocation::File(out.clone()),
                _ => KitLocation::Words,
            };
            (Some(seed), signer, kit)
        }
        KitFormat::Yubikey => {
            let purpose = SecretPurpose::CreateKit {
                namespace: namespace.clone(),
            };
            let pin = kit_secret(secrets, SecretKind::KitPin, purpose, false).await?;
            // Never on the root's own token (one lost token would lose both),
            // never over a slot's key unless it is said to be unneeded.
            let guard = SlotGuard {
                replace: new.replace_slot,
                not_on: store
                    .yubikey()
                    .map(|y| (y.serial, format!("the root of {namespace}"))),
            };
            let (signer, serial) = new.yubikey.generate(namespace, &pin, &guard).await?;
            let slot = new.yubikey.slot.clone();
            (None, signer, KitLocation::Yubikey { serial, slot })
        }
    };
    Ok(Fresh {
        format: new.format,
        seed,
        kit,
        anchor: recovery_anchor(signer).await?,
    })
}

/// One anchor of a held version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedAnchor {
    pub key: Name,
    /// A recovery kit's key, else a root's.
    pub recovery_kit: bool,
    pub fingerprint: [u8; 32],
    /// A recovery kit that recovers for everybody who follows the namespace.
    pub counts: bool,
}

/// The anchors of one held trust context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedContext {
    pub namespace: Name,
    pub version: u64,
    /// By key name.
    pub anchors: Vec<ListedAnchor>,
    /// The keys of the namespace's root device.
    pub root_device_keys: Vec<Name>,
    pub recovery_kits: usize,
    /// Whether a new kit would count that the root signs alone: only if there was
    /// none ever. Else the old one has to sign ([`KitsRequest::signed_by`]).
    pub new_kit_counts: bool,
}

/// The kits of the contexts a PIB holds.
#[derive(Debug, Clone, Default)]
pub struct KitList {
    pub contexts: Vec<ListedContext>,
    /// Stored contexts that could not be read: where, and why.
    pub skipped: Vec<(PathBuf, String)>,
}

/// The recovery kits (and roots) of every context the PIB at `pib_dir`
/// holds, or of `namespace` only.
pub fn list(pib_dir: &Path, namespace: Option<&Name>) -> Result<KitList, RootError> {
    let mut listed = KitList::default();
    for (path, read) in ndn_cert::read_stored_contexts(pib_dir)? {
        let (ctx, data) = match read {
            Ok(held) => held,
            Err(e) => {
                listed.skipped.push((path, e.to_string()));
                continue;
            }
        };
        if namespace.is_some_and(|ns| ns != ctx.namespace()) {
            continue;
        }
        ndn_cert::judge_kits(pib_dir, &ctx, &data)?;
        let kits = ctx.kits();
        let mut anchors: Vec<ListedAnchor> = ctx
            .anchors()
            .iter()
            .map(|a| {
                let anchor = a.value();
                let key = anchor.key_name();
                ListedAnchor {
                    recovery_kit: ctx.has_key_role(&key, KeyRole::RECOVERY_ANCHOR),
                    counts: kits.counts(&anchor.public_key),
                    fingerprint: anchor_fingerprint(anchor),
                    key,
                }
            })
            .collect();
        anchors.sort_by_key(|a| a.key.to_string());
        listed.contexts.push(ListedContext {
            namespace: ctx.namespace().clone(),
            version: ctx.version(),
            recovery_kits: anchors.iter().filter(|a| a.recovery_kit).count(),
            anchors,
            root_device_keys: ctx.keys_with_role(KeyRole::ROOT_DEVICE).cloned().collect(),
            new_kit_counts: kits.new_one_counts(&[]),
        });
    }
    Ok(listed)
}

/// A kit checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitChecked {
    pub namespace: Name,
    pub format: KitFormat,
    /// The kit's key: a recovery anchor of the held version.
    pub key: Name,
    pub version: u64,
}

/// Check that the kit `spec` opens and its key is a recovery anchor of the
/// held version of `namespace` (else the one a file kit names, else the only
/// one held). Nothing is signed.
pub async fn check(
    pib_dir: &Path,
    spec: &KitSpec,
    namespace: Option<&Name>,
    secrets: &dyn SecretSource,
) -> Result<KitChecked, RootError> {
    let read = spec.read()?;
    let named = namespace.or(read.as_ref().map(|kit| &kit.namespace));
    let namespace = match named {
        Some(namespace) => namespace.clone(),
        None => ndn_cert::kit_namespace(pib_dir)?,
    };
    let (ctx, _) = held_context(pib_dir, &namespace)?;
    let kit = open_read_kit(
        spec,
        read.as_ref(),
        &namespace,
        SecretPurpose::CheckKit {
            namespace: namespace.clone(),
        },
        secrets,
    )
    .await?;
    let key = kit_anchor(&ctx, &kit_public_key(&kit)?)?;
    Ok(KitChecked {
        namespace,
        format: spec.format(),
        key,
        version: ctx.version(),
    })
}

/// A kit revoked.
#[derive(Debug)]
pub struct KitRevoked {
    pub namespace: Name,
    pub key: Name,
    pub held_version: u64,
    pub version: u64,
    pub root_key: Name,
    /// The keys to end carried into this version, each with its cut.
    pub ended: Ending,
    pub handed_over: HandedOver,
    /// The person encryption key's rotation: revoking the escrow kit (or
    /// ending a key) rotates it.
    pub enc: Option<super::enc::EncRotated>,
    /// As [`super::revoke::Revoked::stood`].
    pub stood: super::stood::Stood,
    /// The recovery kits the new version lists.
    pub recovery_kits: usize,
}

/// Revoke the recovery kit `key` on the root device of `namespace` (else of
/// the namespace covering `key`, of those whose root the PIB at `pib_dir`
/// holds: `revoke-outside-namespace` when none does): a version without
/// it, revoking its key, and ending `ending` ([`super::end_keys::plan`]).
/// Refusals: `not-a-recovery-kit` (nothing signed), `cut-refused` (`part`
/// `ending`), the secret's, `version-not-taken` (nothing changed),
/// `hand-over-unknown` (params `key`, `ended` when keys were ended).
pub async fn revoke(
    pib_dir: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    key: &Name,
    namespace: Option<&Name>,
    ending: Ending,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<KitRevoked, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let root = match namespace {
        Some(_) => ndn_cert::root_device(&pib, namespace, KIT_WORK)?,
        None => match ndn_cert::root_device_covering(&pib, key, KIT_WORK)? {
            Some(root) => root,
            None => {
                let held: Vec<String> = RootStore::open_all(&pib)?
                    .iter()
                    .map(|s| s.namespace().to_string())
                    .collect();
                return Err(RootError::new(
                    code::REVOKE_OUTSIDE_NAMESPACE,
                    "the key is outside every namespace this device holds the root of; \
                     nothing was signed",
                )
                .with("name", key)
                .with("namespace", held.join(","))
                .with("operation", KIT_WORK));
            }
        },
    };
    if !root.context.has_key_role(key, KeyRole::RECOVERY_ANCHOR) {
        return Err(RootError::new(
            code::NOT_A_RECOVERY_KIT,
            "the key is no recovery kit of the held version; nothing was signed",
        )
        .with("key", key)
        .with("namespace", root.store.namespace())
        .with("version", root.context.version()));
    }
    let mut to_end = prepare(pib_dir, &root, &ending)?;
    let ndn_cert::RootDevice {
        store,
        context: ctx,
        data: held_data,
    } = root;
    let namespace = store.namespace().clone();
    // The escrow kit's end ends escrow: ndn-cert revokes its escrow key
    // (code 4 dropped) with the kit, so the person key rotates in this
    // version.
    let mut revoking = to_end.keys.clone();
    revoking.push(key.clone());
    if ctx.escrow_kit().as_ref() == Some(key)
        && let Some(escrow) = ctx.keys_with_role(KeyRole::ESCROW).next()
    {
        revoking.push(escrow.clone());
    }
    let rotation = super::enc::rotation_for(&pib, &ctx, &revoking).await?;
    let new_enc = rotation.as_ref().map(|r| &r.cert);
    let told = Told::tell(device, &ctx, &to_end.keys, &mut to_end.cuts, new_enc).await?;
    let list = super::stood::of_version(device, pib_dir, &ctx, &mut to_end).await;
    let root = unlock_root(
        &store,
        secrets,
        VersionChange::RevokeKit { key: key.clone() },
        &ending,
    )
    .await?;
    let stood = list.keep_for(pib_dir, ctx.namespace(), &mut to_end);
    let bump = remove_recovery_anchor(
        root.as_ref(),
        &held_data,
        key,
        &to_end,
        rotation.as_ref().map(|r| &r.rotation),
    )
    .await;
    drop(root);
    let bump = bump?;
    let version = bump.context.version();
    let enc = match rotation {
        Some(rotation) => Some(super::enc::commit(&pib, rotation).await),
        None => None,
    };
    let mut params = vec![("key", key.to_string())];
    params.extend(ended_param(&ending));
    let handed = hand_over(device, pib_dir, &bump).await;
    told.handed(&handed);
    let handed_over = settle(handed, version, ctx.version(), &params)?;
    Ok(KitRevoked {
        namespace,
        key: key.clone(),
        held_version: ctx.version(),
        version,
        root_key: store.key_name().clone(),
        ended: ending,
        handed_over,
        enc,
        stood,
        recovery_kits: bump
            .context
            .keys_with_role(KeyRole::RECOVERY_ANCHOR)
            .count(),
    })
}
