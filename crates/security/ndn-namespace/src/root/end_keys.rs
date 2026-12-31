//! Ending, on the root device, the keys whose authority over Data has ended
//! but which no version revokes yet ([`ndn_cert::ending_keys`]): keys the
//! CA's record alone revokes, lapsed keys of a role the trust context lists
//! in `DataRequiresCut` (every role, in a context `ndn-fwd init` makes; an
//! older one lists `guest` alone) and keys replaced by a newer key of the
//! same device identity.
//!
//! [`pending`] lists them, read from the PIB (the namespace CA's issued
//! certificates and revocation record, and the held version), each with
//! the moment its authority ended, by the same rule as the devices list
//! ([`ndn_cert::devices::revoked_here`]). Nothing is queued: a key leaves
//! the list once a version revokes
//! it. [`plan`] matches the cut files given (one per key, written by the
//! root's data layer: its `cut <key> <file> --held-before <when>`) to them —
//! each bounded at or before its key's end, with its manifest or its tips — and
//! [`end`] signs ONE version revoking every key that has its cut, with its
//! cut beside it, and hands it over. A key without a cut file is never
//! revoked here: a cut is added only with its key's revocation, so revoking
//! without one would refuse forever what the key published honestly; it is
//! listed instead. Meanwhile a lapsed key fails closed by itself (its Data
//! is refused once no certificate of it is valid by the reader's clock),
//! while a replaced key, or one the CA's record alone revokes, keeps
//! signing accepted Data until it is ended (or, for a listed role, until
//! its certificate lapses).
//!
//! The running device never unlocks the root, and the data layer runs
//! beside it, so ending keys is a root operation like any other: a host
//! proposes it whenever the root is used (and in its status), and an owner
//! whose root unlocks without a secret (OS keychain, plain file) may run it
//! unattended from a timer, with the cut files the data layer writes.

use std::path::Path;
use std::sync::Arc;

use ndn_cert::devices::RevokedHere;
use ndn_cert::report::code;
use ndn_cert::{
    BumpError, CutFile, EndingKey, FileCaStore, KeysToEnd, Role, RootDevice, ca_dir, check_cuts,
    ending_keys, load_persisted_contexts,
};
use ndn_packet::Name;
use ndn_security::{Certificate, FilePib, Keyring, SecretKeeper};

use super::revoke::{sign_revoking, store_manifest};
use super::{RootError, RunningDevice, SecretSource, VersionChange, open_pib};
use crate::admin::HandedOver;

/// The keys of one namespace whose authority ended and that its held
/// version does not revoke.
#[derive(Debug, Clone)]
pub struct Pending {
    pub namespace: Name,
    /// The held version.
    pub version: u64,
    /// The device roles the held version lists in `DataRequiresCut`, sorted:
    /// the roles whose lapsed keys' Data is refused (and whose lapsed keys
    /// are listed in `ending`). A context made before every role was listed
    /// lists fewer.
    pub data_requires_cut: Vec<String>,
    pub ending: Vec<EndingKey>,
}

/// What a host says of a held root context that lists fewer than every
/// device role in `DataRequiresCut`: such a context was made before
/// `ndn-fwd init` listed every role, and a context is root-signed data that
/// nothing rewrites, so the owner is told the one command that does. `None`
/// when `listed` (the roles the held version lists) holds every role.
pub fn data_requires_cut_notice(namespace: &Name, listed: &[String]) -> Option<String> {
    if Role::ALL
        .iter()
        .all(|role| listed.iter().any(|l| l == role.as_str()))
    {
        return None;
    }
    let every = Role::ALL.map(Role::as_str).join(",");
    let refused = if listed.is_empty() {
        "for no role".to_string()
    } else {
        format!("only for roles {}", listed.join(","))
    };
    Some(format!(
        "{namespace}: Data of lapsed keys is refused {refused}; to refuse it for every role, \
         run on the root device: ndn-fwd schema data-requires-cut {every} --namespace {namespace}"
    ))
}

/// A key in a device's own PIB whose certificate lapsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnLapse {
    pub key: Name,
    /// The latest NotAfter of its certificates (ms since the Unix epoch).
    pub not_after: u64,
}

/// The keys in the PIB at `pib_dir` (a relay's or member's as much as a root
/// device's) whose device role a held trust context lists in
/// `DataRequiresCut` and none of whose certificates is valid at `now` (ms
/// since the Unix epoch): every node refuses the Data they sign until they
/// are enrolled again, and nothing but this says so on the device itself.
pub fn lapsed_own_keys(
    pib_dir: &Path,
    keeper: Option<Arc<dyn SecretKeeper>>,
    now: u64,
) -> Result<Vec<OwnLapse>, RootError> {
    let Ok(pib) = FilePib::open(pib_dir, keeper) else {
        return Ok(Vec::new());
    };
    let local = |what: &'static str, e: &dyn std::fmt::Display| {
        RootError::new(code::ROOT_LOCAL_FAILURE, what)
            .with("error", e)
            .with("read", pib_dir.display())
    };
    let keyring = Keyring::new();
    load_persisted_contexts(pib_dir, &keyring)
        .map_err(|e| local("the held contexts could not be read", &e))?;
    let now_ns = now.saturating_mul(1_000_000);
    let mut lapsed = Vec::new();
    for key in pib
        .list_keys()
        .map_err(|e| local("the PIB's keys could not be listed", &e))?
    {
        if !keyring.context_for(&key).requires_cut_for(&key) {
            continue;
        }
        let certs = pib
            .certs(&key)
            .map_err(|e| local("the key's certificates could not be read", &e))?;
        if certs.iter().any(|c| c.is_valid_at(now_ns)) {
            continue;
        }
        if let Some(latest) = certs.iter().map(|c| c.valid_until).max() {
            lapsed.push(OwnLapse {
                key,
                not_after: latest / 1_000_000,
            });
        }
    }
    lapsed.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(lapsed)
}

/// What the PIB at `pib_dir` knows of the namespace CA's record (empty when
/// it holds no CA directory).
pub(super) struct CaRecord {
    /// The certificates of the device keys of the namespace: what the CA
    /// issued, as recorded in its store, and the root device's own admin
    /// certificate, which `init` writes beside the store
    /// ([`ndn_cert::namespace::DEVICE_CERT_FILE`]) without recording it there.
    pub issued: Vec<Certificate>,
    /// Those and the CA's own certificate: what issuer chains are walked
    /// through.
    issuers: Vec<Certificate>,
    /// The certificates the CA's store records as revoked.
    revoked: Vec<Name>,
}

impl CaRecord {
    /// The digest of the public key the CA certified for `key`, when it still keeps a
    /// certificate of it.
    pub(super) fn key_digest(&self, key: &Name) -> Option<[u8; 32]> {
        ndn_cert::one_key_digest(self.issued.iter().filter(|c| c.key_name() == *key))
    }

    /// What revokes a certificate besides `ctx`'s entries for it or its
    /// key: `ctx` revoking a key on its issuer chain, else the CA's record
    /// revoking it or any certificate of its key.
    pub(super) fn revoked_here<'a>(
        &'a self,
        ctx: &'a ndn_security::SignedTrustContext,
    ) -> impl Fn(&Certificate) -> Option<RevokedHere> + 'a {
        move |cert: &Certificate| {
            let chain = ndn_cert::ca::issuer_chain_through(cert, |locator| {
                let key = ndn_security::cert_name::key_name_of(locator);
                self.issuers
                    .iter()
                    .find(|c| &*c.name == locator)
                    .or_else(|| self.issuers.iter().find(|c| c.key_name() == key))
                    .cloned()
            });
            let key = cert.key_name();
            let by_ca = self
                .revoked
                .iter()
                .any(|r| *r == *cert.name || ndn_security::cert_name::key_name_of(r) == key);
            ndn_cert::devices::revoked_here(ctx, &chain, by_ca)
        }
    }
}

/// The CA's record of `namespace` as the PIB at `pib_dir` keeps it.
pub(super) fn ca_record(pib_dir: &Path, namespace: &Name) -> Result<CaRecord, RootError> {
    let dir = ca_dir(pib_dir, namespace);
    if !dir.is_dir() {
        return Ok(CaRecord {
            issued: Vec::new(),
            issuers: Vec::new(),
            revoked: Vec::new(),
        });
    }
    let loaded = FileCaStore::open(&dir)
        .and_then(|store| ndn_cert::CaStore::load(&store))
        .map_err(|e| {
            RootError::new(code::ROOT_LOCAL_FAILURE, "the CA's store cannot be read")
                .with("dir", dir.display())
                .caused_by(e)
        })?;
    let mut issued: Vec<Certificate> = loaded
        .issued
        .iter()
        .filter_map(|(_, wire)| ndn_cert::ca::deserialize_cert(wire))
        .collect();
    let read = |file: &str, what: &'static str| -> Result<Option<Certificate>, RootError> {
        let path = dir.join(file);
        match std::fs::read(&path) {
            Ok(wire) => Ok(ndn_cert::ca::deserialize_cert(&wire)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(RootError::new(code::ROOT_LOCAL_FAILURE, what)
                .with("file", path.display())
                .caused_by(e)),
        }
    };
    issued.extend(read(
        ndn_cert::namespace::DEVICE_CERT_FILE,
        "the root device's certificate cannot be read",
    )?);
    let mut issuers = issued.clone();
    issuers.extend(read(
        ndn_cert::namespace::CA_CERT_FILE,
        "the CA's certificate cannot be read",
    )?);
    let revoked = loaded
        .revoked
        .iter()
        .filter_map(|uri| uri.parse().ok())
        .collect();
    Ok(CaRecord {
        issued,
        issuers,
        revoked,
    })
}

/// The keys the CA's record revokes (key names) and the device keys
/// pending their end under `ctx` at `now`, from the record the PIB at
/// `pib_dir` keeps of `ctx`'s namespace: what a grant of the person
/// encryption key never goes to. A record that cannot be read refuses.
pub(super) fn revoked_or_ending(
    pib_dir: &Path,
    ctx: &ndn_security::SignedTrustContext,
    now: u64,
) -> Result<(Vec<Name>, Vec<Name>), RootError> {
    let record = ca_record(pib_dir, ctx.namespace())?;
    let ending = ending_keys(ctx, &record.issued, &record.revoked_here(ctx), now)
        .into_iter()
        .map(|e| e.key)
        .collect();
    let revoked = record
        .revoked
        .iter()
        .map(ndn_security::cert_name::key_name_of)
        .collect();
    Ok((revoked, ending))
}

fn pending_of(pib_dir: &Path, root: &RootDevice, now: u64) -> Result<Pending, RootError> {
    let namespace = root.context.namespace().clone();
    let record = ca_record(pib_dir, &namespace)?;
    Ok(Pending {
        ending: ending_keys(
            &root.context,
            &record.issued,
            &record.revoked_here(&root.context),
            now,
        ),
        version: root.context.version(),
        data_requires_cut: root.context.data_requires_cut().to_vec(),
        namespace,
    })
}

/// The keys to end of `namespace` (else the only namespace whose root the
/// PIB at `pib_dir` holds) at `now` (ms since the Unix epoch).
pub fn pending(
    pib_dir: &Path,
    keeper: Option<Arc<dyn SecretKeeper>>,
    namespace: Option<&Name>,
    now: u64,
) -> Result<Pending, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "keys are ended")?;
    pending_of(pib_dir, &root, now)
}

/// The keys to end of every namespace whose root the PIB at `pib_dir`
/// holds, at `now`: what a host lists after any root operation and in its
/// status. A PIB holding no root lists none.
pub fn pending_all(
    pib_dir: &Path,
    keeper: Option<Arc<dyn SecretKeeper>>,
    now: u64,
) -> Result<Vec<Pending>, RootError> {
    let Ok(pib) = FilePib::open(pib_dir, keeper) else {
        return Ok(Vec::new());
    };
    let stores = ndn_cert::RootStore::open_all(&pib).map_err(RootError::from)?;
    let mut all = Vec::new();
    for store in stores {
        let root = ndn_cert::root_device(&pib, Some(store.namespace()), "keys are ended")?;
        all.push(pending_of(pib_dir, &root, now)?);
    }
    Ok(all)
}

/// Keys to end, each with its cut file, as [`plan`] checked them against
/// one held version: what a root operation carries into the one version it
/// signs (refused unless that is the version it follows). Made only by
/// [`plan`], or [`Ending::none`].
#[derive(Debug, Clone, Default)]
pub struct Ending {
    /// The namespace and held version planned against; `None` for none.
    planned_on: Option<(Name, u64)>,
    keys: Vec<(EndingKey, CutFile)>,
}

impl Ending {
    /// No key to end: the operation's version is what it is without it.
    pub fn none() -> Self {
        Self::default()
    }

    /// Each key to end, with the cut file whose cut is signed beside it.
    pub fn keys(&self) -> &[(EndingKey, CutFile)] {
        &self.keys
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Without the key `cut_of`, when given: the revocation's own cut is
    /// for that key, and a key has one cut. A key the revocation names
    /// without a cut of its own keeps the ending's.
    pub(super) fn without_cut_of(mut self, cut_of: Option<&Name>) -> Self {
        if let Some(key) = cut_of {
            self.keys.retain(|(e, _)| e.key != *key);
        }
        self
    }
}

/// What [`end`] signs, decided before the root is unlocked.
pub struct EndPlan {
    pub root: RootDevice,
    /// The keys ended in this version, each with its cut file.
    pub ending: Ending,
    /// The keys to end that no cut file was given for: not revoked.
    pub without_cut: Vec<EndingKey>,
}

/// Every check of ending the keys of `namespace` (else the only namespace
/// whose root the PIB at `pib_dir` holds) at `now` with the cut files
/// `cuts`: each must be the cut of a key to end (`cut-refused`, `why`
/// `not-ending` otherwise), bounded at or before the moment that key's
/// authority ended, with its manifest or its tips (a cut with ranges its
/// whole manifest), naming its public key, listing
/// only its device log (`cut-refused`).
pub fn plan(
    pib_dir: &Path,
    keeper: Option<Arc<dyn SecretKeeper>>,
    namespace: Option<&Name>,
    cuts: Vec<CutFile>,
    now: u64,
) -> Result<EndPlan, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "keys are ended")?;
    let pending = pending_of(pib_dir, &root, now)?;
    let mut ending: Vec<(EndingKey, CutFile)> = Vec::new();
    for file in cuts {
        let key = file.cut.key().clone();
        let Some(end) = pending.ending.iter().find(|e| e.key == key) else {
            return Err(RootError::new(
                code::CUT_REFUSED,
                "the cut's key is not one whose authority ended (revoked at the CA only, lapsed \
                 or replaced) and is still unrevoked; nothing was signed: list the keys to end \
                 and give a cut file of one of them",
            )
            .with("key", &key)
            .with("namespace", &pending.namespace)
            .with("why", "not-ending"));
        };
        file.check_bound(end.held_before)
            .and_then(|()| file.check_manifest())
            .map_err(RootError::from)?;
        if ending.iter().any(|(e, _)| e.key == key) {
            return Err(RootError::from(BumpError::DuplicateCut {
                key: key.to_string(),
            }));
        }
        ending.push((end.clone(), file));
    }
    let keys: Vec<Name> = ending.iter().map(|(e, _)| e.key.clone()).collect();
    let cut_list: Vec<_> = ending.iter().map(|(_, f)| f.cut.clone()).collect();
    check_cuts(&root.context, &keys, &cut_list).map_err(RootError::from)?;
    let without_cut = pending
        .ending
        .into_iter()
        .filter(|e| !keys.contains(&e.key))
        .collect();
    let planned_on = Some((pending.namespace, root.context.version()));
    Ok(EndPlan {
        root,
        ending: Ending {
            planned_on,
            keys: ending,
        },
        without_cut,
    })
}

/// The keys ended in one version, signed and handed over.
#[derive(Debug)]
pub struct Ended {
    pub namespace: Name,
    pub held_version: u64,
    pub version: u64,
    pub root_key: Name,
    /// Each key revoked, with the cut file whose cut was signed beside it.
    pub ended: Ending,
    pub handed_over: HandedOver,
    /// The person encryption key's rotation this version carries.
    pub enc: Option<super::enc::EncRotated>,
    /// As [`super::revoke::Revoked::stood`].
    pub stood: super::stood::Stood,
}

/// Sign and hand over `planned` on the PIB at `pib_dir`: one version
/// revoking every key of [`EndPlan::ending`] with its cut — the path a
/// revocation carrying an ending signs through ([`super::revoke::revoke`]),
/// with no key of its own. Any other root operation takes the same
/// [`Ending`] into its one version instead. Refusals:
/// `nothing-to-sign` (no key has a cut file), the running device's, the
/// manifest's, if its cut has one (`cut-refused`), the secret's and `root-not-unlocked`,
/// `version-not-taken`, `hand-over-unknown` (param `ended`).
pub async fn end(
    planned: EndPlan,
    pib_dir: &Path,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<Ended, RootError> {
    let EndPlan { root, ending, .. } = planned;
    let held_version = root.context.version();
    let namespace = root.context.namespace().clone();
    if ending.is_empty() {
        return Err(RootError::new(
            code::NOTHING_TO_SIGN,
            "no key to end has a cut file; nothing was signed",
        )
        .with("version", held_version));
    }
    let (bump, handed_over, enc, stood) = sign_revoking(
        &root,
        &[],
        (None, None),
        &ending,
        VersionChange::EndKeys {
            namespace: namespace.clone(),
        },
        Vec::new(),
        (pib_dir, device, secrets),
    )
    .await?;
    Ok(Ended {
        namespace,
        held_version,
        version: bump.context.version(),
        root_key: root.store.key_name().clone(),
        ended: ending,
        handed_over,
        enc,
        stood,
    })
}

/// The keys and cuts of `ending` for the version a root operation of
/// `root` signs, before the root is unlocked: refused (`cut-refused`,
/// `part` `ending`) unless `ending` was planned against the version `root`
/// holds — so every check of [`plan`] holds for it — and its cuts'
/// manifest packets (a cut that has some) are stored beside the contexts
/// first, so the running device serves them with the version. Each cut says
/// its key was lost now ([`ndn_cert::with_loss_times`]). The held
/// version re-checks every key and cut as it signs. Every version made so
/// says the root device's public keys ([`KeysToEnd::digests`]).
pub(super) fn prepare(
    pib_dir: &Path,
    root: &RootDevice,
    ending: &Ending,
) -> Result<KeysToEnd, RootError> {
    let mut to_end = KeysToEnd {
        digests: super::root_digests(pib_dir, root)?,
        ..KeysToEnd::default()
    };
    let Some((namespace, version)) = &ending.planned_on else {
        return Ok(to_end);
    };
    let held = (root.context.namespace(), root.context.version());
    if held != (namespace, *version) {
        return Err(RootError::new(
            code::CUT_REFUSED,
            "the keys to end were planned against another version than the one this operation \
             signs; nothing was signed: plan the keys to end again, or sign without them",
        )
        .with("part", "ending")
        .with("namespace", held.0)
        .with("version", held.1)
        .with("planned_namespace", namespace)
        .with("planned_version", version));
    }
    for (key, file) in &ending.keys {
        store_manifest(pib_dir, namespace, file).map_err(|e| e.with("part", "ending"))?;
        to_end.keys.push(key.key.clone());
        to_end.cuts.push(file.cut.clone());
    }
    let now = super::enc::now_ms();
    to_end.cuts =
        ndn_cert::with_loss_times(&root.context, &to_end.keys, to_end.cuts, now, |_| None);
    Ok(to_end)
}

/// The `ended` param of a version not taken (`hand-over-unknown`,
/// `version-not-taken`): the keys it ended, so asking again knows what it
/// carried. None when it ended none.
pub(super) fn ended_param(ending: &Ending) -> Option<(&'static str, String)> {
    if ending.is_empty() {
        return None;
    }
    let keys: Vec<String> = ending.keys.iter().map(|(e, _)| e.key.to_string()).collect();
    Some(("ended", keys.join(", ")))
}
