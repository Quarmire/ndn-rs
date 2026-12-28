//! Planning a revocation on the root device, before the root is unlocked.
//!
//! A revocation is a new version of the trust context that lists keys as
//! revoked ([`crate::bump_context_revoking`]). It is made in the namespace
//! covering the name (of those whose root the device holds, the longest
//! that is a prefix of it). What a name designates: a key or certificate
//! name, its key; a device identity, every key the namespace CA of the root
//! device certified for exactly that identity (read from its store,
//! [`crate::namespace::ca_dir`]). Never the root's key (every key chains to
//! it) nor the CA's, and nothing to sign when the held version revokes them
//! all already ([`crate::revocations_to_add`]). A revocation cut given with
//! it must be the cut of one of the keys it adds ([`crate::check_cut`]);
//! without one, every packet those keys signed is refused.

// Boxing the error variants would change the public API; these are cold control-plane results.
#![allow(clippy::result_large_err)]

use std::path::{Path, PathBuf};

use ndn_packet::Name;
use ndn_security::{FilePib, RevocationCut};

use crate::context_update::{BumpError, check_cuts, key_name_of, revocations_to_add};
use crate::cut_file::CutFile;
use crate::error::CertError;
use crate::namespace::ca_dir;
use crate::root_device::{RootDevice, RootDeviceError, root_device_covering};
use crate::root_store::RootStore;
use crate::store::{CaStore, FileCaStore};

/// Why a revocation is refused before anything is signed.
#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    #[error(transparent)]
    RootDevice(#[from] RootDeviceError),
    #[error(
        "{name} is not in a trusted prefix whose root this device holds ({}); nothing was \
         signed",
        .held.join(", ")
    )]
    OutsideNamespace { name: Name, held: Vec<String> },
    #[error(
        "refusing to revoke {name}: it is the namespace CA, and every device certificate of \
         {namespace} chains to it. Replacing the CA (a compromised relay) is not built yet; \
         revoke the devices one by one instead. Nothing was signed"
    )]
    NamespaceCa { name: Name, namespace: Name },
    #[error("read the CA store {}", .dir.display())]
    CaStore {
        dir: PathBuf,
        #[source]
        source: CertError,
    },
    #[error(
        "the namespace CA of {} issued no certificate for {name}, so there is no key to revoke \
         under that name; pass the device identity as enrolled (/<namespace>/<role>/<device>), \
         or a key name (<identity>/KEY/<key-id>) to revoke a key this CA did not certify. \
         Nothing was signed",
        .pib.display()
    )]
    NoneIssued { pib: PathBuf, name: Name },
    /// A key that may not be revoked (not of the namespace, or an anchor's),
    /// or a cut that does not go with this revocation.
    #[error("{0}; nothing was signed")]
    Refused(BumpError),
}

/// What a revocation signs, decided before the root is unlocked.
pub struct RevocationPlan {
    /// The root device and the version the revocation follows.
    pub root: RootDevice,
    /// The key names the command names.
    pub keys: Vec<Name>,
    /// Those the held version does not revoke yet; empty when it revokes all.
    pub adding: Vec<Name>,
    /// The revocation cut signed beside them (the cut of one of `adding`),
    /// as its device wrote it: with its bound, the entries it left out and
    /// the cut manifest's packets, which the root publishes with the
    /// version.
    pub cut: Option<CutFile>,
    /// When the owner says the keys were lost (ms since the Unix epoch): what the cut of a
    /// device key without a time of its own says. `None`: the moment signing began.
    pub lost: Option<u64>,
}

/// A cut file given with a revocation, and when the owner says the key was
/// lost (ms since the Unix epoch): the cut may hold only entries its device
/// first verified before then ([`CutFile::check_bound`]).
#[derive(Debug, Clone)]
pub struct GivenCut {
    pub file: CutFile,
    pub lost: u64,
}

impl GivenCut {
    /// The cut file to sign, its cut recording the stated loss time
    /// ([`RevocationCut::set_lost_at`]): display data the root signs with
    /// the cut, replacing any the file carried. Check the bound first.
    pub fn into_signed_file(self) -> CutFile {
        let mut file = self.file;
        file.cut.set_lost_at(self.lost);
        file
    }
}

/// The key names `name` designates: itself (or the key of a certificate
/// name), else every key the CA of `namespace` on the PIB `pib_dir`
/// certified for the device identity `name` — keys of exactly that
/// identity, not of names below it.
pub fn keys_to_revoke(
    pib_dir: &Path,
    namespace: &Name,
    name: &Name,
) -> Result<Vec<Name>, RevocationError> {
    if let Some(key) = key_name_of(name) {
        return Ok(vec![key]);
    }
    let ca_dir = ca_dir(pib_dir, namespace);
    let issued = if ca_dir.is_dir() {
        FileCaStore::open(&ca_dir)
            .and_then(|store| store.load())
            .map_err(|source| RevocationError::CaStore {
                dir: ca_dir.clone(),
                source,
            })?
            .issued
    } else {
        Vec::new()
    };
    let mut keys: Vec<Name> = Vec::new();
    for (cert, _) in issued {
        let Some(key) = cert.parse::<Name>().ok().as_ref().and_then(key_name_of) else {
            continue;
        };
        // `<identity>/KEY/<k>`: only keys of exactly this identity.
        if key.has_prefix(name) && key.len() == name.len() + 2 && !keys.contains(&key) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return Err(RevocationError::NoneIssued {
            pib: pib_dir.to_path_buf(),
            name: name.clone(),
        });
    }
    Ok(keys)
}

/// Every check of a revocation of `name` that needs no key: `pib` is the
/// root device of a namespace containing `name`, and `name` designates
/// keys that may be revoked — never the root's nor the CA's — and `cut`,
/// when given, is bounded at or before the loss time
/// ([`CutFile::check_bound`]), carries its whole manifest
/// ([`CutFile::check_manifest`]) and is the cut of one of the keys the
/// revocation adds ([`check_cuts`]; also: a key the held version holds an
/// orphan cut for is revoked only with its own cut).
pub fn plan_revocation(
    pib: &FilePib,
    name: &Name,
    cut: Option<GivenCut>,
) -> Result<RevocationPlan, RevocationError> {
    let Some(root) = root_device_covering(pib, name, "devices are revoked")? else {
        return Err(RevocationError::OutsideNamespace {
            name: name.clone(),
            held: RootStore::open_all(pib)
                .map_err(RootDeviceError::from)?
                .iter()
                .map(|s| s.namespace().to_string())
                .collect(),
        });
    };
    let namespace = root.context.namespace().clone();
    if name.has_prefix(&namespace.clone().append("CA")) {
        return Err(RevocationError::NamespaceCa {
            name: name.clone(),
            namespace,
        });
    }
    let keys = keys_to_revoke(pib.root(), &namespace, name)?;
    let adding = revocations_to_add(&root.context, &keys).map_err(RevocationError::Refused)?;
    if let Some(given) = &cut {
        given
            .file
            .check_bound(given.lost)
            .and_then(|()| given.file.check_manifest())
            .map_err(RevocationError::Refused)?;
    }
    let lost = cut.as_ref().map(|c| c.lost);
    let cut = cut.map(GivenCut::into_signed_file);
    let cuts: Vec<RevocationCut> = cut.iter().map(|f| f.cut.clone()).collect();
    check_cuts(&root.context, &adding, &cuts).map_err(RevocationError::Refused)?;
    Ok(RevocationPlan {
        root,
        keys,
        adding,
        cut,
        lost,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::namespace::{PersistedNamespace, init_namespace_in_pib};
    use crate::root_store::NewRootStore;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// A root device of `/home/bob` whose CA issued the admin device's
    /// certificate.
    fn root_device_pib(dir: &Path) -> (FilePib, PersistedNamespace) {
        let pib = FilePib::create(dir, None, ndn_security::keeper::KeyStore::File).unwrap();
        let out = futures::executor::block_on(init_namespace_in_pib(
            &pib,
            &n("/home/bob"),
            "laptop",
            false,
            &NewRootStore::File,
        ))
        .unwrap();
        FileCaStore::open(ca_dir(dir, &n("/home/bob")))
            .unwrap()
            .record_issued(
                &out.device_cert.name.to_string(),
                &crate::ca::serialize_cert(&out.device_cert),
            )
            .unwrap();
        (pib, out)
    }

    #[test]
    fn a_device_identity_designates_the_keys_its_ca_certified() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, out) = root_device_pib(dir.path());
        let plan = plan_revocation(&pib, &out.device_identity, None).unwrap();
        assert_eq!(plan.keys, vec![out.device_key.clone()]);
        assert_eq!(plan.adding, vec![out.device_key.clone()]);
        // A key name designates itself; a certificate name its key.
        let key = n("/home/bob/member/phone/KEY/k");
        let ns = n("/home/bob");
        assert_eq!(
            keys_to_revoke(dir.path(), &ns, &key).unwrap(),
            vec![key.clone()]
        );
        assert_eq!(
            keys_to_revoke(dir.path(), &ns, &out.device_cert.name).unwrap(),
            vec![out.device_key.clone()]
        );
        // Only exactly that identity, not names below or above it.
        assert!(matches!(
            keys_to_revoke(dir.path(), &ns, &n("/home/bob/admin")),
            Err(RevocationError::NoneIssued { .. })
        ));
    }

    #[test]
    fn never_the_root_the_ca_or_a_name_outside_the_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, _) = root_device_pib(dir.path());
        for (name, refused) in [
            ("/home/bob/KEY/root", "covers the namespace root"),
            ("/home/bob/CA", "it is the namespace CA"),
            ("/home/bob/CA/KEY/ca", "it is the namespace CA"),
            ("/home/bob/member/tablet", "issued no certificate"),
            ("/home/alice/member/phone/KEY/k", "holds (/home/bob)"),
        ] {
            let e = plan_revocation(&pib, &n(name), None)
                .err()
                .unwrap()
                .to_string();
            assert!(e.contains(refused), "{name}: {e}");
            assert!(
                e.to_lowercase().contains("nothing was signed"),
                "{name}: {e}"
            );
        }
    }

    #[test]
    fn only_on_the_root_device() {
        let (root_dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (_, out) = root_device_pib(root_dir.path());
        let pib =
            FilePib::create(other.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        crate::persist_context(other.path(), &out.init.context, &out.init.context_data).unwrap();
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, None),
            Err(RevocationError::RootDevice(RootDeviceError::NoRoot { .. }))
        ));
    }

    /// A bounded cut file of `key` accepting `seqs` of `prefix`, with its
    /// key digest and whole manifest, first verified before 1000 ms.
    fn bounded(key: &Name, prefix: &Name, seqs: &[u64]) -> CutFile {
        let entries: Vec<(Name, u64, [u8; 32])> = seqs
            .iter()
            .map(|s| (prefix.clone(), *s, [*s as u8; 32]))
            .collect();
        let built = ndn_security::cut_manifest::build(&n("/home/bob"), key, &entries).unwrap();
        let mut cut = RevocationCut::new(key.clone());
        for s in seqs {
            cut.add_seq(prefix, *s);
        }
        cut.set_key_digest([9; 32]);
        cut.set_manifest(built.root).unwrap();
        let mut file = CutFile::new(cut);
        file.held_before = Some(1_000);
        file.manifest = built.packets;
        file
    }

    fn given(file: CutFile, lost: u64) -> Option<GivenCut> {
        Some(GivenCut { file, lost })
    }

    /// A cut goes with the revocation of exactly its key, lists only that
    /// key's device log, names its public key and carries its manifest;
    /// any other is refused before anything is signed, and an accepted one
    /// travels in the plan.
    #[test]
    fn a_cut_is_planned_only_for_a_key_the_revocation_adds() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, out) = root_device_pib(dir.path());
        let notes = crate::device_log_of(&out.device_key).append("notes");
        let file = bounded(&out.device_key, &notes, &[1, 2, 3, 4]);
        let plan = plan_revocation(&pib, &out.device_identity, given(file.clone(), 1_000)).unwrap();
        let mut signed = file.clone();
        signed.cut.set_lost_at(1_000);
        assert_eq!(
            plan.cut,
            Some(signed),
            "the cut records the stated loss time"
        );

        let tablet = n("/home/bob/member/tablet/KEY/t");
        let other = bounded(
            &tablet,
            &crate::device_log_of(&tablet).append("notes"),
            &[1],
        );
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(other, 1_000)),
            Err(RevocationError::Refused(BumpError::CutOtherKey { .. }))
        ));
        let outside = bounded(
            &out.device_key,
            &n("/home/bob/admin/elsewhere/32=log/notes"),
            &[1],
        );
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(outside, 1_000)),
            Err(RevocationError::Refused(BumpError::CutOutsideLog { .. }))
        ));
        let mut no_digest = file.clone();
        no_digest.cut = RevocationCut::new(out.device_key.clone());
        no_digest.cut.add_run(&notes, 1, 4);
        no_digest
            .cut
            .set_manifest(file.cut.manifest().unwrap().clone())
            .unwrap();
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(no_digest, 1_000)),
            Err(RevocationError::Refused(
                BumpError::CutWithoutKeyDigest { .. }
            ))
        ));
        let mut no_manifest = file.clone();
        no_manifest.cut = RevocationCut::new(out.device_key.clone());
        no_manifest.cut.add_run(&notes, 1, 4);
        no_manifest.cut.set_key_digest([9; 32]);
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(no_manifest, 1_000)),
            Err(RevocationError::Refused(
                BumpError::CutWithoutManifest { .. }
            ))
        ));
    }

    /// S5-01: the cut is bounded by the root's own observation. A cut file
    /// without a time bound, or bounded after the loss time the owner
    /// gives, may hold what a thief wrote after the loss: refused before
    /// anything is signed. So is a file missing a manifest packet the
    /// root must publish (S5-03).
    #[test]
    fn a_cut_is_refused_unless_bounded_at_or_before_the_loss() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, out) = root_device_pib(dir.path());
        let notes = crate::device_log_of(&out.device_key).append("notes");
        let file = bounded(&out.device_key, &notes, &[1, 2]);

        let mut unbounded = file.clone();
        unbounded.held_before = None;
        unbounded.upto.insert(notes.clone(), 2);
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(unbounded, 5_000)),
            Err(RevocationError::Refused(BumpError::CutUnbounded { .. }))
        ));
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(file.clone(), 999)),
            Err(RevocationError::Refused(BumpError::CutAfterLoss { .. }))
        ));
        let mut torn = file.clone();
        torn.manifest.truncate(0);
        assert!(matches!(
            plan_revocation(&pib, &out.device_identity, given(torn, 1_000)),
            Err(RevocationError::Refused(
                BumpError::CutManifestIncomplete { .. }
            ))
        ));
        assert!(plan_revocation(&pib, &out.device_identity, given(file, 1_000)).is_ok());
    }
}
