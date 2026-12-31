//! Root-device operations, as a library: everything done where a
//! namespace's root (or a recovery kit) is unlocked — an operator's CLI, an
//! app's admin screen — never inside the running device, which holds only
//! public keys.
//!
//! - [`init`]: a new namespace on this device, its root in the store the
//!   person picks ([`init::RootStoreChoice`]: the OS keychain, a
//!   passphrase-sealed file, a YubiKey, or plaintext `file`).
//! - [`revoke`]: a new version revoking a device, key or certificate (with
//!   a revocation cut of one of its keys, or without).
//! - [`readmit`]: a new version re-admitting single packets (full names) of
//!   a key revoked with a cut.
//! - [`end_keys`]: a new version ending, each with its cut, the keys whose
//!   authority over Data ended (lapsed keys of a listed role, replaced keys).
//! - [`kit`]: recovery kits — create (24 words, a sealed file, or a key on a
//!   second YubiKey, listed as a recovery anchor by a new version), list,
//!   check, revoke.
//! - [`recover`]: make a replacement device the root device with a kit.
//! - [`in_hand`]: the person's other devices a recovery may certify again.
//! - [`key`]: where the root key lives, and moving it.
//! - [`schema`]: the held schema as data, why a key may sign a name, and
//!   bringing a namespace's schema up to date.
//!
//! Each operation checks first whatever needs no key ("plan"); a host may
//! show the plan before going on. Only then are secrets asked and the root
//! unlocked, for the one signature: the signer is dropped (a software key
//! zeroed) right after signing. The secret never leaves the host: the
//! running device receives only the signed version.
//!
//! # Namespaces
//!
//! A PIB can hold the roots of several namespaces, one root store each
//! ([`ndn_cert::RootStore::open_all`]). Every operation acts on one
//! namespace and touches only its root, its held version and its kits: the
//! namespace named by the host, else the only one held (several held and
//! none named is `several-namespaces`, listing them; one named that the PIB
//! holds no root of is `other-namespace-root`). A revocation without a
//! namespace acts on the namespace covering the name revoked.
//!
//! # What the host provides
//!
//! - a [`SecretSource`]: the root's passphrase or PIN, a kit's passphrase,
//!   PIN or words, asked with what they are for as data
//!   ([`SecretRequest`]) — a host words its own prompt, and decides where
//!   secrets come from (`ndn-fwd`: environment, a file, the terminal);
//! - a [`RunningDevice`]: the running device that uses the same PIB, which
//!   takes each signed version ([`device::hand_over`]: the retry and undo
//!   rules of [`crate::admin`]); the library checks it uses the same PIB,
//!   and keeps the version for its next start when none runs. A daemon
//!   reached over its management socket is [`daemon::MgmtDevice`].
//!
//! # Outcomes and refusals
//!
//! Outcomes are typed data (versions `N → N+1`, keys revoked, where a
//! version went, kit facts, anchor links, root store kind and location,
//! schema changes); a host words them. Every refusal is a [`RootError`]: a
//! [`TrustRefusal`](ndn_cert::report::TrustRefusal) with a code of the
//! root-device section of [`ndn_cert::report::code`], params and a neutral
//! sentence, plus the failure of the step underneath as its source. The
//! codes are listed in `ndn-rs/docs/specs/mgmt-trust.md` ("Root-device
//! operations (library)").

pub mod collections;
#[cfg(test)]
mod collections_tests;
pub mod daemon;
pub mod device;
pub mod enc;
pub mod end_keys;
mod error;
pub mod in_hand;
pub mod init;
pub mod key;
pub mod kit;
pub mod readmit;
pub mod recover;
#[cfg(test)]
mod recover_tests;
pub mod revoke;
pub mod schema;
mod secret;
pub mod stood;
#[cfg(test)]
mod stood_tests;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::Arc;

use ndn_cert::RootStore;
use ndn_cert::report::code;
use ndn_security::{FilePib, Signer};

pub use device::{DeviceSession, Reach, RunningDevice};
pub use error::{RootError, Source};
pub use secret::{SecretKind, SecretPurpose, SecretRequest, SecretSource, VersionChange};

/// The PIB at `pib_dir`, which must exist (`pib-unreadable`), opened with
/// the process's `keeper` (an `os-keyring` root or key opens through it).
pub(crate) fn open_pib(
    pib_dir: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
) -> Result<FilePib, RootError> {
    FilePib::open(pib_dir, keeper).map_err(|e| pib_unreadable(pib_dir, e))
}

/// The PIB at `pib_dir` opened with the keeper `root` was opened with, for
/// an operation that keeps or uses keys there after `root` was planned.
pub(crate) fn root_pib(pib_dir: &Path, root: &ndn_cert::RootDevice) -> Result<FilePib, RootError> {
    open_pib(pib_dir, root.store.keeper())
}

/// The digests of the public keys of `root`, the root device whose PIB is at
/// `pib_dir` ([`ndn_cert::root_device_digests`]).
pub(crate) fn root_digests(
    pib_dir: &Path,
    root: &ndn_cert::RootDevice,
) -> Result<Vec<(ndn_packet::Name, [u8; 32])>, RootError> {
    let pib = root_pib(pib_dir, root)?;
    ndn_cert::root_device_digests(&pib, &root.context).map_err(|e| pib_unreadable(pib_dir, e))
}
/// Where the PIB at `pib_dir` is to keep new keys, decided before anything
/// is made or asked: `key_store` when given; else what the PIB records
/// (`Ok(None)`: keep it); else, with nothing recorded, the OS keychain when
/// `keeper` reaches one; else refused `no-default-key-store` (choose
/// `--key-store`). Whenever the store in effect (given or recorded) is the
/// OS keychain, `keeper` must be there (`key-store-not-built`) and reachable
/// and unlocked (its refusal) — before any prompt or write. Writes nothing;
/// [`create_pib`] records the answer.
pub(crate) fn new_keys_store(
    pib_dir: &Path,
    keeper: Option<&dyn ndn_security::SecretKeeper>,
    key_store: Option<ndn_security::KeyStore>,
) -> Result<Option<ndn_security::KeyStore>, RootError> {
    use ndn_security::{KeyStore, KeyStoreRefusal, PibError};
    let recorded = match FilePib::open(pib_dir, None) {
        Ok(pib) => pib.new_keys().map_err(|e| pib_unreadable(pib_dir, e))?,
        Err(PibError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(pib_unreadable(pib_dir, e)),
    };
    let pib = pib_dir.display().to_string();
    if key_store.or(recorded) == Some(KeyStore::OsKeyring) {
        let k = keeper.ok_or_else(|| KeyStoreRefusal::PibNotBuilt { pib: pib.clone() })?;
        k.probe()
            .map_err(|error| KeyStoreRefusal::PibKeeper { pib, error })?;
        return Ok(key_store);
    }
    Ok(match (key_store, recorded) {
        (Some(store), _) => Some(store),
        (None, Some(_)) => None,
        (None, None) => Some(ndn_security::keeper::default_store(&pib, keeper)?),
    })
}

/// The PIB at `pib_dir`, created when missing (`pib-unreadable`), opened
/// with `keeper`; `record` ([`new_keys_store`]), when given, recorded as
/// where it keeps new keys.
pub(crate) fn create_pib(
    pib_dir: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    record: Option<ndn_security::KeyStore>,
) -> Result<FilePib, RootError> {
    let pib = FilePib::new(pib_dir, keeper).map_err(|e| pib_unreadable(pib_dir, e))?;
    if let Some(store) = record {
        pib.set_new_keys(store)
            .map_err(|e| pib_unreadable(pib_dir, e))?;
    }
    Ok(pib)
}

fn pib_unreadable(pib_dir: &Path, e: ndn_security::PibError) -> RootError {
    RootError::new(code::PIB_UNREADABLE, "the PIB could not be opened")
        .with("pib", pib_dir.display())
        .caused_by(e)
}

/// The root of `store`, unlocked to sign `change` ending `ending` (its
/// secret asked of `secrets`, naming both). A store that does not unlock
/// is `root-not-unlocked`. Drop the signer right after signing.
pub(crate) async fn unlock_root(
    store: &RootStore,
    secrets: &dyn SecretSource,
    change: VersionChange,
    ending: &end_keys::Ending,
) -> Result<Arc<dyn Signer>, RootError> {
    let unlock = secret::root_secret(
        secrets,
        store.unlock_kind(),
        SecretPurpose::SignVersion {
            change,
            ending: ending.keys().iter().map(|(e, _)| e.key.clone()).collect(),
        },
        false,
    )
    .await?;
    let root = store.signer(unlock.as_ref()).await.map_err(|e| {
        RootError::wrapping(
            code::ROOT_NOT_UNLOCKED,
            "the root did not unlock; nothing was signed",
            e.into(),
        )
    });
    drop(unlock);
    root
}
