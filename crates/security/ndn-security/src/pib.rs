use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use thiserror::Error;
use zeroize::Zeroizing;

use ndn_packet::Name;

use crate::keeper::{
    self, CUSTODY_FILE, CustodyRecord, KEY_SERVICE, KeeperEntry, KeeperError, KeyStore,
    KeyStoreRefusal, SECRET_SERVICE, SecretKeeper,
};
use crate::signer::{EcdsaP256Signer, Ed25519Signer};
use crate::{Signer, TrustError, cert_cache::Certificate, secure_fs};

#[derive(Debug, Error)]
pub enum PibError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("key not found in PIB: {0}")]
    KeyNotFound(String),
    #[error("certificate not found in PIB: {0}")]
    CertNotFound(String),
    #[error("corrupt PIB data: {0}")]
    Corrupt(String),
    #[error("invalid name")]
    InvalidName,
    /// A key or secret not opened or made, decided from its custody record
    /// and the keeper ([`crate::keeper`]).
    #[error(transparent)]
    KeyStore(#[from] KeyStoreRefusal),
}

impl From<PibError> for TrustError {
    fn from(e: PibError) -> Self {
        match e {
            PibError::KeyStore(r) => TrustError::KeyStoreRefused(Box::new(r)),
            other => TrustError::KeyStore(other.to_string()),
        }
    }
}

/// File-based Public Info Base for persistent key and certificate storage.
///
/// Directory layout:
/// ```text
/// <root>/
///   keys/<sha256>/
///     name.uri              # NDN name in URI form
///     private.pkcs8.der     # a file key: PKCS#8 PrivateKeyInfo DER
///                           # (algorithm OID carries Ed25519 / ECDSA-P256 / …)
///     private.key           # Legacy 32-byte raw Ed25519 seed — read
///                           # path kept for back-compat
///     custody.toml          # a kept key: its record (crate::keeper), and
///     private.sealed        # the PKCS#8 sealed by the keeper's secret
///     certs/<sha256>.data   # each certificate of the key as signed Data,
///                           # named `<key>/<issuer-id>/<version>`
///     cert.ndnc             # NDNC summary of a certificate that has no
///                           # signed wire (and legacy PIBs' summary)
///     cert.data             # legacy: the issued certificate as signed Data
///                           # (read only; new certificates go to certs/)
///   anchors/<sha256>/
///     name.uri
///     cert.ndnc
///   root/                   # a namespace root device's root store, kept by
///     store.toml            # `ndn_cert::root_store`: where the root key
///     root.safebag          # lives, and its passphrase-sealed SafeBag
///   secrets/<sha256>/       # key material that is not a signing key
///     name.uri              # (e.g. a device's X25519 recipient secret),
///     secret                # by name: the raw octets, or kept as
///     custody.toml          # a record and
///     secret.sealed         # the sealed octets
///   custody.toml            # `new_keys`: where new keys and secrets go
///   default-identity        # the node's default identity, NDN URI (optional)
/// ```
///
/// **Custody** ([`crate::keeper`]). A key or secret with a `custody.toml`
/// is opened only through the process's [`SecretKeeper`], never from a
/// file: a plaintext beside a record is refused (an interrupted
/// [`protect`](Self::protect)), and a record with no keeper is refused —
/// nothing falls back in either direction. New keys and secrets go where
/// the PIB's policy ([`set_new_keys`](Self::set_new_keys)) says; with none
/// recorded, into a reachable keeper, else they are refused.
///
/// A key holds any number of certificates (NDN Certificate Format v2): a
/// renewal adds one under a new name while the one it replaces stays valid.
/// [`get_cert`](Self::get_cert) returns the newest valid one,
/// [`certs`](Self::certs) all of them. PIBs written by earlier releases keep
/// loading: their `cert.data` / `cert.ndnc` (a certificate named after its
/// key) count as one more certificate of the key and are never rewritten.
///
/// Key directories use SHA-256 of the canonical name bytes to avoid
/// filesystem special characters; `name.uri` carries the human form.
///
/// Permissions: the whole PIB is owner-only — directories `0700`, files
/// `0600`, each file created with its mode before any content is written
/// (see [`crate::secure_fs`]). [`new`](Self::new) and [`open`](Self::open)
/// tighten group/other-accessible entries of an existing PIB (with a warning)
/// and refuse one containing entries owned by another user.
///
/// NDNC v2 cert format: 4B magic `NDNC`, 1B version=2, 2B SignatureType
/// (BE), 8B valid_from (ns, BE), 8B valid_until (ns, BE; `u64::MAX` =
/// never), 4B pk_len (BE), then the public key bytes. V1 omits the
/// `sig_type` field and defaults to `SignatureEd25519` on read.
#[derive(Clone)]
pub struct FilePib {
    root: PathBuf,
    keeper: Option<Arc<dyn SecretKeeper>>,
}

impl FilePib {
    /// The PIB at `root`, created when missing. `keeper` keeps the secrets
    /// of the keys and secrets recorded as kept (`None`: this process has
    /// none, and such keys are refused).
    pub fn new(
        root: impl Into<PathBuf>,
        keeper: Option<Arc<dyn SecretKeeper>>,
    ) -> Result<Self, PibError> {
        let root = root.into();
        secure_fs::create_private_dir_all(&root.join("keys"))?;
        secure_fs::create_private_dir_all(&root.join("anchors"))?;
        secure_fs::repair_tree(&root)?;
        Ok(Self { root, keeper })
    }

    /// [`new`](Self::new), recording the operator's choice of where new
    /// keys and secrets go ([`set_new_keys`](Self::set_new_keys)): what
    /// creating a PIB with `--key-store` does.
    pub fn create(
        root: impl Into<PathBuf>,
        keeper: Option<Arc<dyn SecretKeeper>>,
        new_keys: KeyStore,
    ) -> Result<Self, PibError> {
        let pib = Self::new(root, keeper)?;
        pib.set_new_keys(new_keys)?;
        Ok(pib)
    }

    /// The existing PIB at `root` (see [`new`](Self::new) for `keeper`).
    pub fn open(
        root: impl Into<PathBuf>,
        keeper: Option<Arc<dyn SecretKeeper>>,
    ) -> Result<Self, PibError> {
        let root = root.into();
        // NotFound only when there is no PIB: a PIB this user may not read
        // is reported as that, not as missing.
        if let Err(e) = std::fs::metadata(root.join("keys")) {
            return Err(PibError::Io(if e.kind() == std::io::ErrorKind::NotFound {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "PIB not found at {} (run `ndn-sec keygen` to create one)",
                        root.display()
                    ),
                )
            } else {
                std::io::Error::new(e.kind(), format!("PIB at {}: {e}", root.display()))
            }));
        }
        secure_fs::repair_tree(&root)?;
        Ok(Self { root, keeper })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The keeper this PIB was opened with.
    pub fn keeper(&self) -> Option<&Arc<dyn SecretKeeper>> {
        self.keeper.as_ref()
    }

    /// Where new keys and secrets go (`<pib>/custody.toml` `new_keys`),
    /// `None` when no choice is recorded.
    pub fn new_keys(&self) -> Result<Option<KeyStore>, PibError> {
        let path = self.root.join(CUSTODY_FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => keeper::decode_policy(&text)
                .map_err(|e| PibError::Corrupt(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PibError::Io(e)),
        }
    }

    /// Record where new keys and secrets go: an operator's choice
    /// (`--key-store`). Keys already kept stay where they are
    /// ([`protect`](Self::protect) moves a file key).
    pub fn set_new_keys(&self, store: KeyStore) -> Result<(), PibError> {
        secure_fs::write_private(&self.root.join(CUSTODY_FILE), keeper::encode_policy(store))?;
        Ok(())
    }

    /// Where the private key of `key_name` is kept, decided from its
    /// directory (`None`: the PIB holds no private key of it). A record of a
    /// kind no keeper keeps is refused.
    pub fn key_custody(&self, key_name: &Name) -> Result<Option<KeyCustody>, PibError> {
        let item = self.key_item(key_name)?;
        item_custody(&item)
    }

    /// [`key_custody`](Self::key_custody) for the secret kept under `name`.
    pub fn secret_custody(&self, name: &Name) -> Result<Option<KeyCustody>, PibError> {
        let item = self.secret_item(name)?;
        item_custody(&item)
    }

    /// The names of the secrets the PIB keeps ([`store_secret`](Self::store_secret)).
    pub fn list_secrets(&self) -> Result<Vec<Name>, PibError> {
        list_names_in(&self.root.join(SECRETS_DIR))
    }

    /// Move the file key `key_name` into the keeper (SHAPES-R8 §3.5): probe
    /// the keeper (refusing before anything is touched), write
    /// `private.sealed` and put its secret, write `custody.toml` by rename
    /// (the commit point, made durable with its directory), open the key
    /// through the keeper and compare its public key, then shred the
    /// plaintext. A crash before the record leaves the file key
    /// authoritative (this overwrites the leftovers); after it, the key is
    /// refused `key-store-inconsistent` until this is run again, which
    /// finishes the last two steps (sealing the plaintext again when the
    /// kept copy does not open and the plaintext is the key the record
    /// names). A key kept already is left as it is, its leftovers
    /// (shred tombstones, temp files) shredded. Shredding does not reach
    /// copies in backups or snapshots.
    pub fn protect(&self, key_name: &Name) -> Result<(), PibError> {
        let item = self.key_item(key_name)?;
        let _lock = self.lock_item(&item)?;
        self.protect_item(&item)
    }

    /// [`protect`](Self::protect) for the secret kept under `name`.
    pub fn protect_secret(&self, name: &Name) -> Result<(), PibError> {
        let item = self.secret_item(name)?;
        let _lock = self.lock_item(&item)?;
        self.protect_item(&item)
    }

    /// Record that new keys and secrets go to the keeper, then protect every
    /// key and secret of the PIB that has plaintext on disk (a file item, an
    /// interrupted move, a leftover) (`protect --all`). The policy comes
    /// first: a writer reads it under its item's lock after making the
    /// item's directory, so it either reads the new policy or made its
    /// directory before this walk, which then waits for it and protects what
    /// it wrote. Walks the item directories,
    /// not the names: a directory holding plaintext without a readable name
    /// is refused, never skipped; an item with nothing to open (a write
    /// that never committed) is skipped and its stale sealed file removed.
    /// A failure leaves the policy recorded; run it again to protect the rest.
    pub fn protect_all(&self) -> Result<(), PibError> {
        self.keeper_probe_pib()?;
        self.set_new_keys(KeyStore::OsKeyring)?;
        for (sub, is_key) in [("keys", true), (SECRETS_DIR, false)] {
            let base = self.root.join(sub);
            let entries = match std::fs::read_dir(&base) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let dir = entry?.path();
                if !dir.is_dir() {
                    continue;
                }
                let (plain, sealed) = if is_key {
                    (KEY_PLAIN, KEY_SEALED)
                } else {
                    (SECRET_PLAIN, SECRET_SEALED)
                };
                let name = std::fs::read_to_string(dir.join("name.uri"))
                    .ok()
                    .and_then(|uri| name_from_uri(uri.trim()).ok())
                    .filter(|name| dir.file_name() == Some(name_hash(name).as_ref()));
                let Some(name) = name else {
                    if holds_plaintext(&dir, plain)? {
                        return Err(PibError::Corrupt(format!(
                            "{} holds a private key or secret in plaintext but no readable \
                             name: nothing was protected past it; move that directory out of \
                             the PIB, then run `key protect --all` again",
                            dir.display()
                        )));
                    }
                    continue;
                };
                let item = if is_key {
                    self.key_item(&name)?
                } else {
                    self.secret_item(&name)?
                };
                let _lock = self.lock_item(&item)?;
                // Deleted (or a refused write undone) since the listing.
                if !item.dir.is_dir() {
                    continue;
                }
                if let Custody::Absent = custody_in(&item.dir, item.plain)? {
                    secure_fs::shred_file(&item.dir.join(sealed))?;
                    shred_leftovers(&item.dir, plain)?;
                    continue;
                }
                self.protect_item(&item)?;
            }
        }
        Ok(())
    }

    /// Generate a new Ed25519 key using a cryptographically random seed,
    /// persist it as PKCS#8 to the PIB, and return the concrete signer.
    /// Existing PIBs with the legacy 32-byte `private.key` format keep
    /// loading through the read path; this just writes the new format
    /// for fresh keys.
    pub fn generate_ed25519(&self, key_name: &Name) -> Result<Ed25519Signer, PibError> {
        self.import_ed25519_seed(key_name, &random_seed())
    }

    /// Persist the Ed25519 key of `seed` as PKCS#8 under `key_name` and
    /// return its signer: a key made before its name was known (a
    /// self-certifying namespace's root, named from its own public key).
    pub fn import_ed25519_seed(
        &self,
        key_name: &Name,
        seed: &[u8; 32],
    ) -> Result<Ed25519Signer, PibError> {
        let signer = Ed25519Signer::from_seed(seed, key_name.clone());
        let pkcs8 = Zeroizing::new(
            crate::safebag::ed25519_seed_to_pkcs8(seed)
                .map_err(|e| PibError::Corrupt(format!("ed25519 → pkcs8: {e}")))?,
        );
        self.write_new_key(key_name, &pkcs8, &signer.public_key().unwrap_or_default())?;
        Ok(signer)
    }

    /// Generate a new ECDSA-P256 key and persist it as PKCS#8. Use this
    /// when the identity must be verifiable by ndn-cxx / NFD, which
    /// don't support Ed25519.
    pub fn generate_ecdsa_p256(&self, key_name: &Name) -> Result<EcdsaP256Signer, PibError> {
        use p256_ecdsa::SecretKey;
        use p256_ecdsa::pkcs8::EncodePrivateKey;
        let sk = SecretKey::random(&mut rand_core::OsRng);
        let pkcs8 = Zeroizing::new(
            sk.to_pkcs8_der()
                .map_err(|e| PibError::Corrupt(format!("ecdsa → pkcs8: {e}")))?
                .as_bytes()
                .to_vec(),
        );
        let signer = EcdsaP256Signer::from_pkcs8_der(&pkcs8, key_name.clone())
            .map_err(|e| PibError::Corrupt(format!("ecdsa from_pkcs8: {e}")))?;
        self.write_new_key(key_name, &pkcs8, &signer.public_key().unwrap_or_default())?;
        Ok(signer)
    }

    /// Load the persisted signing key, as its directory records it: a file
    /// key (algorithm dispatched from the PKCS#8 OID, or for legacy keys
    /// from the raw 32-byte seed shape), or a kept key opened through the
    /// keeper and checked against its recorded public key.
    pub fn get_signer(&self, key_name: &Name) -> Result<Arc<dyn Signer>, PibError> {
        let pkcs8 = self.export_pkcs8(key_name)?;
        signer_from_pkcs8(&pkcs8, key_name)
    }

    /// Delete `key_name` with its certificates. A file key is overwritten
    /// before removal ([`secure_fs::shred_file`]); a kept key's sealed file
    /// too, and its keeper entry is forgotten (when this process has the
    /// keeper; otherwise the entry stays, logged).
    pub fn delete_key(&self, key_name: &Name) -> Result<(), PibError> {
        let item = self.key_item(key_name)?;
        let _lock = self.lock_item(&item)?;
        if let Some(dir) = self.existing_key_dir(key_name) {
            self.forget_record(&dir, KEY_SERVICE, KEY_SEALED, key_name);
            for secret in KEY_PLAIN {
                secure_fs::shred_file(&dir.join(secret))?;
            }
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    /// Whether the PIB holds the private key of `key_name`, in a file or
    /// kept (without reading it).
    pub fn has_private_key(&self, key_name: &Name) -> bool {
        self.existing_key_dir(key_name).is_some_and(|dir| {
            dir.join(CUSTODY_FILE).is_file() || KEY_PLAIN.iter().any(|f| dir.join(f).is_file())
        })
    }

    pub fn list_keys(&self) -> Result<Vec<Name>, PibError> {
        list_names_in(&self.root.join("keys"))
    }

    /// Keep `secret` under `name`: key material that is not a signing key,
    /// such as a device's X25519 recipient secret, where the PIB keeps new
    /// keys ([`new_keys`](Self::new_keys)): sealed by the keeper, or
    /// owner-only in `secrets/<sha256>/secret`. Replaces what was kept
    /// under `name`.
    pub fn store_secret(&self, name: &Name, secret: &[u8]) -> Result<(), PibError> {
        let item = self.secret_item(name)?;
        let _lock = self.lock_item(&item)?;
        self.write_secret(&item, secret)
    }

    /// Keep `secret` under `name` unless a secret is kept there already,
    /// in one critical section against every other writer of `name`: answers
    /// the secret kept already (`secret` is then not stored), else `None`
    /// once `secret` is stored. A secret kept but not opening now is an
    /// error, never replaced.
    pub fn store_new_secret(
        &self,
        name: &Name,
        secret: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, PibError> {
        let item = self.secret_item(name)?;
        let _lock = self.lock_item(&item)?;
        if let Some(held) = self.read_secret(&item)? {
            return Ok(Some(held));
        }
        self.write_secret(&item, secret)?;
        Ok(None)
    }

    /// [`store_secret`](Self::store_secret) under `item`'s lock, held by the caller.
    fn write_secret(&self, item: &Item<'_>, secret: &[u8]) -> Result<(), PibError> {
        let store = self.open_item(item)?;
        self.write_item(item, store, secret, "")
    }

    /// Make `item`'s directory and name, then decide where its new contents
    /// go ([`new_item_store`](Self::new_item_store)), under its lock held by
    /// the caller. The directory comes first so that
    /// [`protect_all`](Self::protect_all), which records the keeper policy
    /// before walking the directories, sees every writer that read the old
    /// policy. A refusal undoes what this call made: the `name.uri` it
    /// wrote, and the directory when it made it and nothing else (a
    /// certificate stored meanwhile) is in it.
    fn open_item(&self, item: &Item<'_>) -> Result<KeyStore, PibError> {
        let made = !item.dir.exists();
        secure_fs::create_private_dir_all(&item.dir)?;
        let uri = item.dir.join("name.uri");
        let named = uri.exists();
        let store = secure_fs::write_private(&uri, name_to_uri(item.name))
            .map_err(PibError::from)
            .and_then(|()| self.new_item_store(item.name));
        if store.is_err() {
            if !named && let Err(e) = std::fs::remove_file(&uri) {
                tracing::warn!(target: "security", name = %item.name, error = %e, "could not remove the name of a refused write");
            }
            // Not empty: another call stored something there; it stays.
            if made {
                let _ = std::fs::remove_dir(&item.dir);
            }
        }
        store
    }

    /// The secret kept under `name` ([`store_secret`](Self::store_secret)),
    /// `None` if none is. A kept secret is opened through the keeper only.
    /// Read under the item's shared lock: never a write half done.
    pub fn secret(&self, name: &Name) -> Result<Option<Zeroizing<Vec<u8>>>, PibError> {
        let item = self.secret_item(name)?;
        // No directory: no write has begun, and none is locked for.
        if !item.dir.exists() {
            return Ok(None);
        }
        let _lock = self.lock_item_as(&item, false)?;
        self.read_secret(&item)
    }

    /// [`secret`](Self::secret) under `item`'s lock, held by the caller.
    fn read_secret(&self, item: &Item<'_>) -> Result<Option<Zeroizing<Vec<u8>>>, PibError> {
        let name = item.name;
        match custody_in(&item.dir, SECRET_PLAIN)? {
            Custody::Absent => Ok(None),
            Custody::File => Ok(Some(Zeroizing::new(std::fs::read(
                item.dir.join(SECRET_FILE),
            )?))),
            Custody::Record {
                plaintext: true, ..
            } => Err(KeyStoreRefusal::Inconsistent {
                key: name.to_string(),
                secret: true,
            }
            .into()),
            Custody::Record { record, .. } => self.open_recorded(item, &record).map(Some),
        }
    }

    /// Keys stored for `identity`, sorted by name: every key whose name
    /// starts with `<identity>/KEY/`. Covers each naming form in use —
    /// `<identity>/KEY/<keyid>`, `/KEY/root`, legacy `/KEY/self`, and
    /// the cert-named `<identity>/KEY/<keyid>/self/v=0` earlier `ndn-sec keygen` releases stored.
    pub fn identity_keys(&self, identity: &Name) -> Result<Vec<Name>, PibError> {
        let mut keys: Vec<Name> = self
            .list_keys()?
            .into_iter()
            .filter(|k| crate::manager::is_key_of(k, identity))
            .collect();
        keys.sort();
        Ok(keys)
    }

    /// The key `identity` signs with, `None` if it has none. Among its keys
    /// ([`identity_keys`](Self::identity_keys)) the one whose stored
    /// certificate is valid now and was issued most recently wins — a
    /// freshly enrolled key supersedes an older self-signed one. Without a
    /// currently valid certificate, the first key in name order is used.
    pub fn default_key(&self, identity: &Name) -> Result<Option<Name>, PibError> {
        let keys = self.identity_keys(identity)?;
        let certified = keys
            .iter()
            .filter_map(|k| {
                let cert = self.get_cert(k).ok()?;
                cert.is_valid_now().then_some((cert.valid_from, k))
            })
            // Latest `valid_from`; on a tie the smaller name wins.
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(a.1)))
            .map(|(_, k)| k.clone());
        Ok(certified.or_else(|| keys.into_iter().next()))
    }

    /// Store `cert` as a certificate of `key_name`. A certificate carrying
    /// its signed wire is kept as Data under its own name next to the key's
    /// other certificates, so certificates of one key (e.g. before and after
    /// a renewal) coexist; stored certificates of the key that have expired
    /// are dropped. A certificate without wire bytes is kept as the key's
    /// NDNC summary.
    pub fn store_cert(&self, key_name: &Name, cert: &Certificate) -> Result<(), PibError> {
        let dir = self.key_dir(key_name)?;
        match cert.data_wire() {
            Some(wire) => self.store_cert_wire(&dir, &cert.name, &wire),
            None => {
                secure_fs::write_private(&dir.join("cert.ndnc"), encode_cert(cert))?;
                Ok(())
            }
        }
    }

    /// Write a signed certificate Data under `<dir>/certs/`, then drop the
    /// key's stored certificates that have expired (never the new one).
    fn store_cert_wire(&self, dir: &Path, cert_name: &Name, wire: &[u8]) -> Result<(), PibError> {
        let certs = dir.join(CERTS_DIR);
        secure_fs::create_private_dir_all(&certs)?;
        let file = certs.join(format!("{}.data", name_hash(cert_name)));
        secure_fs::write_private(&file, wire)?;
        for (path, cert) in stored_cert_files(&certs) {
            if path != file && cert.valid_until < crate::validator::now_ns() {
                let _ = std::fs::remove_file(path);
            }
        }
        Ok(())
    }

    /// Every certificate stored for `key_name`: those under `certs/`, a
    /// legacy `cert.data`, and — only when the key has no signed certificate
    /// at all — its NDNC summary (named after the key). Unordered.
    pub fn certs(&self, key_name: &Name) -> Result<Vec<Certificate>, PibError> {
        Ok(self
            .cert_entries(key_name)?
            .into_iter()
            .map(|(cert, _)| cert)
            .collect())
    }

    /// Each stored certificate of `key_name` with its signed Data wire
    /// (`None` for an NDNC summary).
    fn cert_entries(&self, key_name: &Name) -> Result<Vec<(Certificate, Option<Bytes>)>, PibError> {
        let Some(dir) = self.existing_key_dir(key_name) else {
            return Ok(Vec::new());
        };
        let mut entries: Vec<(Certificate, Option<Bytes>)> =
            stored_cert_files(&dir.join(CERTS_DIR))
                .into_iter()
                .filter_map(|(path, cert)| {
                    let wire = std::fs::read(path).ok()?;
                    Some((cert, Some(Bytes::from(wire))))
                })
                .collect();
        // Legacy: the issued certificate earlier releases kept beside the key.
        if let Ok(wire) = std::fs::read(dir.join(LEGACY_CERT_DATA))
            && let Some(cert) = decode_cert_wire(&wire)
            && !entries.iter().any(|(c, _)| c.name == cert.name)
        {
            entries.push((cert, Some(Bytes::from(wire))));
        }
        if entries.is_empty()
            && let Ok(data) = std::fs::read(dir.join("cert.ndnc"))
        {
            entries.push((decode_cert(Arc::new(key_name.clone()), &data)?, None));
        }
        Ok(entries)
    }

    /// Import an ndn-cxx-compatible `SafeBag` (TLV 0x80 wrapping a Data +
    /// EncryptedKey 0x81): decrypts PKCS#8 with `passphrase`, verifies the
    /// cert decodes and matches `key_name`, then persists both. Returns the
    /// decoded cert.
    pub fn store_safebag(
        &self,
        key_name: &Name,
        safebag_wire: &[u8],
        passphrase: &[u8],
    ) -> Result<Certificate, PibError> {
        use crate::safebag::SafeBag;
        use ndn_packet::Data;
        let bag = SafeBag::decode(safebag_wire)
            .map_err(|e| PibError::Corrupt(format!("SafeBag decode: {e}")))?;
        let pkcs8 = Zeroizing::new(
            bag.decrypt_pkcs8(passphrase)
                .map_err(|e| PibError::Corrupt(format!("SafeBag decrypt: {e}")))?,
        );
        let cert_data = Data::decode(Bytes::copy_from_slice(&bag.certificate))
            .map_err(|e| PibError::Corrupt(format!("cert Data decode: {e:?}")))?;
        let cert = Certificate::decode(&cert_data)
            .map_err(|e| PibError::Corrupt(format!("Certificate decode: {e}")))?;
        // The bag's certificate is `key_name` itself (a key named after its
        // certificate, or a legacy key-named certificate) or one of its
        // certificates `<key_name>/<issuer>/<version>`.
        if *cert.name != *key_name && !crate::cert_name::is_cert_of(&cert.name, key_name) {
            return Err(PibError::Corrupt(format!(
                "SafeBag cert name {} does not match requested key {}",
                cert.name, key_name
            )));
        }
        // Fail fast on unsupported algorithms before writing to disk.
        let signer = signer_from_pkcs8(&pkcs8, key_name)?;
        self.write_new_key(key_name, &pkcs8, &signer.public_key().unwrap_or_default())?;
        let dir = self.key_dir(key_name)?;
        self.store_cert_wire(&dir, &cert.name, &bag.certificate)?;
        Ok(cert)
    }

    /// Read the stored private key as PKCS#8 `PrivateKeyInfo` DER, as the
    /// key's directory records it: a file key (the current
    /// `private.pkcs8.der`, or the legacy 32-byte raw Ed25519 seed
    /// re-encoded to PKCS#8 on the fly), or a kept key opened through the
    /// keeper and checked against its recorded public key. The returned
    /// bytes are the *unencrypted* secret — callers must not persist or log
    /// them; [`Self::export_safebag`] wraps them under a passphrase.
    pub fn export_pkcs8(&self, key_name: &Name) -> Result<Zeroizing<Vec<u8>>, PibError> {
        let item = self.key_item(key_name)?;
        if !item.dir.exists() {
            return Err(PibError::KeyNotFound(name_to_uri(key_name)));
        }
        let _lock = self.lock_item_as(&item, false)?;
        match custody_in(&item.dir, KEY_PLAIN)? {
            Custody::Absent => Err(PibError::KeyNotFound(name_to_uri(key_name))),
            Custody::File => read_file_key(&item.dir),
            Custody::Record {
                plaintext: true, ..
            } => Err(KeyStoreRefusal::Inconsistent {
                key: key_name.to_string(),
                secret: false,
            }
            .into()),
            Custody::Record { record, .. } => {
                let pkcs8 = self.open_recorded(&item, &record)?;
                check_recorded_key(&pkcs8, key_name, &record)?;
                Ok(pkcs8)
            }
        }
    }

    /// Export a stored identity as an ndn-cxx-compatible `SafeBag` (TLV
    /// 0x80): the key's current certificate (newest valid, as `ndnsec
    /// export` exports the default certificate) alongside the PKCS#8 private
    /// key encrypted under `passphrase` (PBES2 / PBKDF2-HMAC-SHA256 +
    /// AES-256-CBC, matching `ndnsec export`).
    ///
    /// Works for both Ed25519 and ECDSA-P256 keys — the algorithm is taken
    /// from the stored PKCS#8 OID via [`Self::get_signer`]. When the key has
    /// only an NDNC summary (no signed certificate), a certificate
    /// `<key>/self/<version>` is self-signed now with the key itself, so the
    /// SafeBag is still a self-contained, verifiable bundle.
    pub fn export_safebag(&self, key_name: &Name, passphrase: &[u8]) -> Result<Vec<u8>, PibError> {
        use crate::safebag::SafeBag;
        let pkcs8 = self.export_pkcs8(key_name)?;
        let signer = self.get_signer(key_name)?;
        let cert_wire = match self.get_issued_cert(key_name)? {
            Some(wire) => wire,
            None => {
                let cert = self.get_cert(key_name)?;
                let cert_name = if crate::cert_name::is_cert_name(key_name) {
                    key_name.clone()
                } else {
                    crate::cert_name::new_cert_name(key_name, crate::cert_name::SELF_ISSUER)
                };
                futures::executor::block_on(crate::manager::encode_cert_data(
                    &cert_name,
                    &cert.public_key,
                    signer.as_ref(),
                    cert.valid_from,
                    cert.valid_until,
                ))
                .map_err(|e| PibError::Corrupt(format!("re-sign cert for export: {e}")))?
            }
        };
        let bag = SafeBag::encrypt(cert_wire, &pkcs8, passphrase)
            .map_err(|e| PibError::Corrupt(format!("SafeBag encrypt: {e}")))?;
        Ok(bag.encode().to_vec())
    }

    /// The key's current certificate: the newest one valid now among
    /// [`certs`](Self::certs) (latest `valid_from`, then the later name),
    /// else the newest one. Legacy summaries are named after the key.
    pub fn get_cert(&self, key_name: &Name) -> Result<Certificate, PibError> {
        newest(self.cert_entries(key_name)?)
            .map(|(cert, _)| cert)
            .ok_or_else(|| PibError::CertNotFound(name_to_uri(key_name)))
    }

    /// Store the certificate a CA issued for `key_name` exactly as received
    /// (`cert_data`, the signed Certificate v2 Data) as one more certificate
    /// of the key (see [`store_cert`](Self::store_cert)). The key must already
    /// be in the PIB and the certificate must be one of its certificates.
    pub fn store_issued_cert(
        &self,
        key_name: &Name,
        cert_data: &[u8],
    ) -> Result<Certificate, PibError> {
        let dir = self
            .existing_key_dir(key_name)
            .ok_or_else(|| PibError::KeyNotFound(name_to_uri(key_name)))?;
        let data = ndn_packet::Data::decode(Bytes::copy_from_slice(cert_data))
            .map_err(|e| PibError::Corrupt(format!("issued cert Data: {e:?}")))?;
        let cert = Certificate::decode(&data)
            .map_err(|e| PibError::Corrupt(format!("issued cert: {e}")))?;
        if !cert.name.has_prefix(key_name) {
            return Err(PibError::Corrupt(format!(
                "certificate {} is not a certificate of key {}",
                cert.name, key_name
            )));
        }
        self.store_cert_wire(&dir, &cert.name, cert_data)?;
        Ok(cert)
    }

    /// The signed Data of the key's current certificate (as
    /// [`get_cert`](Self::get_cert) picks it, among certificates stored with
    /// their wire), `None` if the key has none.
    pub fn get_issued_cert(&self, key_name: &Name) -> Result<Option<Bytes>, PibError> {
        Ok(newest(
            self.cert_entries(key_name)?
                .into_iter()
                .filter(|(_, wire)| wire.is_some()),
        )
        .and_then(|(_, wire)| wire))
    }

    /// The signed Data of every stored certificate of `key_name` that is
    /// valid now (a renewed key's old and new certificate, until the old
    /// one expires).
    pub fn valid_cert_wires(&self, key_name: &Name) -> Result<Vec<Bytes>, PibError> {
        Ok(self
            .cert_entries(key_name)?
            .into_iter()
            .filter(|(cert, _)| cert.is_valid_now())
            .filter_map(|(_, wire)| wire)
            .collect())
    }

    /// Make `identity` the PIB's default identity — the one a node loads when
    /// its configuration names none. The PIB must hold a key of `identity`.
    /// The record is replaced atomically (temp file, then rename), so a reader
    /// sees the old default or the new one, never a partial name.
    pub fn set_default_identity(&self, identity: &Name) -> Result<(), PibError> {
        if self.identity_keys(identity)?.is_empty() {
            return Err(PibError::KeyNotFound(name_to_uri(identity)));
        }
        secure_fs::write_private(
            &self.root.join(DEFAULT_IDENTITY_FILE),
            name_to_uri(identity),
        )?;
        Ok(())
    }

    /// The PIB's default identity ([`set_default_identity`](Self::set_default_identity)),
    /// `None` when none was set.
    pub fn get_default_identity(&self) -> Result<Option<Name>, PibError> {
        match std::fs::read_to_string(self.root.join(DEFAULT_IDENTITY_FILE)) {
            Ok(uri) => name_from_uri(uri.trim()).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PibError::Io(e)),
        }
    }

    /// Store `cert` as a trust anchor, indexed by `key_name` (the anchor's
    /// key; anchors match by key). A certificate with its signed wire is kept
    /// as Data too, so it reloads under its own (cert-v2) name.
    pub fn add_trust_anchor(&self, key_name: &Name, cert: &Certificate) -> Result<(), PibError> {
        if !cert.is_valid_now() {
            return Err(PibError::Corrupt(format!(
                "trust anchor {} is expired or not yet valid",
                cert.name
            )));
        }
        let dir = self.anchor_dir(key_name)?;
        secure_fs::write_private(&dir.join("cert.ndnc"), encode_cert(cert))?;
        match cert.data_wire() {
            Some(wire) => secure_fs::write_private(&dir.join(LEGACY_CERT_DATA), &wire)?,
            None => {
                let _ = std::fs::remove_file(dir.join(LEGACY_CERT_DATA));
            }
        }
        secure_fs::write_private(&dir.join("name.uri"), name_to_uri(key_name))?;
        Ok(())
    }

    pub fn remove_trust_anchor(&self, key_name: &Name) -> Result<(), PibError> {
        let dir = self.root.join("anchors").join(name_hash(key_name));
        if dir.exists() {
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    pub fn trust_anchors(&self) -> Result<Vec<Certificate>, PibError> {
        let anchors_root = self.root.join("anchors");
        if !anchors_root.exists() {
            return Ok(vec![]);
        }
        let mut certs = Vec::new();
        for entry in std::fs::read_dir(&anchors_root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            // An anchor whose name file is missing or malformed is skipped, like one
            // whose certificate does not decode — never loaded under the root name.
            // The signed certificate wins when stored; an NDNC-only anchor (and
            // every anchor of earlier releases) is named by its `name.uri`.
            if let Some(cert) = std::fs::read(path.join(LEGACY_CERT_DATA))
                .ok()
                .and_then(|wire| decode_cert_wire(&wire))
            {
                certs.push(cert);
            } else if let Ok(name_uri) = std::fs::read_to_string(path.join("name.uri"))
                && let Ok(name) = name_from_uri(name_uri.trim())
                && let Ok(data) = std::fs::read(path.join("cert.ndnc"))
                && let Ok(cert) = decode_cert(Arc::new(name), &data)
            {
                certs.push(cert);
            }
        }
        Ok(certs)
    }

    pub fn list_anchors(&self) -> Result<Vec<Name>, PibError> {
        list_names_in(&self.root.join("anchors"))
    }

    /// Key directory for `name`, creating it on demand.
    fn key_dir(&self, name: &Name) -> Result<PathBuf, PibError> {
        let dir = self.root.join("keys").join(name_hash(name));
        secure_fs::create_private_dir_all(&dir)?;
        Ok(dir)
    }

    /// Key directory only if already on disk.
    fn existing_key_dir(&self, name: &Name) -> Option<PathBuf> {
        let dir = self.root.join("keys").join(name_hash(name));
        if dir.exists() { Some(dir) } else { None }
    }

    fn key_item<'a>(&self, name: &'a Name) -> Result<Item<'a>, PibError> {
        Ok(Item {
            name,
            dir: self.root.join("keys").join(name_hash(name)),
            service: KEY_SERVICE,
            plain: KEY_PLAIN,
            sealed: KEY_SEALED,
            is_key: true,
        })
    }

    fn secret_item<'a>(&self, name: &'a Name) -> Result<Item<'a>, PibError> {
        Ok(Item {
            name,
            dir: self.root.join(SECRETS_DIR).join(name_hash(name)),
            service: SECRET_SERVICE,
            plain: SECRET_PLAIN,
            sealed: SECRET_SEALED,
            is_key: false,
        })
    }

    /// The write lock of `item` ([`lock_item_as`](Self::lock_item_as), exclusive).
    fn lock_item(&self, item: &Item<'_>) -> Result<std::fs::File, PibError> {
        self.lock_item_as(item, true)
    }

    /// The lock of `item`, held until the file answered is dropped: a
    /// [`std::fs::File::lock`] (`flock` on unix) of
    /// `<pib>/locks/<keys|secrets>-<sha256>`, exclusive for a writer and
    /// shared for a reader. It serializes every writer of the item against
    /// the others and against readers, threads of this process and other
    /// processes on this PIB alike, so the three writes of a seal (sealed
    /// file, keeper entry, record) are never interleaved with another's and
    /// a reader never sees one half done (nor a plaintext file mid-shred).
    /// Each public reader or writer takes it once and never takes another
    /// while holding it. Lock files are never removed: removing one would
    /// let a waiter hold a lock on the unlinked file while a newcomer locks
    /// a new one. A reader opens an existing lock file read-only (a
    /// read-only PIB still answers); the first locker of an item creates it.
    fn lock_item_as(&self, item: &Item<'_>, exclusive: bool) -> Result<std::fs::File, PibError> {
        let locks = self.root.join(LOCKS_DIR);
        let sub = if item.is_key { "keys" } else { SECRETS_DIR };
        let path = locks.join(format!("{sub}-{}", name_hash(item.name)));
        let failed = |e: std::io::Error| {
            PibError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "could not lock {} to use {}: {e}; check that this user owns the PIB \
                     and may write to it",
                    path.display(),
                    item.name
                ),
            ))
        };
        let existing = if exclusive {
            None
        } else {
            match std::fs::File::open(&path) {
                Ok(file) => Some(file),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(failed(e)),
            }
        };
        let file = match existing {
            Some(file) => file,
            None => {
                secure_fs::create_private_dir_all(&locks).map_err(failed)?;
                let mut open = std::fs::OpenOptions::new();
                open.read(true).write(true).create(true).truncate(false);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open.mode(secure_fs::PRIVATE_FILE_MODE);
                }
                open.open(&path).map_err(failed)?
            }
        };
        flock_item(&file, exclusive).map_err(failed)?;
        Ok(file)
    }

    /// The keeper entry of `name`: bound to this PIB's canonical path, so a
    /// PIB moved or copied elsewhere finds none.
    fn entry_for(&self, service: &str, name: &Name) -> KeeperEntry {
        let root = std::fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        KeeperEntry {
            service: service.to_owned(),
            account: format!("{name} @ {}", root.display()),
        }
    }

    /// The keeper, reachable and unlocked, for what the whole PIB needs.
    fn keeper_probe_pib(&self) -> Result<&Arc<dyn SecretKeeper>, PibError> {
        let pib = self.root.display().to_string();
        let keeper = self
            .keeper
            .as_ref()
            .ok_or_else(|| KeyStoreRefusal::PibNotBuilt { pib: pib.clone() })?;
        keeper
            .probe()
            .map_err(|error| KeyStoreRefusal::PibKeeper { pib, error })?;
        Ok(keeper)
    }

    /// The keeper, reachable and unlocked; `what` names what needs it.
    fn keeper_probe(&self, what: &str) -> Result<&Arc<dyn SecretKeeper>, PibError> {
        let keeper = self
            .keeper
            .as_ref()
            .ok_or_else(|| KeyStoreRefusal::NotBuilt {
                key: what.to_owned(),
            })?;
        keeper.probe().map_err(|error| KeyStoreRefusal::Keeper {
            key: what.to_owned(),
            error,
        })?;
        Ok(keeper)
    }

    /// Where a new key or secret `name` goes, decided before anything is
    /// written: the recorded policy, else a reachable keeper, else refused.
    fn new_item_store(&self, name: &Name) -> Result<KeyStore, PibError> {
        match self.new_keys()? {
            Some(KeyStore::File) => Ok(KeyStore::File),
            Some(KeyStore::OsKeyring) => {
                self.keeper_probe(&name.to_string())?;
                Ok(KeyStore::OsKeyring)
            }
            None => Ok(keeper::default_store(
                &self.root.display().to_string(),
                self.keeper.as_deref(),
            )?),
        }
    }

    /// Whether a new key `name` could be made in the PIB at `root`, decided
    /// as making it decides ([`new_keys`](Self::new_keys), the keeper),
    /// without creating the PIB: a caller about to create one refuses
    /// before any directory is made.
    pub fn check_new_key(
        root: &Path,
        keeper: Option<&Arc<dyn SecretKeeper>>,
        name: &Name,
    ) -> Result<(), PibError> {
        let pib = FilePib {
            root: root.to_path_buf(),
            keeper: keeper.cloned(),
        };
        pib.new_item_store(name).map(|_| ())
    }

    /// Persist a new private key `pkcs8` (public half `public_key`) where
    /// the PIB keeps new keys.
    fn write_new_key(
        &self,
        key_name: &Name,
        pkcs8: &[u8],
        public_key: &[u8],
    ) -> Result<(), PibError> {
        let item = self.key_item(key_name)?;
        let _lock = self.lock_item(&item)?;
        let store = self.open_item(&item)?;
        let public_key = base64::engine::general_purpose::STANDARD.encode(public_key);
        self.write_item(&item, store, pkcs8, &public_key)
    }

    /// Replace what `item` holds with `plain`, kept in `store`.
    fn write_item(
        &self,
        item: &Item<'_>,
        store: KeyStore,
        plain: &[u8],
        public_key: &str,
    ) -> Result<(), PibError> {
        match store {
            KeyStore::File => {
                self.forget_record(&item.dir, item.service, item.sealed, item.name);
                for extra in &item.plain[1..] {
                    secure_fs::shred_file(&item.dir.join(extra))?;
                }
                secure_fs::write_private(&item.dir.join(item.plain[0]), plain)?;
            }
            KeyStore::OsKeyring => {
                let keeper = self.keeper_probe(&item.name.to_string())?;
                self.seal_item(item, keeper.as_ref(), plain, public_key)?;
                for file in item.plain {
                    secure_fs::shred_file(&item.dir.join(file))?;
                }
            }
        }
        Ok(())
    }

    /// Seal `plain` under a fresh secret, put the secret in `keeper`, then
    /// write the record (by rename: the commit point).
    fn seal_item(
        &self,
        item: &Item<'_>,
        keeper: &dyn SecretKeeper,
        plain: &[u8],
        public_key: &str,
    ) -> Result<CustodyRecord, PibError> {
        let secret = keeper::new_secret().map_err(PibError::Corrupt)?;
        let sealed =
            keeper::seal(&secret, &item.name.to_string(), plain).map_err(PibError::Corrupt)?;
        secure_fs::write_private(&item.dir.join(item.sealed), sealed)?;
        let entry = self.entry_for(item.service, item.name);
        keeper
            .put(&entry, &secret)
            .map_err(|error| KeyStoreRefusal::Keeper {
                key: item.name.to_string(),
                error,
            })?;
        let record = CustodyRecord {
            kind: keeper.kind().to_owned(),
            entry,
            public_key: public_key.to_owned(),
        };
        secure_fs::write_private(&item.dir.join(CUSTODY_FILE), record.encode())?;
        Ok(record)
    }

    /// The plaintext of a kept item, through the keeper only.
    fn open_recorded(
        &self,
        item: &Item<'_>,
        record: &CustodyRecord,
    ) -> Result<Zeroizing<Vec<u8>>, PibError> {
        let key = item.name.to_string();
        let Some(keeper) = &self.keeper else {
            return Err(if record.kind == KeyStore::OsKeyring.as_str() {
                KeyStoreRefusal::NotBuilt { key }
            } else {
                KeyStoreRefusal::Unknown {
                    key,
                    kind: record.kind.clone(),
                }
            }
            .into());
        };
        if record.kind != keeper.kind() {
            return Err(KeyStoreRefusal::Unknown {
                key,
                kind: record.kind.clone(),
            }
            .into());
        }
        // The entry of this PIB at its path now: a record carried from
        // another path names an entry this PIB does not own.
        let entry = self.entry_for(item.service, item.name);
        if record.entry != entry {
            return Err(KeyStoreRefusal::Keeper {
                key,
                error: KeeperError::Missing { at: entry },
            }
            .into());
        }
        let secret = keeper
            .get(&entry)
            .map_err(|error| KeyStoreRefusal::Keeper {
                key: key.clone(),
                error,
            })?;
        let sealed = std::fs::read(item.dir.join(item.sealed))?;
        keeper::open(&secret, &key, &sealed).ok_or_else(|| KeyStoreRefusal::WrongKey { key }.into())
    }

    /// Remove `dir`'s record and sealed file (shredded), forgetting the
    /// keeper entry when this process has the keeper and the record names
    /// this PIB's own entry of `name` (kind and entry): a record copied
    /// from another PIB names that PIB's entry, which stays. Best effort:
    /// what cannot be removed is logged.
    fn forget_record(&self, dir: &Path, service: &str, sealed: &str, name: &Name) {
        let path = dir.join(CUSTODY_FILE);
        if let Ok(text) = std::fs::read_to_string(&path) {
            match (CustodyRecord::decode(&text), &self.keeper) {
                (Ok(record), Some(keeper))
                    if record.kind == keeper.kind()
                        && record.entry == self.entry_for(service, name) =>
                {
                    if let Err(e) = keeper.delete(&record.entry) {
                        tracing::warn!(target: "security", %name, entry = %record.entry, error = %e, "could not remove the keychain entry");
                    }
                }
                (Ok(record), Some(_)) => {
                    tracing::warn!(target: "security", %name, entry = %record.entry, kind = %record.kind, "the custody record names another PIB's entry (a copied PIB) or another kind: that entry stays");
                }
                (Ok(record), None) => {
                    tracing::warn!(target: "security", %name, entry = %record.entry, "no keychain in this process: its entry stays");
                }
                (Err(e), _) => {
                    tracing::warn!(target: "security", %name, error = %e, "unreadable custody record removed");
                }
            }
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!(target: "security", %name, error = %e, "could not remove the custody record");
            }
        }
        if let Err(e) = secure_fs::shred_file(&dir.join(sealed)) {
            tracing::warn!(target: "security", %name, error = %e, "could not remove the sealed file");
        }
    }

    /// The plaintext of a file item.
    fn read_plain(item: &Item<'_>) -> Result<Zeroizing<Vec<u8>>, PibError> {
        if item.is_key {
            read_file_key(&item.dir)
        } else {
            Ok(Zeroizing::new(std::fs::read(item.dir.join(SECRET_FILE))?))
        }
    }

    /// SHAPES-R8 §3.5 over one key or secret (see [`protect`](Self::protect)).
    fn protect_item(&self, item: &Item<'_>) -> Result<(), PibError> {
        let record = match custody_in(&item.dir, item.plain)? {
            Custody::Absent => {
                return Err(PibError::KeyNotFound(name_to_uri(item.name)));
            }
            Custody::Record {
                plaintext: false, ..
            } => return shred_leftovers(&item.dir, item.plain),
            Custody::Record { record, .. } => {
                self.keeper_probe(&item.name.to_string())?;
                record
            }
            Custody::File => {
                let keeper = self.keeper_probe(&item.name.to_string())?;
                let plain = Self::read_plain(item)?;
                let public_key = if item.is_key {
                    let signer = signer_from_pkcs8(&plain, item.name)?;
                    base64::engine::general_purpose::STANDARD
                        .encode(signer.public_key().unwrap_or_default())
                } else {
                    String::new()
                };
                self.seal_item(item, keeper.as_ref(), &plain, &public_key)?
            }
        };
        // Past the commit point: the kept item must open and be the
        // plaintext's before the plaintext goes.
        let plain = Self::read_plain(item)?;
        let (record, opened) = match self.open_recorded(item, &record) {
            Ok(opened) => (record, opened),
            // The record committed but its sealed file or entry did not
            // survive (or holds another seal): the plaintext is the only
            // copy. Sealed again only when it is the key the record names.
            Err(e) if kept_copy_lost(&e) => {
                if item.is_key {
                    check_recorded_key(&plain, item.name, &record)?;
                }
                let keeper = self.keeper_probe(&item.name.to_string())?;
                let record = self.seal_item(item, keeper.as_ref(), &plain, &record.public_key)?;
                let opened = self.open_recorded(item, &record)?;
                (record, opened)
            }
            Err(e) => return Err(e),
        };
        let same = if item.is_key {
            check_recorded_key(&opened, item.name, &record)?;
            let a = signer_from_pkcs8(&opened, item.name)?.public_key();
            let b = signer_from_pkcs8(&plain, item.name)?.public_key();
            a.is_some() && a == b
        } else {
            opened.as_slice() == plain.as_slice()
        };
        if !same {
            return Err(PibError::Corrupt(format!(
                "the plaintext beside the custody record of {} is not the kept one: neither is \
                 removed; inspect {} (the kept one is what the record names)",
                item.name,
                item.dir.display()
            )));
        }
        for file in item.plain {
            secure_fs::shred_file(&item.dir.join(file))?;
        }
        shred_leftovers(&item.dir, item.plain)
    }

    fn anchor_dir(&self, name: &Name) -> Result<PathBuf, PibError> {
        let dir = self.root.join("anchors").join(name_hash(name));
        secure_fs::create_private_dir_all(&dir)?;
        Ok(dir)
    }
}

/// Take `file`'s item lock: `flock(2)`, exclusive or shared as asked, waiting
/// for it (`EINTR` retried). Through libc on every unix, because std's
/// `File::lock` is unsupported on Android (it is `flock` itself on Linux and
/// the BSDs, so the lock is the same one other processes on this PIB take).
#[cfg(unix)]
#[allow(unsafe_code)]
fn flock_item(file: &std::fs::File, exclusive: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        // SAFETY: `file` is an open descriptor for the whole call; flock
        // touches no memory.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Take `file`'s item lock through std, where there is no `flock(2)`.
#[cfg(not(unix))]
fn flock_item(file: &std::fs::File, exclusive: bool) -> std::io::Result<()> {
    if exclusive {
        file.lock()
    } else {
        file.lock_shared()
    }
}

/// `<pib>/default-identity`: the default identity's NDN URI.
const DEFAULT_IDENTITY_FILE: &str = "default-identity";
/// `<pib>/secrets/<sha256>/`: one named secret ([`FilePib::store_secret`]).
const SECRETS_DIR: &str = "secrets";
/// The secret's octets in its directory.
const SECRET_FILE: &str = "secret";
/// A file key's plaintext: PKCS#8 (written), then the legacy raw seed.
const KEY_PLAIN: &[&str] = &["private.pkcs8.der", "private.key"];
/// A kept key's sealed PKCS#8.
const KEY_SEALED: &str = "private.sealed";
const SECRET_PLAIN: &[&str] = &[SECRET_FILE];
/// A kept secret's sealed octets.
const SECRET_SEALED: &str = "secret.sealed";
/// `<pib>/locks/<keys|secrets>-<sha256>`: the write lock of one key or
/// secret ([`FilePib::lock_item`]).
const LOCKS_DIR: &str = "locks";

/// One key or secret directory and its file names.
struct Item<'a> {
    name: &'a Name,
    dir: PathBuf,
    service: &'static str,
    /// Plaintext files; the first is the one written.
    plain: &'static [&'static str],
    sealed: &'static str,
    is_key: bool,
}

/// Where one key or secret is kept, as status reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyCustody {
    /// Plaintext in the PIB: readable by every program of the user.
    File,
    /// Sealed by the OS keychain; no plaintext on disk.
    OsKeyring,
    /// A move into the keychain that did not finish: a custody record and
    /// a plaintext file both. Refused `key-store-inconsistent` until `key
    /// protect` finishes it; the plaintext is still on disk.
    Interrupted,
}

impl KeyCustody {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::OsKeyring => "os-keyring",
            Self::Interrupted => "interrupted-move",
        }
    }

    /// Whether the item's plaintext is on disk ("keys in files").
    pub fn in_files(&self) -> bool {
        matches!(self, Self::File | Self::Interrupted)
    }
}

impl std::fmt::Display for KeyCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where `item` is kept (`None`: nothing is). A record of a kind no keeper
/// keeps is refused.
fn item_custody(item: &Item<'_>) -> Result<Option<KeyCustody>, PibError> {
    if !item.dir.exists() {
        return Ok(None);
    }
    Ok(match custody_in(&item.dir, item.plain)? {
        Custody::Absent => None,
        Custody::File => Some(KeyCustody::File),
        Custody::Record { record, .. } if record.kind != KeyStore::OsKeyring.as_str() => {
            return Err(KeyStoreRefusal::Unknown {
                key: item.name.to_string(),
                kind: record.kind,
            }
            .into());
        }
        Custody::Record {
            plaintext: true, ..
        } => Some(KeyCustody::Interrupted),
        Custody::Record { .. } => Some(KeyCustody::OsKeyring),
    })
}

/// The leftovers of `plain` in `dir`: a shred tombstone (`<file>.shred`,
/// [`secure_fs::shred_file`]) or a temp file of a write that did not finish
/// (`.<file>.<pid>.<n>.tmp`, [`secure_fs::write_private`]).
fn leftovers(dir: &Path, plain: &[&str]) -> Result<Vec<PathBuf>, PibError> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // Removed since it was listed (a deleted item): nothing left over.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let path = entry?.path();
        let Some(file) = path.file_name().and_then(|f| f.to_str()) else {
            continue;
        };
        let hit = plain.iter().any(|p| {
            let tombstone = file
                .strip_prefix(p)
                .is_some_and(|rest| !rest.is_empty() && rest.trim_end_matches(".shred").is_empty());
            let temp = file
                .strip_prefix('.')
                .and_then(|f| f.strip_prefix(p))
                .is_some_and(|f| f.starts_with('.') && f.ends_with(".tmp"));
            tombstone || temp
        });
        if hit {
            out.push(path);
        }
    }
    Ok(out)
}

/// Shred every leftover of `plain` in `dir` ([`leftovers`]).
fn shred_leftovers(dir: &Path, plain: &[&str]) -> Result<(), PibError> {
    for path in leftovers(dir, plain)? {
        secure_fs::shred_file(&path)?;
    }
    Ok(())
}

/// Whether `dir` holds plaintext of `plain`: the files or their leftovers.
fn holds_plaintext(dir: &Path, plain: &[&str]) -> Result<bool, PibError> {
    Ok(plain.iter().any(|f| dir.join(f).is_file()) || !leftovers(dir, plain)?.is_empty())
}

/// Whether opening a recorded item failed because its kept copy is gone or
/// is another seal (sealed file missing, entry missing, wrong secret), as a
/// record that committed before its sealed file or entry leaves it.
fn kept_copy_lost(e: &PibError) -> bool {
    match e {
        PibError::Io(e) => e.kind() == std::io::ErrorKind::NotFound,
        PibError::KeyStore(KeyStoreRefusal::WrongKey { .. })
        | PibError::KeyStore(KeyStoreRefusal::Keeper {
            error: KeeperError::Missing { .. },
            ..
        }) => true,
        _ => false,
    }
}

/// What a key or secret directory holds, decided from the record.
enum Custody {
    Absent,
    File,
    Record {
        record: CustodyRecord,
        /// A plaintext file beside the record: an interrupted move.
        plaintext: bool,
    },
}

fn custody_in(dir: &Path, plain: &[&str]) -> Result<Custody, PibError> {
    let has_plain = plain.iter().any(|f| dir.join(f).is_file());
    let path = dir.join(CUSTODY_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(Custody::Record {
            record: CustodyRecord::decode(&text)
                .map_err(|e| PibError::Corrupt(format!("{}: {e}", path.display())))?,
            plaintext: has_plain,
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(if has_plain {
            Custody::File
        } else {
            Custody::Absent
        }),
        Err(e) => Err(PibError::Io(e)),
    }
}

/// A file key's PKCS#8: `private.pkcs8.der`, else the legacy raw seed.
fn read_file_key(dir: &Path) -> Result<Zeroizing<Vec<u8>>, PibError> {
    match std::fs::read(dir.join(KEY_PLAIN[0])) {
        Ok(pkcs8) => return Ok(Zeroizing::new(pkcs8)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(PibError::Io(e)),
    }
    let seed_bytes = Zeroizing::new(std::fs::read(dir.join(KEY_PLAIN[1]))?);
    let seed: Zeroizing<[u8; 32]> =
        Zeroizing::new(seed_bytes.as_slice().try_into().map_err(|_| {
            PibError::Corrupt("private.key must be exactly 32 bytes (legacy Ed25519 seed)".into())
        })?);
    crate::safebag::ed25519_seed_to_pkcs8(&seed)
        .map(Zeroizing::new)
        .map_err(|e| PibError::Corrupt(format!("legacy seed → pkcs8: {e}")))
}

/// Refuse a kept key that is not the one its record names.
fn check_recorded_key(
    pkcs8: &[u8],
    key_name: &Name,
    record: &CustodyRecord,
) -> Result<(), PibError> {
    let recorded = base64::engine::general_purpose::STANDARD
        .decode(&record.public_key)
        .ok();
    let opened = signer_from_pkcs8(pkcs8, key_name)?.public_key();
    match (recorded, opened) {
        (Some(r), Some(o)) if r == o.as_ref() => Ok(()),
        _ => Err(KeyStoreRefusal::WrongKey {
            key: key_name.to_string(),
        }
        .into()),
    }
}
const NDNC_MAGIC: &[u8; 4] = b"NDNC";
const NDNC_VERSION_V1: u8 = 1;
const NDNC_VERSION_V2: u8 = 2;
/// Per-key directory of the key's certificates as signed Data.
const CERTS_DIR: &str = "certs";
/// Earlier releases' single issued certificate per key (read only).
const LEGACY_CERT_DATA: &str = "cert.data";

fn decode_cert_wire(wire: &[u8]) -> Option<Certificate> {
    let data = ndn_packet::Data::decode(Bytes::copy_from_slice(wire)).ok()?;
    Certificate::decode(&data).ok()
}

/// The decodable certificate files in a key's `certs/` directory. A file
/// that cannot be read or decoded is logged by name and left out.
fn stored_cert_files(dir: &Path) -> Vec<(PathBuf, Certificate)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(dir = %dir.display(), error = %e, "cannot list stored certificates");
            }
            return Vec::new();
        }
    };
    entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "data"))
        .filter_map(|p| {
            let cert = match std::fs::read(&p) {
                Ok(wire) => decode_cert_wire(&wire),
                Err(e) => {
                    tracing::warn!(file = %p.display(), error = %e, "cannot read a stored certificate");
                    return None;
                }
            };
            if cert.is_none() {
                tracing::warn!(file = %p.display(), "a stored certificate does not decode; ignored");
            }
            Some((p, cert?))
        })
        .collect()
}

/// The newest of `entries` valid now (latest `valid_from`, then the greater
/// name), else the newest of all.
fn newest<T>(entries: impl IntoIterator<Item = (Certificate, T)>) -> Option<(Certificate, T)> {
    let now = crate::validator::now_ns();
    entries.into_iter().max_by(|(a, _), (b, _)| {
        (a.is_valid_at(now), a.valid_from, &a.name).cmp(&(
            b.is_valid_at(now),
            b.valid_from,
            &b.name,
        ))
    })
}

/// Dispatch a stored PKCS#8 PrivateKeyInfo DER to the concrete signer
/// matching its algorithm OID.
fn signer_from_pkcs8(pkcs8: &[u8], key_name: &Name) -> Result<Arc<dyn Signer>, PibError> {
    use pkcs8::PrivateKeyInfo;
    let pki = PrivateKeyInfo::try_from(pkcs8)
        .map_err(|e| PibError::Corrupt(format!("parse PrivateKeyInfo: {e}")))?;
    let oid = pki.algorithm.oid.to_string();
    match oid.as_str() {
        // Ed25519 OID (RFC 8410).
        "1.3.101.112" => {
            let seed = crate::safebag::pkcs8_to_ed25519_seed(pkcs8)
                .map_err(|e| PibError::Corrupt(format!("pkcs8 → ed25519 seed: {e}")))?;
            Ok(Arc::new(Ed25519Signer::from_seed(&seed, key_name.clone())))
        }
        // ECDSA with namedCurve parameters.
        "1.2.840.10045.2.1" => {
            let signer = EcdsaP256Signer::from_pkcs8_der(pkcs8, key_name.clone())
                .map_err(|e| PibError::Corrupt(format!("pkcs8 → ecdsa-p256: {e}")))?;
            Ok(Arc::new(signer))
        }
        other => Err(PibError::Corrupt(format!(
            "stored key uses unsupported algorithm OID {other} \
             (only Ed25519 / ECDSA-P256 wired today)"
        ))),
    }
}

fn encode_cert(cert: &Certificate) -> Vec<u8> {
    let pk = cert.public_key.as_ref();
    // PIB-on-disk SignatureType is u16 — wider codes (`Other(u64)`)
    // are truncated.
    let sig_type_code: u16 = (cert.sig_type.code() & 0xFFFF) as u16;
    let mut buf = Vec::with_capacity(27 + pk.len());
    buf.extend_from_slice(NDNC_MAGIC);
    buf.push(NDNC_VERSION_V2);
    buf.extend_from_slice(&sig_type_code.to_be_bytes());
    buf.extend_from_slice(&cert.valid_from.to_be_bytes());
    buf.extend_from_slice(&cert.valid_until.to_be_bytes());
    buf.extend_from_slice(&(pk.len() as u32).to_be_bytes());
    buf.extend_from_slice(pk);
    buf
}

fn sig_type_from_code(code: u16) -> ndn_packet::SignatureType {
    ndn_packet::SignatureType::from_code(code as u64)
}

/// Decode an NDNC-format certificate. Handles both v1 (Ed25519-only,
/// no sig_type field) and v2 layouts.
pub fn decode_cert(name: Arc<Name>, data: &[u8]) -> Result<Certificate, PibError> {
    if data.len() < 5 {
        return Err(PibError::Corrupt("cert too short".into()));
    }
    if &data[..4] != NDNC_MAGIC {
        return Err(PibError::Corrupt("invalid magic bytes".into()));
    }
    match data[4] {
        NDNC_VERSION_V1 => {
            if data.len() < 25 {
                return Err(PibError::Corrupt("v1 cert too short".into()));
            }
            let valid_from = u64::from_be_bytes(data[5..13].try_into().unwrap());
            let valid_until = u64::from_be_bytes(data[13..21].try_into().unwrap());
            let pk_len = u32::from_be_bytes(data[21..25].try_into().unwrap()) as usize;
            if data.len() < 25 + pk_len {
                return Err(PibError::Corrupt("v1 cert data truncated".into()));
            }
            let pk = Bytes::copy_from_slice(&data[25..25 + pk_len]);
            Ok(Certificate {
                name,
                public_key: pk,
                valid_from,
                valid_until,
                issuer: None,
                signed_region: None,
                sig_value: None,
                // v1 predates sig_type — default Ed25519.
                sig_type: ndn_packet::SignatureType::SignatureEd25519,
            })
        }
        NDNC_VERSION_V2 => {
            if data.len() < 27 {
                return Err(PibError::Corrupt("v2 cert too short".into()));
            }
            let sig_type_code = u16::from_be_bytes(data[5..7].try_into().unwrap());
            let valid_from = u64::from_be_bytes(data[7..15].try_into().unwrap());
            let valid_until = u64::from_be_bytes(data[15..23].try_into().unwrap());
            let pk_len = u32::from_be_bytes(data[23..27].try_into().unwrap()) as usize;
            if data.len() < 27 + pk_len {
                return Err(PibError::Corrupt("v2 cert data truncated".into()));
            }
            let pk = Bytes::copy_from_slice(&data[27..27 + pk_len]);
            Ok(Certificate {
                name,
                public_key: pk,
                valid_from,
                valid_until,
                issuer: None,
                signed_region: None,
                sig_value: None,
                sig_type: sig_type_from_code(sig_type_code),
            })
        }
        v => Err(PibError::Corrupt(format!("unknown NDNC version {v}"))),
    }
}

/// Compute a hex-encoded SHA-256 of the canonical name bytes for use as a
/// stable, filesystem-safe directory name.
fn name_hash(name: &Name) -> String {
    use sha2::Digest;
    let mut bytes: Vec<u8> = Vec::new();
    for comp in name.components() {
        let len = comp.value.len() as u32;
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(&comp.value);
    }
    let hash = sha2::Sha256::digest(&bytes);
    hex_encode(&hash)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Convert a `Name` to its NDN URI form. Non-URI-safe bytes are
/// percent-encoded as `%XX`.
pub fn name_to_uri(name: &Name) -> String {
    if name.components().is_empty() {
        return "/".to_string();
    }
    // Use the canonical NDN URI form so *typed* components (version,
    // timestamp, segment, …) round-trip. The previous value-only encoding
    // dropped the component type, so an anchor whose cert name carried a
    // typed version (`…/self/v=0`) reloaded as a *generic* component and no
    // longer matched the on-wire KeyLocator — signed commands then failed
    // validation with "signing certificate not yet resolved".
    name.to_string()
}

pub fn name_from_uri(uri: &str) -> Result<Name, PibError> {
    if uri == "/" || uri.is_empty() {
        return Ok(Name::root());
    }
    // Canonical parse — the inverse of [`name_to_uri`]. Round-trips typed
    // components so a reloaded anchor name equals the original (and the
    // on-wire KeyLocator). Legacy value-only `name.uri` files (all-generic
    // names) still parse identically.
    uri.parse::<Name>().map_err(|_| PibError::InvalidName)
}

fn list_names_in(dir: &Path) -> Result<Vec<Name>, PibError> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let uri_path = path.join("name.uri");
        if uri_path.exists() {
            let uri = std::fs::read_to_string(&uri_path)?;
            if let Ok(name) = name_from_uri(uri.trim()) {
                names.push(name);
            }
        }
    }
    Ok(names)
}

fn random_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed[..]).expect("system RNG unavailable");
    seed
}

/// Tests: `path` made a PIB that keeps new keys in files (the operator's
/// `--key-store file`), returned for a constructor that opens it.
#[cfg(test)]
pub(crate) fn file_keys_at(path: &Path) -> &Path {
    FilePib::create(path, None, KeyStore::File).expect("a PIB keeping keys in files");
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Signer;
    use bytes::Bytes;
    use ndn_packet::NameComponent;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn key_name(s: &str) -> Name {
        Name::from_components([NameComponent::generic(Bytes::copy_from_slice(s.as_bytes()))])
    }

    fn tmp_pib() -> (tempfile::TempDir, FilePib) {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, crate::keeper::KeyStore::File).unwrap();
        (dir, pib)
    }

    /// The item lock is a `flock(2)` lock taken through libc, the call Android
    /// supports where std's `File::lock` does not: an exclusive holder keeps
    /// out every other flocker, shared holders admit each other and keep out
    /// an exclusive one, and a dropped file releases its lock.
    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)]
    fn the_item_lock_is_a_flock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let open = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .unwrap()
        };
        let try_flock = |file: &std::fs::File, op: libc::c_int| {
            use std::os::fd::AsRawFd;
            // SAFETY: a valid open descriptor; LOCK_NB never blocks.
            unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) == 0 }
        };
        let held = open();
        flock_item(&held, true).unwrap();
        assert!(
            !try_flock(&open(), libc::LOCK_SH),
            "exclusive keeps out a reader"
        );
        drop(held);
        let reader = open();
        flock_item(&reader, false).unwrap();
        let second = open();
        flock_item(&second, false).unwrap();
        assert!(
            !try_flock(&open(), libc::LOCK_EX),
            "readers keep out a writer"
        );
        drop((reader, second));
        assert!(try_flock(&open(), libc::LOCK_EX), "dropped files release");
    }

    /// A reader of a secret waits for the writer of its item: the state in
    /// between (here a file zeroed in place, as a shred leaves it mid-way)
    /// is never read. Without the wait the reader answers the zeros at once.
    #[test]
    fn a_reader_never_sees_a_secret_mid_write() {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let (_dir, pib) = tmp_pib();
        let name = key_name("/alice/secret");
        pib.store_secret(&name, &[7; 32]).unwrap();
        let item = pib.secret_item(&name).unwrap();
        let lock = pib.lock_item(&item).unwrap();
        let path = item.dir.join(SECRET_FILE);
        std::fs::write(&path, [0u8; 32]).unwrap();
        let (tx, rx) = channel();
        let reader = {
            let (pib, name) = (pib.clone(), name.clone());
            std::thread::spawn(move || tx.send(pib.secret(&name).unwrap().unwrap().to_vec()))
        };
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Err(RecvTimeoutError::Timeout) => {}
            got => panic!("the reader did not wait for the writer: {got:?}"),
        }
        secure_fs::write_private(&path, [7u8; 32]).unwrap();
        drop(lock);
        assert_eq!(rx.recv().unwrap(), vec![7u8; 32]);
        reader.join().unwrap().unwrap();
    }

    /// `protect_all` racing a writer that decided on a file (the old
    /// policy) waits for it and protects what it wrote: no plaintext is left
    /// once `protect_all` returns with the keeper policy recorded.
    #[test]
    fn protect_all_protects_a_write_that_read_the_old_policy() {
        let dir = tempfile::tempdir().unwrap();
        let keeper: Arc<dyn SecretKeeper> = Arc::new(crate::keeper::MemoryKeeper::new());
        let pib = FilePib::create(dir.path(), Some(keeper), KeyStore::File).unwrap();
        let name = key_name("/alice/secret");
        let item = pib.secret_item(&name).unwrap();
        let lock = pib.lock_item(&item).unwrap();
        assert_eq!(pib.open_item(&item).unwrap(), KeyStore::File);
        let protect = {
            let pib = pib.clone();
            std::thread::spawn(move || pib.protect_all())
        };
        pib.write_item(&item, KeyStore::File, &[7; 32], "").unwrap();
        drop(lock);
        protect.join().unwrap().unwrap();
        assert_eq!(pib.new_keys().unwrap(), Some(KeyStore::OsKeyring));
        assert_eq!(
            pib.secret_custody(&name).unwrap(),
            Some(KeyCustody::OsKeyring)
        );
        assert_eq!(pib.secret(&name).unwrap().unwrap().as_slice(), &[7u8; 32]);
    }

    /// Looking up a name nothing is kept under writes nothing: no lock file
    /// per name asked for, and a read-only PIB answers `None`.
    #[test]
    fn reading_an_absent_item_writes_nothing() {
        let (dir, pib) = tmp_pib();
        assert!(pib.secret(&key_name("/alice/none")).unwrap().is_none());
        assert!(pib.export_pkcs8(&key_name("/alice/none")).is_err());
        assert!(!dir.path().join(LOCKS_DIR).exists());
    }

    /// A refused key write leaves a directory it found as it was: the
    /// certificate stored there stays and no name appears in `list_keys`.
    #[test]
    fn a_refused_key_write_leaves_a_found_directory_alone() {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, KeyStore::OsKeyring).unwrap();
        let name = key_name("/alice/KEY/k");
        let signer = Ed25519Signer::from_seed(&[4; 32], name.clone());
        let cert = Certificate {
            name: Arc::new(name.clone()),
            public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        pib.store_cert(&name, &cert).unwrap();
        assert!(pib.generate_ed25519(&name).is_err(), "no keeper: refused");
        assert!(pib.get_cert(&name).is_ok(), "the certificate stays");
        assert!(pib.list_keys().unwrap().is_empty(), "no name without a key");
    }

    fn now_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    #[test]
    fn create_pib_creates_dirs() {
        let dir = tempfile::tempdir().unwrap();
        FilePib::create(dir.path(), None, crate::keeper::KeyStore::File).unwrap();
        assert!(dir.path().join("keys").exists());
        assert!(dir.path().join("anchors").exists());
    }

    #[test]
    fn open_nonexistent_pib_errors() {
        let r = FilePib::open("/tmp/ndn_pib_nonexistent_xyz_abc", None);
        assert!(r.is_err());
    }

    /// Every entry under `root` is owner-only (no group/other bits).
    #[cfg(unix)]
    fn assert_owner_only(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(root).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{} is {:o}", root.display(), mode & 0o777);
        if root.is_dir() {
            for e in std::fs::read_dir(root).unwrap() {
                assert_owner_only(&e.unwrap().path());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn keys_and_dirs_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // A world-readable PIB root must not leak keys either.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let pib = FilePib::create(dir.path(), None, crate::keeper::KeyStore::File).unwrap();
        pib.generate_ed25519(&key_name("a")).unwrap();
        pib.generate_ecdsa_p256(&key_name("b")).unwrap();
        assert_owner_only(dir.path());
    }

    #[cfg(unix)]
    #[test]
    fn open_tightens_existing_pib() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, pib) = tmp_pib();
        pib.generate_ed25519(&key_name("a")).unwrap();
        let keydir = pib.existing_key_dir(&key_name("a")).unwrap();
        let set = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        set(&keydir.join("private.pkcs8.der"), 0o644);
        set(&keydir, 0o755);
        set(&dir.path().join("keys"), 0o755);
        set(dir.path(), 0o755);
        let pib = FilePib::open(dir.path(), None).unwrap();
        assert_owner_only(dir.path());
        assert!(pib.get_signer(&key_name("a")).is_ok());
    }

    #[test]
    fn generate_and_retrieve_signer() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("mykey");
        pib.generate_ed25519(&name).unwrap();
        let signer = pib.get_signer(&name).unwrap();
        assert_eq!(signer.key_name(), &name);
        assert_eq!(
            signer.sig_type(),
            ndn_packet::SignatureType::SignatureEd25519
        );
    }

    #[test]
    fn generate_and_retrieve_ecdsa_signer() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("ecdsa-key");
        let signer = pib.generate_ecdsa_p256(&name).unwrap();
        assert_eq!(
            signer.sig_type(),
            ndn_packet::SignatureType::SignatureSha256WithEcdsa
        );

        let loaded = pib.get_signer(&name).unwrap();
        assert_eq!(loaded.key_name(), &name);
        assert_eq!(
            loaded.sig_type(),
            ndn_packet::SignatureType::SignatureSha256WithEcdsa
        );

        let sig = loaded.sign_sync(b"hello pib ecdsa").expect("sign");
        assert!(!sig.is_empty(), "ECDSA signature must not be empty");
    }

    /// Legacy `private.key` (32-byte raw Ed25519 seed, no PKCS#8) still
    /// opens via the back-compat fallback.
    #[test]
    fn legacy_raw_seed_file_still_loads_as_ed25519() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("legacy");
        let dir = pib.key_dir(&name).unwrap();
        let seed = [0xCDu8; 32];
        std::fs::write(dir.join("private.key"), seed).unwrap();
        std::fs::write(dir.join("name.uri"), name_to_uri(&name)).unwrap();

        let loaded = pib.get_signer(&name).unwrap();
        assert_eq!(loaded.key_name(), &name);
        assert_eq!(
            loaded.sig_type(),
            ndn_packet::SignatureType::SignatureEd25519
        );
    }

    #[test]
    fn get_signer_missing_key_errors() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("missing");
        assert!(matches!(
            pib.get_signer(&name),
            Err(PibError::KeyNotFound(_))
        ));
    }

    #[test]
    fn delete_key_removes_it() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("delkey");
        pib.generate_ed25519(&name).unwrap();
        pib.delete_key(&name).unwrap();
        assert!(matches!(
            pib.get_signer(&name),
            Err(PibError::KeyNotFound(_))
        ));
    }

    #[test]
    fn list_keys_returns_all() {
        let (_dir, pib) = tmp_pib();
        let n1 = key_name("key1");
        let n2 = key_name("key2");
        pib.generate_ed25519(&n1).unwrap();
        pib.generate_ed25519(&n2).unwrap();
        let mut keys = pib.list_keys().unwrap();
        keys.sort_by_key(|a| a.to_string());
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn store_and_get_cert() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("certkey");
        let signer = pib.generate_ed25519(&name).unwrap();
        let pk = Bytes::copy_from_slice(&signer.public_key_bytes());
        let now = now_ns();
        let cert = Certificate {
            name: Arc::new(name.clone()),
            public_key: pk.clone(),
            valid_from: now,
            valid_until: now + 365 * 24 * 3600 * 1_000_000_000u64,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        pib.store_cert(&name, &cert).unwrap();
        let loaded = pib.get_cert(&name).unwrap();
        assert_eq!(loaded.public_key, pk);
        assert_eq!(loaded.valid_from, now);
    }

    #[test]
    fn get_cert_missing_errors() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("nocert");
        pib.generate_ed25519(&name).unwrap();
        assert!(matches!(
            pib.get_cert(&name),
            Err(PibError::CertNotFound(_))
        ));
    }

    #[test]
    fn trust_anchor_roundtrip() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("anchor");
        let cert = Certificate {
            name: Arc::new(name.clone()),
            public_key: Bytes::from_static(&[0xAB; 32]),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        pib.add_trust_anchor(&name, &cert).unwrap();
        let anchors = pib.trust_anchors().unwrap();
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0].public_key.as_ref(), &[0xABu8; 32]);
    }

    #[test]
    fn list_anchors_returns_names() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("ta");
        let cert = Certificate {
            name: Arc::new(name.clone()),
            public_key: Bytes::from_static(&[1u8; 32]),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        pib.add_trust_anchor(&name, &cert).unwrap();
        let names = pib.list_anchors().unwrap();
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn name_uri_roundtrip_ascii() {
        let name = Name::from_components([
            NameComponent::generic(Bytes::from_static(b"ndn")),
            NameComponent::generic(Bytes::from_static(b"router1")),
        ]);
        let uri = name_to_uri(&name);
        assert_eq!(uri, "/ndn/router1");
        let back = name_from_uri(&uri).unwrap();
        assert_eq!(back, name);
    }

    #[test]
    fn name_uri_roundtrip_binary() {
        let name = Name::from_components([
            NameComponent::generic(Bytes::from_static(b"ndn")),
            NameComponent::generic(Bytes::from(vec![0x08, 0x01, 0xFF])),
        ]);
        let uri = name_to_uri(&name);
        let back = name_from_uri(&uri).unwrap();
        assert_eq!(back, name);
    }

    #[test]
    fn root_name_uri() {
        let uri = name_to_uri(&Name::root());
        assert_eq!(uri, "/");
        let back = name_from_uri(&uri).unwrap();
        assert_eq!(back, Name::root());
    }

    #[test]
    fn cert_encode_decode_roundtrip() {
        let name = Arc::new(key_name("enc"));
        let cert = Certificate {
            name: Arc::clone(&name),
            public_key: Bytes::from_static(&[0x55; 32]),
            valid_from: 1_000_000,
            valid_until: 9_999_999,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let encoded = encode_cert(&cert);
        let decoded = decode_cert(Arc::clone(&name), &encoded).unwrap();
        assert_eq!(decoded.public_key, cert.public_key);
        assert_eq!(decoded.valid_from, cert.valid_from);
        assert_eq!(decoded.valid_until, cert.valid_until);
    }

    #[test]
    fn corrupt_cert_errors() {
        let name = Arc::new(key_name("bad"));
        assert!(decode_cert(name.clone(), b"").is_err());
        assert!(decode_cert(name.clone(), b"BADC\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").is_err());
    }

    #[test]
    fn store_safebag_rejects_garbage_wire() {
        let (_dir, pib) = tmp_pib();
        let name = key_name("alice");
        let err = pib
            .store_safebag(&name, b"\x00not-a-safebag", b"pw")
            .unwrap_err();
        assert!(matches!(err, PibError::Corrupt(_)));
        // No partial state on disk — the rejected import must not
        // leave a half-written keys/<hash>/ behind.
        assert!(pib.existing_key_dir(&name).is_none());
    }

    // Positive round-trip coverage for `store_safebag` lives in
    // `crates/ndn-mgmt/tests/` — the witness builds a real
    // SafeBag from a generated identity, fires the
    // `security/safebag-import` verb, and asserts the PIB exposes
    // the key after import. Keeping this unit-test surface narrow to
    // the error paths avoids duplicating cert-wire helpers across
    // crates.

    /// `default_key` only considers the identity's own keys and prefers the
    /// most recently issued valid certificate (e.g. an enrolled key).
    #[test]
    fn default_key_selects_identity_key_most_recently_certified() {
        let (_dir, pib) = tmp_pib();
        let n = |s: &str| -> Name { s.parse().unwrap() };
        let cert = |name: &Name, valid_from: u64, valid_until: u64| Certificate {
            name: Arc::new(name.clone()),
            public_key: Bytes::from_static(&[1; 32]),
            valid_from,
            valid_until,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let now = now_ns();
        let hour = 3_600_000_000_000;

        let id = n("/home/bob/node");
        let older = n("/home/bob/node/KEY/aa");
        let newer = n("/home/bob/node/KEY/bb");
        let expired = n("/home/bob/node/KEY/00");
        let other = n("/home/bob/node/sub/KEY/zz");
        for k in [&older, &newer, &expired, &other] {
            pib.generate_ed25519(k).unwrap();
        }
        pib.store_cert(&older, &cert(&older, now - 2 * hour, now + hour))
            .unwrap();
        pib.store_cert(&newer, &cert(&newer, now - hour, now + hour))
            .unwrap();
        pib.store_cert(&expired, &cert(&expired, now - 3 * hour, now - hour))
            .unwrap();
        pib.store_cert(&other, &cert(&other, now, now + hour))
            .unwrap();

        assert_eq!(
            pib.identity_keys(&id).unwrap(),
            vec![expired.clone(), older, newer.clone()]
        );
        assert_eq!(pib.default_key(&id).unwrap(), Some(newer));
        assert_eq!(pib.default_key(&n("/home/bob")).unwrap(), None);

        // No valid cert at all: first key in name order.
        let (_dir2, bare) = tmp_pib();
        for k in ["/x/KEY/b", "/x/KEY/a"] {
            bare.generate_ed25519(&n(k)).unwrap();
        }
        assert_eq!(bare.default_key(&n("/x")).unwrap(), Some(n("/x/KEY/a")));
    }

    /// The default identity names an identity the PIB holds a key for, reads
    /// back after reopening, and is replaced (not appended) when changed.
    #[test]
    fn default_identity_needs_a_key_and_persists() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let (dir, pib) = tmp_pib();
        assert_eq!(pib.get_default_identity().unwrap(), None);
        assert!(matches!(
            pib.set_default_identity(&n("/home/bob/member/phone")),
            Err(PibError::KeyNotFound(_))
        ));
        assert_eq!(pib.get_default_identity().unwrap(), None);

        pib.generate_ed25519(&n("/home/bob/member/phone/KEY/a"))
            .unwrap();
        pib.generate_ed25519(&n("/home/bob/guest/phone/KEY/b"))
            .unwrap();
        pib.set_default_identity(&n("/home/bob/member/phone"))
            .unwrap();
        pib.set_default_identity(&n("/home/bob/guest/phone"))
            .unwrap();
        let reopened = FilePib::open(dir.path(), None).unwrap();
        assert_eq!(
            reopened.get_default_identity().unwrap(),
            Some(n("/home/bob/guest/phone"))
        );
    }

    /// An issued certificate is stored verbatim beside its key, and only for
    /// the key it certifies.
    #[test]
    fn issued_cert_is_stored_verbatim_for_its_key_only() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let (_dir, pib) = tmp_pib();
        let key = n("/home/bob/member/phone/KEY/a");
        let other = n("/home/bob/member/tablet/KEY/b");
        let signer = pib.generate_ed25519(&key).unwrap();
        pib.generate_ed25519(&other).unwrap();
        let wire = futures::executor::block_on(crate::manager::encode_cert_data(
            &key,
            &signer.public_key().unwrap(),
            &signer,
            now_ns(),
            now_ns() + 3_600_000_000_000,
        ))
        .unwrap();

        assert!(pib.store_issued_cert(&other, &wire).is_err());
        assert_eq!(pib.get_issued_cert(&other).unwrap(), None);
        assert!(pib.store_issued_cert(&n("/nobody/KEY/x"), &wire).is_err());
        assert!(pib.store_issued_cert(&key, b"not a data packet").is_err());

        let cert = pib.store_issued_cert(&key, &wire).unwrap();
        assert_eq!(pib.get_issued_cert(&key).unwrap(), Some(wire));
        assert_eq!(pib.get_cert(&key).unwrap().public_key, cert.public_key);
    }

    /// A key keeps every certificate under its own cert-v2 name: a renewal's
    /// new certificate and the old one coexist, the newest valid one is the
    /// key's certificate, and an expired one is dropped on the next store.
    #[test]
    fn certificates_of_a_key_coexist_and_the_newest_valid_wins() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let (_dir, pib) = tmp_pib();
        let key = n("/home/bob/member/phone/KEY/a");
        let signer = pib.generate_ed25519(&key).unwrap();
        let pk = signer.public_key().unwrap();
        let hour = 3_600_000_000_000u64;
        let issue = |name: &str, from: u64, until: u64| {
            futures::executor::block_on(crate::manager::encode_cert_data(
                &n(name),
                &pk,
                &signer,
                from,
                until,
            ))
            .unwrap()
        };
        let now = now_ns();
        let old = issue(
            "/home/bob/member/phone/KEY/a/NDNCERT/v=1",
            now - 2 * hour,
            now + hour,
        );
        let new = issue(
            "/home/bob/member/phone/KEY/a/NDNCERT/v=2",
            now - hour,
            now + 2 * hour,
        );
        pib.store_issued_cert(&key, &old).unwrap();
        pib.store_issued_cert(&key, &new).unwrap();

        assert_eq!(pib.certs(&key).unwrap().len(), 2);
        assert_eq!(pib.valid_cert_wires(&key).unwrap().len(), 2);
        assert_eq!(
            pib.get_cert(&key).unwrap().name.to_string(),
            "/home/bob/member/phone/KEY/a/NDNCERT/v=2"
        );
        assert_eq!(pib.get_issued_cert(&key).unwrap(), Some(new));

        let expired = issue(
            "/home/bob/member/phone/KEY/a/NDNCERT/v=0",
            now - 3 * hour,
            now - hour,
        );
        pib.store_issued_cert(&key, &expired).unwrap();
        let third = issue(
            "/home/bob/member/phone/KEY/a/NDNCERT/v=3",
            now,
            now + 3 * hour,
        );
        pib.store_issued_cert(&key, &third).unwrap();
        let names: Vec<String> = pib
            .certs(&key)
            .unwrap()
            .iter()
            .map(|c| c.name.to_string())
            .collect();
        assert_eq!(
            names.len(),
            3,
            "the expired certificate is dropped: {names:?}"
        );
        assert!(!names.iter().any(|n| n.ends_with("v=0")));
    }

    /// A PIB written by an earlier release (a key-named certificate as
    /// `cert.data` plus its `cert.ndnc` summary) still loads; a newer cert-v2
    /// certificate stored later supersedes it without rewriting it.
    #[test]
    fn legacy_key_named_certificate_still_loads() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let (_dir, pib) = tmp_pib();
        let key = n("/home/bob/member/phone/KEY/a");
        let signer = pib.generate_ed25519(&key).unwrap();
        let pk = signer.public_key().unwrap();
        let now = now_ns();
        let hour = 3_600_000_000_000u64;
        let legacy = futures::executor::block_on(crate::manager::encode_cert_data(
            &key,
            &pk,
            &signer,
            now - hour,
            now + hour,
        ))
        .unwrap();
        let dir = pib.existing_key_dir(&key).unwrap();
        std::fs::write(dir.join("cert.data"), &legacy).unwrap();
        std::fs::write(
            dir.join("cert.ndnc"),
            encode_cert(&decode_cert_wire(&legacy).unwrap()),
        )
        .unwrap();

        let cert = pib.get_cert(&key).unwrap();
        assert_eq!(
            *cert.name, key,
            "the legacy certificate is named after its key"
        );
        assert_eq!(
            pib.certs(&key).unwrap().len(),
            1,
            "summary and Data are one certificate"
        );
        assert_eq!(pib.get_issued_cert(&key).unwrap(), Some(legacy.clone()));

        let renewed = futures::executor::block_on(crate::manager::encode_cert_data(
            &n("/home/bob/member/phone/KEY/a/NDNCERT/v=5"),
            &pk,
            &signer,
            now,
            now + 2 * hour,
        ))
        .unwrap();
        pib.store_issued_cert(&key, &renewed).unwrap();
        assert_eq!(
            pib.get_cert(&key).unwrap().name.to_string(),
            "/home/bob/member/phone/KEY/a/NDNCERT/v=5"
        );
        assert_eq!(
            std::fs::read(dir.join("cert.data")).unwrap(),
            legacy.to_vec()
        );
        assert_eq!(pib.valid_cert_wires(&key).unwrap().len(), 2);
    }
}
