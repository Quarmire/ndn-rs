//! Recovery kits, and recovering a namespace whose root device is lost.
//!
//! A **recovery kit** holds a *recovery key*: a key of its own, never a copy
//! of the root. Its public key is added as an extra anchor of the
//! namespace's trust context, marked [`KeyRole::RECOVERY_ANCHOR`], in a
//! version the root signs ([`add_recovery_anchor`]). As every anchor, it can
//! sign the next version (the continuity rule: an update is signed by an
//! anchor of the held version), so when the root device is lost the
//! recovery key takes over without any other trust machinery
//! ([`recovery_version`], [`recover_namespace_in_pib`]). A recovery anchor is
//! root-equivalent by design and is kept offline.
//!
//! Why a separate key: a hardware root cannot be exported, and a copy of
//! the root written down as words would simply be the root. A separate key
//! can be revoked on its own ([`remove_recovery_anchor`]) and several kits
//! can coexist.
//!
//! A recovery key is named `<ns>/KEY/r<16 hex>`, the hex being the first 8
//! bytes of SHA-256 over its public key ([`recovery_key_name`]), so a word
//! list alone rebuilds the key and its name. Kit formats (the owner's
//! choice; equally supported):
//!
//! - **words**: an Ed25519 key from a 32-byte seed, shown once as 24 BIP39
//!   English words ([`RecoverySeed`]); the BIP39 checksum catches a mistyped
//!   word before anything is signed. Nothing about the seed is stored.
//! - **file**: an Ed25519 key in a passphrase-sealed SafeBag (PBES2, as the
//!   root store's) wrapped in an `ndn-trust://bag` envelope that also names
//!   the namespace and its expected fingerprint ([`seal_file_kit`],
//!   [`FileKit`]).
//! - **yubikey**: a P-256 key generated on a second YubiKey's PIV slot,
//!   never exportable (the `ndn-fwd` CLI drives it).
//!
//! **Recovering** ([`recover_namespace_in_pib`], on a replacement device that
//! holds the namespace's context): a new root (in the root store the
//! operator chooses), a new CA key and a new admin device identity, all
//! with fresh key ids; the recovery key signs version `N+1` whose anchors are
//! the new root and the recovery anchors kept, whatever became of the
//! old root device: nobody can tell a broken one from a stolen one for
//! certain. `N+1` also revokes the old root key
//! and the keys the old root device held ([`KeyRole::ROOT_DEVICE`]: its CA
//! key and admin key), so every certificate chaining through the old CA
//! stops validating, and it keeps only the recovery anchors the operator
//! vouches for (the signing kit and [`RecoveryPlan::kept_kits`]): whoever
//! held the old root could have added one of their own, and the rest are
//! removed and revoked. The devices the person has in hand are certified again
//! by the new CA and need no pairing ([`LostKeys::again`]). Beside those revocations it may carry a revocation
//! cut for each of the keys it newly revokes ([`RecoveryPlan::cuts`]), so
//! what those keys published before the compromise stays accepted. Every
//! version a recovery makes carries the held version's cuts, except orphan
//! cuts and cuts naming packets outside their key's device log
//! ([`RecoveryVersion::dropped_cuts`]): `N` may have been signed by whoever
//! held the compromised root. The new
//! root then signs `N+2`, the same content ([`reissue_version`]), so the
//! newest version is root-signed and the root's fingerprint is the expected
//! fingerprint of anchor links and invites again. Every node holding
//! version `N` adopts `N+1` and `N+2` by the continuity rule, one after the
//! other ([`crate::context_update::follow_versions`]).
//!
//! **Re-certifying cut keys** ([`recertify_cut_keys`],
//! [`recertify_cut_keys_in_pib`]) is a separate step the operator confirms
//! after a recovery, having seen the cuts carried: only a
//! certificate whose public key is the one a cut names (CutKeyDigest) is
//! certified again.

use std::fmt;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use ndn_packet::{Data, Name};
use ndn_security::cert_name::{DEFAULT_ISSUER, NDNCERT_ISSUER, key_name_of, new_key_name};
use ndn_security::safebag::SafeBag;
use ndn_security::self_certifying::LINEAGE_OCTETS_MAX;
use ndn_security::{
    Certificate, Ed25519Signer, FilePib, KeyRole, OpenContextError, PibError, RevocationCut,
    SecurityManager, SignedTrustContext, SignedTrustContextError, Signer, TrustError,
    public_key_digest,
};
use ndn_trust_envelope::{
    KIT_ENDPOINTS_MAX, KIT_LINEAGE_MAX, KIT_LINEAGE_OCTETS_MAX, TrustEnvelope,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ca::{deserialize_cert, serialize_cert};
use crate::context_update::{
    BumpError, ContextBump, EncRotation, KeysToEnd, StoodList, UpdateRefusal, check_cut,
    open_context_by_hand, with_enc_rotation,
};
use crate::error::CertError;
use crate::namespace::{
    ANCHOR_CERT_FILE, CA_CERT_FILE, CA_CERT_VALIDITY_MS, DEVICE_CERT_FILE, DEVICE_CERT_VALIDITY_MS,
    NamespaceInitError, ca_dir, ca_key_name, certify_new_key, new_settings,
};
use crate::roles::{Role, RoleError, device_identity, validate_namespace};
use crate::root_device::RootDeviceError;
use crate::root_store::{
    NewRootStore, PendingRoot, RootSecret, RootStore, RootStoreError, SlotGuard, same_public_key,
};
use crate::store::{CaStore, FileCaStore};

/// Environment variable a CLI reads a file kit's passphrase from.
pub const KIT_PASSPHRASE_ENV: &str = "NDN_KIT_PASSPHRASE";
/// Environment variable a CLI reads a word kit's 24 words from (scripts,
/// tests) instead of asking.
pub const KIT_WORDS_ENV: &str = "NDN_KIT_WORDS";
/// Environment variable a CLI reads a YubiKey kit's PIV PIN from.
pub const KIT_PIN_ENV: &str = "NDN_KIT_PIN";
/// The PIV slot a YubiKey kit's key is generated in by default (`9d`, "Key
/// Management"). The kit goes on a token of its own: generating it on the
/// root's token is refused ([`SlotGuard`]).
pub const DEFAULT_KIT_SLOT: &str = "9d";
/// Words in a word kit: 256 bits of seed plus an 8-bit checksum
/// ([`ndn_trust_envelope::words`]).
pub const KIT_WORD_COUNT: usize = ndn_trust_envelope::words::WORD_COUNT;

/// A kit format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KitFormat {
    Words,
    File,
    Yubikey,
}

impl KitFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            KitFormat::Words => "words",
            KitFormat::File => "file",
            KitFormat::Yubikey => "yubikey",
        }
    }
}

impl fmt::Display for KitFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KitFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "words" => Ok(KitFormat::Words),
            "file" => Ok(KitFormat::File),
            "yubikey" => Ok(KitFormat::Yubikey),
            _ => Err(format!("unknown kit format {s:?} (words, file, yubikey)")),
        }
    }
}

/// Why a kit could not be made, opened or used, or a recovery not done.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error("these recovery words are refused: {0}. Nothing was signed")]
    BadWords(String),
    #[error("{path} is not a recovery kit: {reason}")]
    NotAKit { path: String, reason: String },
    #[error("the kit passphrase does not open {path}: nothing was signed")]
    WrongKitPassphrase { path: String },
    #[error("the kit is for {kit}, not {requested}")]
    OtherNamespace { kit: String, requested: String },
    #[error(
        "the kit's key {key} is not a recovery anchor of the trust context of {namespace} held \
         here (v{version}){hint}, so it cannot recover the namespace; nothing was signed"
    )]
    NotARecoveryAnchor {
        key: String,
        namespace: String,
        version: u64,
        hint: String,
    },
    #[error(
        "{key} is not an anchor of {namespace} v{version}, so it cannot sign its next version: \
         run this on the root device (or recover with a kit, `ndn-fwd recover`)"
    )]
    SignerNotAnAnchor {
        key: String,
        namespace: String,
        version: u64,
    },
    #[error("{0} is already an anchor of this trust context")]
    AlreadyAnAnchor(String),
    #[error("{0}: nothing was signed")]
    Escrow(String),
    #[error("the recovery anchor certificate {0} is not valid now")]
    AnchorNotValid(String),
    #[error("{0} signs this version, so it cannot remove itself from the anchors")]
    RemovesSigner(String),
    #[error(
        "the revocation cut is for {key}, which this recovery does not newly revoke (it revokes \
         {}): a recovery carries cuts only for the keys it revokes. Leave that cut out; a key of \
         the namespace that is not revoked yet is revoked with its cut on the new root device \
         afterwards (`ndn-fwd revoke {key} --cut <file>`)",
        .revoking.join(", ")
    )]
    CutNotRevoked {
        key: String,
        /// The keys the recovery newly revokes.
        revoking: Vec<String>,
    },
    #[error("{key} is not the key of a device of {namespace}; nothing was signed")]
    NotADeviceKey { key: String, namespace: String },
    #[error(
        "{0} would be revoked, so it can't be certified again; nothing was signed. Recover without \
         it, then let it in from there"
    )]
    CertifiedAndRevoked(String),
    /// What was asked before signing ([`LostKeys::asked`]) refused.
    #[error("{0}; nothing was signed")]
    Asked(Box<dyn std::error::Error + Send + Sync>),
    #[error("two revocation cuts are given for {0}: a key has one cut. Give each key's cut once")]
    DuplicateCut(String),
    #[error("{0}; nothing was signed")]
    Cut(BumpError),
    /// The version needs a rotation of the person encryption key
    /// ([`BumpError::EncRotationRequired`]).
    #[error("{0}; nothing was signed")]
    EncRotation(BumpError),
    #[error("the CA store {}: {source}", .dir.display())]
    CaStore {
        dir: PathBuf,
        #[source]
        source: CertError,
    },
    #[error(transparent)]
    RootDevice(Box<RootDeviceError>),
    #[error(
        "{pib} holds the root of {namespace} ({kind} root store): this already is a root \
         device of the namespace. Recover on a replacement device whose PIB holds no root of \
         {namespace} (the roots of other trusted prefixes may stay)"
    )]
    AlreadyRootDevice {
        pib: String,
        namespace: String,
        kind: String,
    },
    #[error(
        "{path} exists: this PIB already holds a CA identity of the namespace. Recover into the \
         PIB of a device that runs no CA of it"
    )]
    CaPresent { path: PathBuf },
    #[error("refusing to revoke {name}: it covers the anchor {anchor} of the new version")]
    CoversAnchor { name: String, anchor: String },
    #[error(
        "the version of the recovery isn't what it was to be: {name} {why}. Nothing was signed. \
         Whoever had the lost root wrote something into the version recovered from that this \
         program doesn't know: recover with a newer one"
    )]
    NotAsMade { name: String, why: &'static str },
    #[error("context version {0} cannot be bumped")]
    VersionExhausted(u64),
    #[error(
        "a recovery from {namespace} v{version} cannot sign v{asked}: the version it signs comes \
         after the one it recovers from; nothing was signed"
    )]
    VersionNotAfter {
        namespace: String,
        version: u64,
        asked: u64,
    },
    #[error("the held context is not a valid signed trust context: {0}")]
    Unreadable(#[from] OpenContextError),
    #[error("trust context: {0}")]
    Context(#[from] SignedTrustContextError),
    #[error("the new version would not be adopted by holders of the current one: {0}")]
    Continuity(#[from] UpdateRefusal),
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(transparent)]
    RootStore(#[from] RootStoreError),
    #[error(transparent)]
    Pib(#[from] PibError),
    #[error(transparent)]
    Role(#[from] RoleError),
    #[error(transparent)]
    Init(#[from] NamespaceInitError),
    #[error("YubiKey: {0}")]
    Yubikey(String),
    #[error(
        "this YubiKey's firmware is {firmware}: a recovery kit made on it could never be opened, \
         as reading its key back needs the PIV slot metadata of firmware 5.3 or later. Use a \
         YubiKey with firmware 5.3 or later, or a words or file kit; nothing was generated"
    )]
    KitFirmwareTooOld { firmware: String },
    #[error("I/O on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An Ed25519 key is carried raw by in-memory signers and as SPKI by some
/// certificates; a recovery key's name is derived from the raw form.
fn canonical_public_key(public_key: &[u8]) -> &[u8] {
    if ndn_security::spki::is_ed25519_spki(public_key) {
        // An Ed25519 SPKI ends with the raw 32-byte key.
        return &public_key[public_key.len() - 32..];
    }
    public_key
}

/// The name of the recovery key with `public_key` in `namespace`:
/// `<ns>/KEY/r<hex of the first 8 bytes of SHA-256(public key)>`.
pub fn recovery_key_name(namespace: &Name, public_key: &[u8]) -> Name {
    let digest = Sha256::digest(canonical_public_key(public_key));
    namespace
        .clone()
        .append("KEY")
        .append(format!("r{}", hex(&digest[..8])))
}

// ── Word kits ──────────────────────────────────────────────────────────────

/// The 32-byte seed of a word kit's Ed25519 recovery key. Zeroed on drop.
pub struct RecoverySeed(Zeroizing<[u8; 32]>);

impl RecoverySeed {
    /// A fresh seed from the system RNG.
    pub fn generate() -> Result<Self, RecoveryError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut seed[..])
            .map_err(|_| TrustError::KeyStore("system RNG unavailable".into()))?;
        Ok(Self(seed))
    }

    /// The seed the 24 BIP39 English `words` encode. Case and spacing do
    /// not matter; a word outside the list, a wrong count or a checksum
    /// mismatch (a mistyped or swapped word) is refused.
    pub fn from_words(words: &str) -> Result<Self, RecoveryError> {
        use ndn_trust_envelope::words::{WordsError, decode};
        let seed = decode(words).map_err(|e| {
            RecoveryError::BadWords(match e {
                WordsError::Count(count) => {
                    format!("{count} words; a recovery kit has {KIT_WORD_COUNT}")
                }
                other => other.to_string(),
            })
        })?;
        Ok(Self(seed))
    }

    /// The seed as 24 BIP39 English words, space-separated.
    pub fn to_words(&self) -> Zeroizing<String> {
        ndn_trust_envelope::words::encode(&self.0)
    }

    /// The recovery key of `namespace` this seed makes, named
    /// [`recovery_key_name`].
    pub fn signer(&self, namespace: &Name) -> Ed25519Signer {
        let probe = Ed25519Signer::from_seed(&self.0, Name::root());
        let name = recovery_key_name(namespace, &probe.public_key_bytes());
        Ed25519Signer::from_seed(&self.0, name)
    }

    /// The X25519 public key of this seed's escrow key (stage 1d rule 10):
    /// HKDF-SHA256 of the seed with info `ndn/enc-escrow`, clamped —
    /// derived by [`ndn_security::RecoverySeedRef`], the one derivation.
    pub fn escrow_key(&self) -> [u8; 32] {
        ndn_security::RecoverySeedRef(&self.0).escrow_public()
    }

    /// Open the escrow `grants` (each verified by the caller under rule G)
    /// with this seed's escrow key
    /// `escrow_key`, keeping the person keys opened in `keys`; answers their
    /// names. The escrow secret is never stored and the seed never leaves
    /// ([`ndn_security::EncKeys::open_escrowed`]).
    pub fn open_escrowed(
        &self,
        keys: &ndn_security::EncKeys,
        escrow_key: &Name,
        grants: &[ndn_security::person_enc::EscrowGrant],
    ) -> Result<Vec<Name>, ndn_refusal::Refused> {
        keys.open_escrowed(&ndn_security::RecoverySeedRef(&self.0), escrow_key, grants)
    }

    /// What [`Self::open_escrowed`] would keep from `grants`, keeping
    /// nothing ([`ndn_security::EncKeys::escrow_opens`]).
    pub fn escrow_opens(
        &self,
        escrow_key: &Name,
        grants: &[ndn_security::person_enc::EscrowGrant],
    ) -> Result<Vec<(Name, ndn_security::KeyId, bool)>, ndn_refusal::Refused> {
        ndn_security::EncKeys::escrow_opens(
            &ndn_security::RecoverySeedRef(&self.0),
            escrow_key,
            grants,
        )
    }

    fn pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
        ndn_security::safebag::ed25519_seed_to_pkcs8(&self.0)
            .map(Zeroizing::new)
            .map_err(|e| TrustError::KeyStore(e.to_string()).into())
    }
}

/// The recovery key's self-signed anchor certificate
/// (`<key>/self/<version>`, never expiring like the root's), signed through
/// the signer's async path (a hardware kit signs on the token).
pub async fn recovery_anchor(signer: Arc<dyn Signer>) -> Result<Certificate, RecoveryError> {
    let key = signer.key_name().clone();
    let public_key = signer
        .public_key()
        .ok_or_else(|| TrustError::KeyStore(format!("{key} reports no public key")))?;
    let mgr = SecurityManager::new();
    mgr.register_signer(key.clone(), signer);
    Ok(mgr
        .issue_self_signed_async(&key, public_key, u64::MAX)
        .await?)
}

// ── File kits ──────────────────────────────────────────────────────────────

/// The NFC form of a UTF-8 kit passphrase, when it differs from the bytes
/// given: a file kit is sealed with it, so the same text typed through an
/// input method that produces another normalization still opens the kit.
/// `None` for a passphrase already in NFC or not UTF-8 (used as given).
fn nfc_passphrase(passphrase: &[u8]) -> Option<Zeroizing<String>> {
    use unicode_normalization::{UnicodeNormalization, is_nfc};
    let text = std::str::from_utf8(passphrase).ok()?;
    (!is_nfc(text)).then(|| Zeroizing::new(text.nfc().collect()))
}

/// What a file kit carries outside its sealed key: public, and rewritten
/// without the passphrase ([`refresh_file_kit`]). Nothing here is trusted
/// for being in the file: a recovery checks the lineage from the genesis a
/// self-certifying name hashes, and never takes an ordinary namespace on
/// what the file says (an expected fingerprint written beside the key could
/// be rewritten by anyone who can write the file).
#[derive(Debug, Default)]
pub struct KitPublic {
    /// The namespace's shortest lineage up to the kit's version, oldest
    /// first, its last the kit's version `V_kit` ([`kit_lineage`]); empty for
    /// a kit made before kits carried one; the kit's version alone when the
    /// lineage is over the bound (such a kit recovers only from the
    /// network, its version a floor).
    pub lineage: Vec<Data>,
    /// When the lineage was written (Unix seconds): the date a confirmation
    /// of a recovery from the kit's own copy names.
    pub written_secs: Option<u64>,
    /// The person's Hub's endpoints (its R42 `NodeEndpoints`, as the CA
    /// recorded them): where a recovery may look for the newest version.
    /// Hints only: they prove no reachability, and what is fetched verifies
    /// on its own.
    pub endpoints: Vec<SocketAddr>,
}

/// A kit file's `written_secs` (Unix seconds) as a person reads it:
/// `YYYY-MM-DD HH:MM UTC`. It is what the file says — written beside the
/// sealed key, so a host shows it as the date written in the file.
pub fn kit_written_date(written_secs: u64) -> String {
    let iso = ndn_security::iso8601::format_iso_basic(written_secs.saturating_mul(1_000_000_000));
    let iso = String::from_utf8_lossy(&iso);
    format!(
        "{}-{}-{} {}:{} UTC",
        &iso[0..4],
        &iso[4..6],
        &iso[6..8],
        &iso[9..11],
        &iso[11..13]
    )
}

/// The most octets a file kit is written with, all versions together: it is
/// handed to the running device in one message of 64 KiB, with the rest of it
/// and at worst in base64 (4 octets for 3). A reader takes more
/// ([`KIT_LINEAGE_OCTETS_MAX`]).
pub const KIT_COPY_OCTETS_MAX: usize = 44 * 1024;

/// The lineage a file kit carries, from the versions of its namespace held
/// (oldest first, ending with the newest, the kit's version):
/// [`crate::shortest_lineage`] then the newest. What tells how a kit came is
/// left out before anything else. Over [`KIT_LINEAGE_MAX`]
/// versions, what is adopted offline ([`LINEAGE_OCTETS_MAX`] before the
/// newest) or what a frame to the running device holds
/// ([`KIT_COPY_OCTETS_MAX`]), the newest alone (never a lineage cut short):
/// the kit's version stays a floor of what a recovery fetches, and the kit
/// then recovers from the network only. Empty when no version is given.
pub fn kit_lineage(versions: &[Data]) -> Vec<Data> {
    let Some(newest) = versions.last() else {
        return Vec::new();
    };
    let newest = Data::decode(newest.raw().clone()).expect("a Data decodes from its own wire");
    let before = KIT_COPY_OCTETS_MAX.saturating_sub(newest.raw().len());
    let before = before.min(LINEAGE_OCTETS_MAX);
    let mut lineage = crate::onboarding::lineage_within(versions, KIT_LINEAGE_MAX - 1, before);
    let octets: usize = lineage.iter().map(|d| d.raw().len()).sum();
    if lineage.len() + 1 > KIT_LINEAGE_MAX
        || octets > before
        || newest.raw().len() > KIT_COPY_OCTETS_MAX
    {
        return vec![newest];
    }
    lineage.push(newest);
    lineage
}

/// Whether `cert` is signed by its own key (a self-signed anchor
/// certificate): only the holder of the key can make one, so its name is
/// the one that key chose.
fn self_signed(cert: &Certificate) -> bool {
    let (Some(region), Some(sig)) = (&cert.signed_region, &cert.sig_value) else {
        return false;
    };
    matches!(
        ndn_security::verify_public_key_signature(cert.sig_type, region, sig, &cert.public_key),
        Ok(ndn_security::VerifyOutcome::Valid)
    )
}

/// A file kit's content: the `ndn-trust://bag` URI of an envelope carrying
/// the recovery key's SafeBag — its anchor certificate and the key sealed
/// with `passphrase` (in Unicode NFC when it is UTF-8) — plus the
/// namespace and, outside the sealed key, `public`.
pub fn seal_file_kit(
    seed: &RecoverySeed,
    anchor: &Certificate,
    namespace: &Name,
    public: &KitPublic,
    passphrase: &RootSecret,
) -> Result<String, RecoveryError> {
    if passphrase.expose().is_empty() {
        return Err(RootStoreError::Secret("refusing an empty kit passphrase".into()).into());
    }
    let wire = anchor
        .data_wire()
        .ok_or_else(|| TrustError::KeyStore("the recovery anchor has no signed wire".into()))?;
    let pkcs8 = seed.pkcs8()?;
    let nfc = nfc_passphrase(passphrase.expose());
    let password = nfc
        .as_ref()
        .map_or(passphrase.expose(), |nfc| nfc.as_bytes());
    let bag = SafeBag::encrypt(wire, &pkcs8, password)
        .map_err(|e| TrustError::KeyStore(e.to_string()))?;
    Ok(kit_envelope(&anchor.key_name(), bag.encode(), namespace, public).to_uri())
}

/// The envelope of a file kit: the sealed key `safebag` of `key_name`,
/// the namespace, and `public`.
fn kit_envelope(
    key_name: &Name,
    safebag: bytes::Bytes,
    namespace: &Name,
    public: &KitPublic,
) -> TrustEnvelope {
    TrustEnvelope::Bag {
        key_name: key_name.to_string(),
        safebag,
        namespace: Some(namespace.to_string()),
        fingerprint: None,
        lineage: public.lineage.iter().map(|d| d.raw().clone()).collect(),
        lineage_at: public.written_secs,
        endpoints: public.endpoints.clone(),
    }
}

/// The most octets a kit file has: its lineage takes 4 for 3 in base64url,
/// which leaves plenty for what is beside it. No more is read of one.
pub const KIT_FILE_OCTETS_MAX: usize = 2 * KIT_LINEAGE_OCTETS_MAX;

/// What a kit file holds, given by a host that has no path of it: a phone's
/// file picker gives a stream. Read no more of that than
/// [`KIT_FILE_OCTETS_MAX`] and one octet; nothing of it goes to the disk.
/// Its key is sealed, as in the file.
#[derive(Clone, PartialEq, Eq)]
pub struct KitText(Arc<[u8]>);

impl KitText {
    pub fn new(held: impl AsRef<[u8]>) -> Self {
        Self(held.as_ref().into())
    }
}

/// Not what it holds: whoever has that can try passphrases.
impl fmt::Debug for KitText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KitText")
    }
}

/// What a kit given as [`KitText`] is called where another has its path.
const GIVEN: &str = "the kit file given";

/// A file kit that was read, still sealed.
#[derive(Debug)]
pub struct FileKit {
    path: PathBuf,
    /// The namespace the kit recovers.
    pub namespace: Name,
    /// The recovery key's name.
    pub key_name: Name,
    /// The recovery key's public key (from its anchor certificate).
    pub public_key: bytes::Bytes,
    /// What it carries outside the sealed key.
    pub public: KitPublic,
    bag: SafeBag,
    /// The sealed key as the file carries it, rewritten as it is.
    sealed: bytes::Bytes,
}

impl FileKit {
    /// Read the kit at `path` (its `ndn-trust://bag` URI). Its lineage, when
    /// it carries one, is read as Data only: what verifies it is the
    /// recovery that uses it.
    pub fn read(path: &Path) -> Result<FileKit, RecoveryError> {
        let mut held = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| {
                let most = KIT_FILE_OCTETS_MAX as u64 + 1;
                file.take(most).read_to_end(&mut held)
            })
            .map_err(|source| RecoveryError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        Self::of(&held, path)
    }

    /// [`read`](Self::read) of what the file holds.
    pub fn given(text: &KitText) -> Result<FileKit, RecoveryError> {
        Self::of(&text.0, Path::new(GIVEN))
    }

    fn of(held: &[u8], path: &Path) -> Result<FileKit, RecoveryError> {
        let shown = path.display().to_string();
        let not_a_kit = |reason: String| RecoveryError::NotAKit {
            path: shown.clone(),
            reason,
        };
        if held.len() > KIT_FILE_OCTETS_MAX {
            return Err(not_a_kit(format!(
                "it has more than {KIT_FILE_OCTETS_MAX} octets"
            )));
        }
        let text = std::str::from_utf8(held).map_err(|_| not_a_kit("it isn't text".into()))?;
        let envelope =
            TrustEnvelope::from_uri(text.trim()).map_err(|e| not_a_kit(e.to_string()))?;
        let TrustEnvelope::Bag {
            key_name,
            safebag,
            namespace: Some(namespace),
            fingerprint: _,
            lineage,
            lineage_at,
            endpoints,
        } = envelope
        else {
            return Err(not_a_kit(
                "not an ndn-trust://bag envelope naming a namespace".into(),
            ));
        };
        let namespace: Name = namespace
            .parse()
            .map_err(|e| not_a_kit(format!("namespace {namespace:?}: {e}")))?;
        let key_name: Name = key_name
            .parse()
            .map_err(|e| not_a_kit(format!("key name {key_name:?}: {e}")))?;
        let bag = SafeBag::decode(&safebag).map_err(|e| not_a_kit(format!("SafeBag: {e}")))?;
        let anchor = Data::decode(bag.certificate.clone())
            .ok()
            .and_then(|d| Certificate::decode(&d).ok())
            .ok_or_else(|| not_a_kit("its SafeBag carries no certificate".into()))?;
        if anchor.key_name() != key_name
            || recovery_key_name(&namespace, &anchor.public_key) != key_name
        {
            return Err(not_a_kit(format!(
                "its certificate {} is not the recovery key {key_name} of {namespace}",
                anchor.name
            )));
        }
        // Only the kit's key signs its certificate: a kit file pointed at
        // another namespace (its names and certificate rewritten, the sealed
        // key kept) is no kit of it.
        if !self_signed(&anchor) {
            return Err(not_a_kit(format!(
                "its certificate {} is not signed by the kit's own key",
                anchor.name
            )));
        }
        // Before any passphrase is asked for: a crafted kit asking for
        // billions of PBKDF2 iterations would take hours to open.
        bag.check_kdf_cost().map_err(|e| not_a_kit(e.to_string()))?;
        let lineage = lineage
            .into_iter()
            .map(|wire| {
                Data::decode(wire).map_err(|e| not_a_kit(format!("a lineage version: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(FileKit {
            path: path.to_path_buf(),
            namespace,
            key_name,
            public_key: anchor.public_key.clone(),
            public: KitPublic {
                lineage,
                written_secs: lineage_at,
                endpoints,
            },
            bag,
            sealed: safebag,
        })
    }

    /// Where it was read from; words that say so when it was
    /// [`given`](Self::given).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The kit's version `V_kit`: the last version of its lineage; `None`
    /// when it carries none.
    pub fn v_kit(&self) -> Option<u64> {
        self.public
            .lineage
            .last()
            .and_then(crate::context_update::version_of)
    }

    /// Whether its lineage starts at the namespace's version 1, so a
    /// device holding nothing of a self-certifying namespace can walk it
    /// from the genesis the name hashes (a lineage over the bound carries
    /// the kit's version alone: a floor, nothing to recover from).
    pub fn carries_lineage_from_genesis(&self) -> bool {
        self.public.starts_at_genesis()
    }

    /// Whether somebody who has this file's versions and no others finds that
    /// the kit counts ([`ndn_security::Kits`]): whoever recovers with it on an empty
    /// computer, and whom that computer tells. If not, though it counts by
    /// the versions a device keeps, [`refresh_file_kit`] there writes what is
    /// missing; every file made before 2026-12-31 of a person whose kit
    /// wasn't listed in version 2 lacks it.
    pub fn counts_alone(&self) -> bool {
        let lineage = &self.public.lineage;
        let opened = lineage.iter().map(crate::open_signed_context);
        let Ok(opened) = opened.collect::<Result<Vec<_>, _>>() else {
            return false;
        };
        let versions = opened.iter().map(|(version, _)| version).zip(lineage);
        crate::judge_in_order(None, versions, None);
        let newest = opened.last().map(|(newest, _)| newest);
        self.carries_lineage_from_genesis()
            && newest.is_some_and(|newest| newest.kits().counts(&self.public_key))
    }

    /// Unseal the kit's seed with the kit passphrase: as given, then (a kit
    /// is sealed with it) its Unicode NFC form. Its recovery key is
    /// [`RecoverySeed::signer`] of the kit's namespace, checked here to be
    /// the key of the kit's certificate; its escrow key is
    /// [`RecoverySeed::escrow_key`].
    pub fn open(&self, passphrase: &RootSecret) -> Result<RecoverySeed, RecoveryError> {
        let nfc = nfc_passphrase(passphrase.expose());
        let seed = std::iter::once(passphrase.expose())
            .chain(nfc.as_ref().map(|nfc| nfc.as_bytes()))
            .find_map(|password| {
                let pkcs8 = Zeroizing::new(self.bag.decrypt_pkcs8(password).ok()?);
                ndn_security::safebag::pkcs8_to_ed25519_seed(&pkcs8)
                    .ok()
                    .map(|seed| RecoverySeed(Zeroizing::new(seed)))
            })
            .ok_or_else(|| RecoveryError::WrongKitPassphrase {
                path: self.path.display().to_string(),
            })?;
        let signer = seed.signer(&self.namespace);
        if !same_public_key(&signer.public_key_bytes(), &self.public_key)
            || *signer.key_name() != self.key_name
        {
            return Err(RecoveryError::NotAKit {
                path: self.path.display().to_string(),
                reason: "the sealed key is not the key of its certificate".into(),
            });
        }
        Ok(seed)
    }
}

impl KitPublic {
    fn starts_at_genesis(&self) -> bool {
        let first = self.lineage.first();
        first.and_then(crate::context_update::version_of) == Some(1)
    }

    /// Whether a kit of `namespace` with this recovers it with no network. Else its copy is a floor
    /// of what a device or a Hub answers: the copy is the newest version alone, the others being too
    /// large ([`kit_lineage`]), or the name doesn't prove its first key.
    pub fn recovers_alone(&self, namespace: &Name) -> bool {
        let personal = ndn_security::self_certifying::personal_namespace_of(namespace);
        personal.as_ref() == Some(namespace) && self.starts_at_genesis()
    }
}

/// What [`refresh_file_kit`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitRefreshed {
    pub namespace: Name,
    /// The kit's version now (the newest held).
    pub v_kit: Option<u64>,
    /// As [`KitPublic::recovers_alone`].
    pub alone: bool,
    /// The Hub endpoints the kit carries now.
    pub endpoints: Vec<SocketAddr>,
}

/// Rewrite the public part of the file kit at `path` from what the PIB at
/// `pib_dir` holds of its namespace, never its sealed key (no passphrase is
/// asked): the lineage up to the newest version held ([`kit_lineage`]),
/// when it was written, and the Hub's endpoints as this device's CA
/// recorded them ([`kit_public`]; none recorded: the kit carries none, its
/// earlier ones dropped — a relay revoked since must not stay a source).
/// Refused, the file unchanged, when no version is held or the
/// newest no longer lists the kit as a recovery anchor (it was revoked: a
/// lineage it is no anchor of would recover nothing). The file is replaced
/// atomically, owner-only.
pub fn refresh_file_kit(path: &Path, pib_dir: &Path) -> Result<KitRefreshed, RecoveryError> {
    let kit = FileKit::read(path)?;
    let namespace = kit.namespace.clone();
    let public = kit_public(pib_dir, &namespace, None, &kit.key_name, &kit.public_key)?;
    let uri = kit_envelope(&kit.key_name, kit.sealed.clone(), &namespace, &public).to_uri();
    ndn_security::secure_fs::write_private(path, format!("{uri}\n")).map_err(|source| {
        RecoveryError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;
    Ok(KitRefreshed {
        alone: public.recovers_alone(&namespace),
        namespace,
        v_kit: public
            .lineage
            .last()
            .and_then(crate::context_update::version_of),
        endpoints: public.endpoints,
    })
}

/// What a file kit of `namespace` whose key is `key` (`public_key`)
/// carries outside its sealed key, from what the PIB at `pib_dir` holds:
/// the lineage of the versions stored, then `next` when given (signed, not
/// stored yet: the version listing a new kit), up to the newest
/// ([`kit_lineage`]); written now; the Hub's endpoints this device's CA
/// recorded (an approved relay's R42 endpoints whose key the newest does
/// not revoke; none when it runs no CA of it). Refused when no version is
/// held, or the newest does not list the kit as a recovery anchor (a
/// lineage it is no anchor of would recover nothing).
pub fn kit_public(
    pib_dir: &Path,
    namespace: &Name,
    next: Option<&Data>,
    key: &Name,
    public_key: &[u8],
) -> Result<KitPublic, RecoveryError> {
    let unreadable = |path: PathBuf, e: crate::ContextStoreError| RecoveryError::Io {
        path,
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()),
    };
    let mut versions = Vec::new();
    for (stored, read) in crate::read_stored_versions(pib_dir, namespace)
        .map_err(|e| unreadable(pib_dir.to_path_buf(), e))?
    {
        let (_, data) = read.map_err(|e| unreadable(stored, e))?;
        versions.push(data);
    }
    if let Some(next) = next {
        versions.push(Data::decode(next.raw().clone()).expect("a Data decodes from its own wire"));
    }
    let newest = versions
        .last()
        .ok_or_else(|| RecoveryError::NotARecoveryAnchor {
            key: key.to_string(),
            namespace: namespace.to_string(),
            version: 0,
            hint: " (this device holds no version of it)".into(),
        })?;
    let (ctx, _) = futures::executor::block_on(SignedTrustContext::open_signed(newest))?;
    kit_anchor(&ctx, public_key)?;
    Ok(KitPublic {
        lineage: kit_lineage(&versions),
        written_secs: Some(crate::approval::now_secs()),
        endpoints: recorded_endpoints(pib_dir, namespace, &ctx)?,
    })
}

/// The endpoints this device's CA of `namespace` recorded for the relays
/// (role `node`) it approved (R42) whose key `newest` does not revoke —
/// a relay revoked since (a stolen one) is no source of the namespace's
/// trust context — newest approval first, each once, at most
/// [`KIT_ENDPOINTS_MAX`]. None when the PIB runs no CA of it.
fn recorded_endpoints(
    pib_dir: &Path,
    namespace: &Name,
    newest: &SignedTrustContext,
) -> Result<Vec<SocketAddr>, RecoveryError> {
    use crate::store::CaStore as _;
    let dir = crate::ca_dir(pib_dir, namespace);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let store = crate::FileCaStore::open(&dir).map_err(|source| RecoveryError::CaStore {
        dir: dir.clone(),
        source,
    })?;
    let mut records = store
        .approval_records()
        .map_err(|source| RecoveryError::CaStore { dir, source })?;
    records.retain(|r| {
        matches!(r.state, crate::approval::ApprovalState::Approved { .. })
            && !r.endpoints.is_empty()
            && r.role.as_deref() == Some(Role::Node.as_str())
            && r.key_name
                .parse::<Name>()
                .is_ok_and(|key| !newest.is_revoked(&key))
    });
    records.sort_by_key(|r| std::cmp::Reverse(r.created_secs));
    let mut endpoints: Vec<SocketAddr> = Vec::new();
    for e in records.iter().flat_map(|r| &r.endpoints) {
        if endpoints.len() < KIT_ENDPOINTS_MAX && !endpoints.contains(e) {
            endpoints.push(*e);
        }
    }
    Ok(endpoints)
}

// ── YubiKey kits ───────────────────────────────────────────────────────────

/// A YubiKey kit: a P-256 recovery key generated on a PIV slot of a second
/// token (PIN policy `always`, so the PIN is verified before each signature;
/// the touch policy as chosen), never exportable. Built with the
/// `yubikey-piv` feature; without it every operation says so.
#[derive(Clone, Debug)]
pub struct YubikeyKit {
    /// The token, when several are connected.
    pub serial: Option<u32>,
    /// `9a`, `9c`, `9d` (default, [`DEFAULT_KIT_SLOT`]), `9e`.
    pub slot: String,
    /// `always` (default), `cached`, `never`.
    pub touch_policy: String,
}

/// The oldest YubiKey firmware a kit is made on: opening a kit reads the
/// slot's public key from its PIV metadata (GET METADATA), which firmware
/// 5.3 introduced.
pub const KIT_MIN_FIRMWARE: [u8; 3] = [5, 3, 0];

/// Refuse a token whose `firmware` ([major, minor, patch]) is older than
/// [`KIT_MIN_FIRMWARE`]: a kit generated there could never be opened.
pub fn check_kit_firmware(firmware: [u8; 3]) -> Result<(), RecoveryError> {
    if firmware < KIT_MIN_FIRMWARE {
        let [major, minor, patch] = firmware;
        return Err(RecoveryError::KitFirmwareTooOld {
            firmware: format!("{major}.{minor}.{patch}"),
        });
    }
    Ok(())
}

#[cfg(feature = "yubikey-piv")]
impl YubikeyKit {
    fn token(
        &self,
    ) -> Result<(ndn_security::YubikeyPiv, ndn_security::YubikeySlot), RecoveryError> {
        let slot: ndn_security::YubikeySlot = self.slot.parse().map_err(RecoveryError::Yubikey)?;
        let token = match self.serial {
            Some(s) => ndn_security::YubikeyPiv::open_by_serial(s),
            None => ndn_security::YubikeyPiv::open(),
        }
        .map_err(|e| RecoveryError::Yubikey(format!("{e}; plug in the recovery kit's YubiKey")))?;
        Ok((token, slot))
    }

    /// Generate the recovery key of `namespace` on the token. `guard` keeps
    /// it off a token it must not go on (the root's) and off an occupied
    /// slot unless replacing is allowed. Returns its signer (named
    /// [`recovery_key_name`]; the PIN is verified before each signature) and
    /// the token's serial.
    pub async fn generate(
        &self,
        namespace: &Name,
        pin: &RootSecret,
        guard: &SlotGuard,
    ) -> Result<(Arc<dyn Signer>, u32), RecoveryError> {
        use ndn_security::{YubikeyPinPolicy, YubikeyTouchPolicy};
        let (token, slot) = self.token()?;
        check_kit_firmware(token.firmware())?;
        crate::root_store::check_generation_target(&token, slot, guard).await?;
        let touch: YubikeyTouchPolicy =
            self.touch_policy.parse().map_err(RecoveryError::Yubikey)?;
        let (_unnamed, spki) = token
            .generate_with_policy(
                Name::root(),
                slot,
                YubikeyPinPolicy::Always,
                touch,
                Zeroizing::new(pin.expose().to_vec()),
            )
            .await
            .map_err(|e| RecoveryError::Yubikey(e.to_string()))?;
        let signer = token.signer_with(
            recovery_key_name(namespace, &spki),
            slot,
            spki,
            Some(Zeroizing::new(pin.expose().to_vec())),
        );
        Ok((signer, token.serial()))
    }

    /// The public key in the slot, from its metadata (firmware 5.3+): no
    /// PIN, nothing signed.
    pub async fn public_key(&self) -> Result<bytes::Bytes, RecoveryError> {
        let (token, slot) = self.token()?;
        token.slot_public_key(slot).await.map_err(|e| {
            RecoveryError::Yubikey(format!(
                "{e} (reading a slot's public key needs firmware 5.3+)"
            ))
        })
    }

    /// A signer for the slot's key as the recovery key of `namespace`, and
    /// the token's serial: the PIN is verified now and before each
    /// signature.
    pub async fn signer(
        &self,
        namespace: &Name,
        pin: &RootSecret,
    ) -> Result<(Arc<dyn Signer>, u32), RecoveryError> {
        let (token, slot) = self.token()?;
        token
            .verify_pin(pin.expose())
            .await
            .map_err(|e| RecoveryError::Yubikey(e.to_string()))?;
        let spki = token
            .slot_public_key(slot)
            .await
            .map_err(|e| RecoveryError::Yubikey(e.to_string()))?;
        let signer = token.signer_with(
            recovery_key_name(namespace, &spki),
            slot,
            spki,
            Some(Zeroizing::new(pin.expose().to_vec())),
        );
        Ok((signer, token.serial()))
    }
}

#[cfg(not(feature = "yubikey-piv"))]
impl YubikeyKit {
    fn not_built() -> RecoveryError {
        RecoveryError::Yubikey(
            "this build has no YubiKey support (build with the cargo feature `yubikey-piv`)".into(),
        )
    }

    /// See the `yubikey-piv` build.
    pub async fn generate(
        &self,
        _namespace: &Name,
        _pin: &RootSecret,
        _guard: &SlotGuard,
    ) -> Result<(Arc<dyn Signer>, u32), RecoveryError> {
        Err(Self::not_built())
    }

    /// See the `yubikey-piv` build.
    pub async fn public_key(&self) -> Result<bytes::Bytes, RecoveryError> {
        Err(Self::not_built())
    }

    /// See the `yubikey-piv` build.
    pub async fn signer(
        &self,
        _namespace: &Name,
        _pin: &RootSecret,
    ) -> Result<(Arc<dyn Signer>, u32), RecoveryError> {
        Err(Self::not_built())
    }
}

// ── Context versions ───────────────────────────────────────────────────────

/// Whether `public_key` is the key of an anchor of `ctx`.
fn is_anchor_key(ctx: &SignedTrustContext, public_key: &[u8]) -> bool {
    ctx.anchors()
        .iter()
        .any(|a| same_public_key(&a.value().public_key, public_key))
}

/// The recovery anchor of `ctx` whose key is `public_key`: a kit recovers
/// only when its key is an anchor of the held context marked
/// [`KeyRole::RECOVERY_ANCHOR`], with a certificate the kit's key signed
/// (anyone can certify a public key; only the kit names itself). Returns
/// the anchor's key name.
pub fn kit_anchor(ctx: &SignedTrustContext, public_key: &[u8]) -> Result<Name, RecoveryError> {
    // Whoever has the root can list her public key under other names too, or certify it himself:
    // the one that meets all is it, whatever lies beside it.
    let anchor = ctx
        .anchors()
        .iter()
        .filter(|a| same_public_key(&a.value().public_key, public_key))
        .map(|a| (key_name_of(a.key()), self_signed(a.value())))
        .max_by_key(|(key, own)| {
            (
                *own && ctx.has_key_role(key, KeyRole::RECOVERY_ANCHOR),
                *own,
            )
        });
    let refuse = |key: &Name, hint: &str| RecoveryError::NotARecoveryAnchor {
        key: key.to_string(),
        namespace: ctx.namespace().to_string(),
        version: ctx.version(),
        hint: hint.to_string(),
    };
    match anchor {
        Some((key, false)) => Err(refuse(
            &key,
            " (its certificate there is not signed by the kit's own key)",
        )),
        Some((key, true)) if ctx.has_key_role(&key, KeyRole::RECOVERY_ANCHOR) => Ok(key),
        Some((key, true)) => Err(refuse(&key, " (it is an anchor, but not a recovery key)")),
        None => Err(refuse(
            &recovery_key_name(ctx.namespace(), public_key),
            " (never added, revoked since, or a kit of another namespace)",
        )),
    }
}

/// The held context and the version after it made from its content —
/// `at`, else `N+1` — after checking that `signer` holds an anchor of it.
async fn open_next(
    signer: &dyn Signer,
    held: &Data,
    at: Option<u64>,
) -> Result<(SignedTrustContext, SignedTrustContext), RecoveryError> {
    let (ctx, _) = SignedTrustContext::open_signed(held).await?;
    if !signer
        .public_key()
        .is_some_and(|pk| is_anchor_key(&ctx, &pk))
    {
        return Err(RecoveryError::SignerNotAnAnchor {
            key: signer.key_name().to_string(),
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
        });
    }
    let version = match at {
        Some(asked) if asked <= ctx.version() => {
            return Err(RecoveryError::VersionNotAfter {
                namespace: ctx.namespace().to_string(),
                version: ctx.version(),
                asked,
            });
        }
        Some(asked) => asked,
        None => ctx
            .version()
            .checked_add(1)
            .ok_or(RecoveryError::VersionExhausted(ctx.version()))?,
    };
    let next = crate::context_update::next_of(held, version)?;
    Ok((ctx, next))
}

/// Sign `next` with `signer` and check that every holder of `held` adopts it
/// (continuity, newer).
async fn finish(
    signer: &dyn Signer,
    held: &SignedTrustContext,
    next: SignedTrustContext,
) -> Result<ContextBump, RecoveryError> {
    let data = next.sign_into_data_async(signer).await?;
    // Whoever signs it here has the root or a kit in hand.
    open_context_by_hand(held, &data).await?;
    let added = next
        .revocations()
        .iter()
        .filter(|r| !held.revocations().contains(r))
        .cloned()
        .collect();
    Ok(ContextBump {
        context: next,
        data,
        added,
    })
}

/// An escrow kit's key and the grant set that seals the listed person key
/// to it ([`add_recovery_anchor`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowListing {
    /// The escrow key `<ns>/32=enc/ESCROW/<id>` (stage 1d rule 10).
    pub key: Name,
    /// The grant set of the person key the version lists that names its
    /// grant to `key`, which the root device signs at that version right
    /// after the version ([`KeyRole::GRANT_SET`]).
    pub grant_set: Name,
}

/// Version `N+1` of the held context `held` with the recovery key of
/// `anchor` (its self-signed certificate) added as an anchor marked
/// [`KeyRole::RECOVERY_ANCHOR`], signed by `signer` — an anchor key of
/// `held` (the root, unlocked from its root store) — and ending `ending`
/// ([`KeysToEnd`]: refused as [`RecoveryError::Cut`]) and rotating the
/// person encryption key by `enc` (required when it ends a key and the held
/// version lists one: [`RecoveryError::EncRotation`]). `escrow`, an escrow
/// kit's key (`<ns>/32=enc/ESCROW/<id>`, stage 1d rule 10), is listed as
/// [`KeyRole::ESCROW`] in the same version, which names its grant set as
/// [`KeyRole::GRANT_SET`]: refused as [`RecoveryError::Escrow`] when `held`
/// lists one already, the name is not of that shape, it is not the key
/// `anchor` derives (`ndn_security::escrow_key_name`), or the set is not
/// one of the listed person key. Everything else is carried over. Pure:
/// nothing is adopted, stored or published.
pub async fn add_recovery_anchor(
    signer: &dyn Signer,
    held: &Data,
    anchor: &Certificate,
    escrow: Option<&EscrowListing>,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<ContextBump, RecoveryError> {
    add_recovery_anchors(signer, held, &[anchor], escrow, ending, enc).await
}

/// [`add_recovery_anchor`] of several kits at once, `escrow` the first one's.
/// For who follows the namespace they count only if there was no kit ever, or if
/// `signer` is one that counts ([`ndn_security::Kits`]): all are made at the start,
/// or a new one with the old one in hand.
pub async fn add_recovery_anchors(
    signer: &dyn Signer,
    held: &Data,
    anchors: &[&Certificate],
    escrow: Option<&EscrowListing>,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<ContextBump, RecoveryError> {
    let (ctx, mut next) = open_next(signer, held, None).await?;
    for anchor in anchors {
        if is_anchor_key(&ctx, &anchor.public_key) || is_anchor_key(&next, &anchor.public_key) {
            return Err(RecoveryError::AlreadyAnAnchor(
                anchor.key_name().to_string(),
            ));
        }
        next = next.with_key_role(KeyRole::RECOVERY_ANCHOR, anchor.key_name());
        if !next.add_anchor((*anchor).clone()) {
            return Err(RecoveryError::AnchorNotValid(anchor.name.to_string()));
        }
    }
    if let (Some(EscrowListing { key: escrow, .. }), Some(anchor)) = (escrow, anchors.first()) {
        if let Some(listed) = ctx.keys_with_role(KeyRole::ESCROW).next() {
            return Err(RecoveryError::Escrow(format!(
                "{} lists the escrow key {listed} already (at most one): revoke its kit first",
                ctx.namespace()
            )));
        }
        if !ndn_security::is_escrow_key_name(ctx.namespace(), escrow) {
            return Err(RecoveryError::Escrow(format!(
                "{escrow} is not an escrow key name {}/32=enc/ESCROW/<id>",
                ctx.namespace()
            )));
        }
        let derived = ndn_security::escrow_key_name(ctx.namespace(), &anchor.public_key);
        if derived.as_ref() != Some(escrow) {
            return Err(RecoveryError::Escrow(format!(
                "{escrow} is not the escrow key of the kit {}: a kit's escrow key is derived from its anchor; make the kit again",
                anchor.key_name()
            )));
        }
        next = next.with_key_role(KeyRole::ESCROW, escrow.clone());
    }
    let ended = ending.to_add(&ctx).map_err(RecoveryError::Cut)?;
    let mut next = ending
        .apply(&ctx, next, &ended, enc)
        .map_err(refused_bump)?;
    if let Some(escrow) = escrow {
        next = crate::context_update::with_grant_set(next, &escrow.grant_set).map_err(|why| {
            RecoveryError::Escrow(format!("{why}: make the kit again; nothing was signed"))
        })?;
    }
    finish(signer, &ctx, next).await
}

/// Version `N+1` of `held` without the recovery anchor `key`: its
/// certificates leave the anchor set, its role goes, and the key is revoked
/// (a kit that leaked can sign nothing anyone accepts afterwards), ending
/// `ending` too ([`KeysToEnd`]: refused as [`RecoveryError::Cut`]), in one
/// revoking step with `enc` rotating the person encryption key (required
/// with a code-3 entry when the version revokes a device, escrow or
/// encryption key: [`RecoveryError::EncRotation`]). Removing the escrow kit
/// ([`SignedTrustContext::escrow_kit`]) revokes the escrow key too, and its
/// KeyRole 4 entry goes with it.
/// Signed by `signer`, an anchor key of `held` other than `key`.
pub async fn remove_recovery_anchor(
    signer: &dyn Signer,
    held: &Data,
    key: &Name,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<ContextBump, RecoveryError> {
    let (ctx, next) = open_next(signer, held, None).await?;
    if !ctx.has_key_role(key, KeyRole::RECOVERY_ANCHOR) {
        return Err(RecoveryError::NotARecoveryAnchor {
            key: key.to_string(),
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
            hint: " (`ndn-fwd recovery-kit list` shows them)".into(),
        });
    }
    let signs_with_it = signer.public_key().is_some_and(|pk| {
        ctx.anchors()
            .iter()
            .any(|a| key_name_of(a.key()) == *key && same_public_key(&a.value().public_key, &pk))
    });
    if signs_with_it {
        return Err(RecoveryError::RemovesSigner(key.to_string()));
    }
    next.anchors().retain(|name, _| key_name_of(name) != *key);
    let next = next.without_key_roles(|_, k| k == key);
    // Revoked by the one step every revoking version takes: orphan cuts
    // the held version carries are dropped with it.
    let mut revoking = ending.to_add(&ctx).map_err(RecoveryError::Cut)?;
    let escrow_ends = ctx.escrow_kit().as_ref() == Some(key);
    let escrow = ctx
        .keys_with_role(KeyRole::ESCROW)
        .filter(|_| escrow_ends)
        .cloned();
    for k in std::iter::once(key.clone()).chain(escrow) {
        if !ctx.is_revoked(&k) && !revoking.contains(&k) {
            revoking.push(k);
        }
    }
    let next = ending
        .apply(&ctx, next, &revoking, enc)
        .map_err(refused_bump)?;
    finish(signer, &ctx, next).await
}

/// A builder's refusal as a recovery error: a missing rotation of the
/// person encryption key, else a refused key to end.
fn refused_bump(e: BumpError) -> RecoveryError {
    match e {
        e @ BumpError::EncRotationRequired { .. } => RecoveryError::EncRotation(e),
        e => RecoveryError::Cut(e),
    }
}

/// Version `N+1` of `held` with exactly its content, signed by `signer` —
/// an anchor key of `held`. After a recovery, the new root reissues the
/// version the recovery key signed ([`recover_namespace_in_pib`]), so the
/// newest version is signed by the root: an anchor link or invite naming
/// the root's fingerprint as the expected fingerprint authenticates it. A
/// node holding a version before the recovery follows both by the
/// continuity rule (`N` → the recovery key's `N+1` → the root's `N+2`,
/// [`crate::context_update::follow_versions`]). Pure.
pub async fn reissue_version(
    signer: &dyn Signer,
    held: &Data,
) -> Result<ContextBump, RecoveryError> {
    let (ctx, next) = open_next(signer, held, None).await?;
    finish(signer, &ctx, next).await
}

/// How large (octets, as signed) a recovery lets a version become before it leaves something out
/// ([`LeftOut`]). Whoever had the lost root may have filled `N`, and a message on a socket holds 64
/// KiB at most, with what a hand-over adds.
pub const RECOVERY_VERSION_MAX: usize = 32 * 1024;

/// How many relays such a version keeps where nothing is known from before the loss.
const RELAYS_KEPT_MAX: usize = 16;

/// The namespace before the loss, as the device that recovers it knew it.
#[derive(Clone, Copy, Debug)]
pub struct BeforeLoss<'a> {
    /// The newest version it had stored by then.
    pub version: &'a SignedTrustContext,
    /// The keys it had verified something of by then.
    pub keys: &'a [Name],
}

/// What versions older than `N` have, as far as a computer that knew nothing before the loss can
/// tell. The kit's copy is the person's own; the others only help: whoever has the lost root can sign
/// a lower number too, and whoever answers an empty computer can give it that.
#[derive(Clone, Debug, Default)]
pub struct Earlier {
    /// The relays of the kit's own copy, then of the other versions, oldest first.
    pub relays: Vec<Name>,
    /// The keys the kit's own copy revokes, or names in a role or as an anchor: never left out.
    pub in_kit: Vec<Name>,
    /// What the other versions revoke, those of the oldest first.
    pub revoked: Vec<Name>,
}

/// What a recovery left out of `N+1` for its size ([`RECOVERY_VERSION_MAX`]). No key counts again by
/// it: those left out were certified by the CA that ends with `N`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// Relays not advertised any more.
    pub relays: Vec<Name>,
    /// Keys still revoked, but without the cut that says when.
    pub cuts: Vec<Name>,
    /// Keys no longer revoked by name.
    pub revocations: Vec<Name>,
    /// What roles named that this program doesn't know, or that nothing uses.
    pub roles: Vec<Name>,
    /// The settings, the schema among them, are those a new namespace has.
    pub settings: bool,
    /// The version has this many octets all the same.
    pub still: Option<usize>,
}

/// What a recovery puts in version `N+1`.
#[derive(Debug)]
pub struct RecoveryPlan<'a> {
    /// The new root's self-signed anchor certificate.
    pub new_root: &'a Certificate,
    /// The keys of the new root device (its CA key and admin key), marked
    /// [`KeyRole::ROOT_DEVICE`] in place of the old ones, each with the
    /// digest of its public key ([`KeyRole::KEY_DIGEST`]).
    pub new_root_device_keys: &'a [(Name, [u8; 32])],
    /// The recovery anchors of `N`, besides
    /// the kit that signs, the operator vouches for — kits they made and
    /// still hold. Whoever held the old root could have added a recovery
    /// anchor of their own, and a recovery anchor is root-equivalent, so
    /// every other one is removed and revoked.
    pub kept_kits: &'a [Name],
    /// Device keys of the namespace revoked
    /// with the old root device's: those the recovering device had until now
    /// ([`own_device_keys`]), and the others' it knows of. Their
    /// certificates end with the old root, and once they are revoked the
    /// data layer signs anew what they signed.
    pub device_keys: &'a [Name],
    /// A revocation cut for some of the keys
    /// `N+1` newly revokes (at most one per key, each listing only its
    /// key's device log, [`crate::check_cut`]), so what they published
    /// before the loss, as the cut lists it, stays accepted. The cuts `N` holds are carried
    /// over whatever this is, except those [`RecoveryVersion::dropped_cuts`]
    /// lists.
    pub cuts: &'a [RevocationCut],
    /// When the device keys `N+1` newly revokes were lost (ms since the Unix epoch), for the
    /// ones whose cut says no time ([`crate::with_loss_times`]).
    pub lost_at: u64,
    /// The list of what stood before that `N+1` names. Carried: the one `N`
    /// names isn't, so none.
    pub stood: StoodList,
    /// What this device knew before the loss: `N+1` has the relays and settings of that version, for
    /// whoever had the lost root may have changed them since.
    pub before: Option<BeforeLoss<'a>>,
    /// What the versions from before `N` have: kept longest where nothing is known from before the
    /// loss and `N` is too large.
    pub earlier: Option<&'a Earlier>,
    /// The version signed: `None`, `N+1`; else this one, after `N` — a
    /// recovery that jumps (recovery-kit.md §6.6), so a holder of a version
    /// between whose anchors still list the kit takes it directly.
    pub at: Option<u64>,
}

impl RecoveryPlan<'_> {
    /// Whether `key` is hers for all that is known here: a version from before the loss or the
    /// kit's copy revokes or names it, or this device verified something of it before the loss.
    fn knew(&self, key: &Name) -> bool {
        let before = |b: BeforeLoss<'_>| {
            b.keys.contains(key)
                || b.version.is_revoked(key)
                || b.version.key_roles().iter().any(|(_, k)| k == key)
                || (b.version.anchors().iter()).any(|a| key_name_of(a.key()) == *key)
        };
        self.before.is_some_and(before) || self.earlier.is_some_and(|e| e.in_kit.contains(key))
    }
}

/// What a recovery says of the keys it newly revokes.
#[derive(Clone, Copy)]
pub struct LostKeys<'a> {
    /// As [`RecoveryPlan::cuts`].
    pub cuts: &'a [RevocationCut],
    /// As [`RecoveryPlan::lost_at`].
    pub lost_at: u64,
    /// The device keys of the namespace known here beside this device's own
    /// ([`RecoveryPlan::device_keys`]).
    pub others: &'a [Name],
    /// The keys of devices the person has in their hand, each with its public
    /// key: certified by the new CA and not revoked.
    pub again: &'a [(Name, bytes::Bytes)],
    /// As [`RecoveryPlan::before`].
    pub before: Option<BeforeLoss<'a>>,
    /// As [`RecoveryPlan::earlier`].
    pub earlier: Option<&'a Earlier>,
    /// Asked before anything is signed for the cuts.
    pub asked: Option<&'a dyn BeforeRecovery>,
}

impl LostKeys<'_> {
    /// Lost at `lost_at` (ms since the Unix epoch), nothing of theirs kept.
    pub fn at(lost_at: u64) -> Self {
        Self {
            cuts: &[],
            lost_at,
            others: &[],
            again: &[],
            before: None,
            earlier: None,
            asked: None,
        }
    }
}

/// What `N+1` says of the keys it newly revokes.
#[derive(Debug, Default)]
pub struct AskedCuts {
    pub cuts: Vec<RevocationCut>,
    /// As [`RecoveryPlan::stood`].
    pub stood: StoodList,
}

/// What a [`BeforeRecovery`] comes to.
pub type CutsAsked<'a> = std::pin::Pin<
    Box<
        dyn Future<Output = Result<AskedCuts, Box<dyn std::error::Error + Send + Sync>>>
            + Send
            + 'a,
    >,
>;

/// Asked once the new root device's keys exist, and before the kit signs
/// `N+1`: whoever keeps what the lost keys signed makes ready.
pub trait BeforeRecovery: Send + Sync {
    /// The cuts of `N+1`, from `cuts` (what it would sign otherwise, each
    /// device key's saying when it was lost), for the version that newly
    /// revokes `revoking`. `ca` signs as the new CA. An error signs nothing,
    /// and the recovery is undone ([`RecoveryError::Asked`]).
    fn cuts<'a>(
        &'a self,
        ca: Arc<dyn Signer>,
        revoking: &'a [Name],
        cuts: Vec<RevocationCut>,
    ) -> CutsAsked<'a>;
}

/// Version `N+1` made by a recovery key.
#[derive(Debug)]
pub struct RecoveryVersion {
    pub bump: ContextBump,
    /// The kit's key (a recovery anchor of `N`, and of `N+1`).
    pub recovery_key: Name,
    /// The old root's anchor keys, removed and revoked.
    pub old_root_keys: Vec<Name>,
    /// The keys the old root device held, revoked.
    pub old_root_device_keys: Vec<Name>,
    /// Whether the held context recorded no root-device keys (a
    /// namespace made before they were recorded): the CA key `ndn-fwd init`
    /// names (`<ns>/CA/KEY/ca`) was revoked; the old admin key is unknown.
    pub root_device_keys_unrecorded: bool,
    /// The recovery anchors of `N+1`: the kit that signed, and those in
    /// [`RecoveryPlan::kept_kits`].
    pub kept_kits: Vec<Name>,
    /// The recovery anchors of `N` nobody vouched for,
    /// removed and revoked.
    pub removed_kits: Vec<Name>,
    /// The cuts `N` held that `N+1` does not carry ([`DroppedCut`]): orphan
    /// cuts and cuts listing names outside their key's device log.
    pub dropped_cuts: Vec<DroppedCut>,
    /// The revocations of `N` that `N+1` doesn't carry: whoever held the lost root made them, and
    /// they would end what the recovery makes ([`recovered_from`]).
    pub not_carried: Vec<Name>,
    /// What else of `N` no honest root signs: other keys under the name of a kit (by their
    /// certificates' names), and names in the roles of the root device's keys and of the person's
    /// encryption keys that are none. Gone with `N`; whoever had the lost root made them. Tell the
    /// person.
    pub made_up: Vec<Name>,
    /// The version from before the loss whose relays and settings `N+1` has, where `N` had others.
    pub settings_of: Option<u64>,
    /// What was left out for the version's size.
    pub left_out: LeftOut,
}

/// Whether the revocation `name` is one a version made here has: of a key of `namespace`, by the
/// key's name ([`crate::revocations_to_add`]). One of anything above it, all of the namespace, its
/// CA, a role, a device's name, is a thief's of its root, to end every key that comes after.
pub fn revokes_a_key(namespace: &Name, name: &Name) -> bool {
    let a_key = || crate::key_name_of(name).as_ref() == Some(name);
    name.has_prefix(namespace) && (ndn_security::is_escrow_key_name(namespace, name) || a_key())
}

/// `ctx`, a version recovered from, without what no honest root signs: whoever has the lost root
/// may have put it there to stay in, or to keep the person from recovering. And the revocations of
/// that ([`RecoveryVersion::not_carried`]): each that isn't of a key ([`revokes_a_key`]), and of
/// the kits the recovery counts on, `kits`.
pub fn recovered_from(ctx: SignedTrustContext, kits: &[&Name]) -> (SignedTrustContext, Vec<Name>) {
    let (ctx, not_carried, _) = without_made_up(ctx, kits);
    (ctx, not_carried)
}

/// [`recovered_from`], and the rest that goes ([`RecoveryVersion::made_up`]).
fn without_made_up(
    ctx: SignedTrustContext,
    kits: &[&Name],
) -> (SignedTrustContext, Vec<Name>, Vec<Name>) {
    let namespace = ctx.namespace().clone();
    let ends = |name: &Name| !revokes_a_key(&namespace, name) || kits.contains(&name);
    let ended = ctx.revocations().iter().filter(|name| ends(name));
    let ended: Vec<Name> = ended.cloned().collect();
    let mut made_up: Vec<Name> = Vec::new();
    // A kit is told by its key's name, which is no more than 8 octets of a digest and can be
    // written on any certificate: a kit that stays is the key its name is made of, by its own
    // signature.
    ctx.anchors().retain(|name, cert| {
        let key = key_name_of(name);
        let its = !kits.contains(&&key)
            || (recovery_key_name(&namespace, &cert.public_key) == key && self_signed(cert));
        if !its {
            made_up.push(Name::clone(name));
        }
        its
    });
    let real = |role: KeyRole, key: &Name| match role {
        KeyRole::ROOT_DEVICE => !ends(key),
        KeyRole::PERSON_ENCRYPTION => ndn_security::is_enc_key_name(&namespace, key),
        KeyRole::ESCROW => ndn_security::is_escrow_key_name(&namespace, key),
        _ => true,
    };
    let false_ones = ctx
        .key_roles()
        .iter()
        .filter(|(role, key)| !real(*role, key));
    made_up.extend(false_ones.map(|(_, key)| key.clone()));
    // A version lists one encryption key. The recovery ends each there is, and goes by the first.
    let first = (ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION))
        .find(|key| real(KeyRole::PERSON_ENCRYPTION, key))
        .cloned();
    // Each once: whoever writes the octets himself can enter one twice.
    let mut roles = ctx.key_roles().to_vec();
    roles.retain(|(role, key)| {
        let another = *role == KeyRole::PERSON_ENCRYPTION && first.as_ref() != Some(key);
        !another && real(*role, key)
    });
    let ctx = ctx.without_revocations(ends).without_key_roles(|_, _| true);
    let once = |ctx: SignedTrustContext, (role, key)| ctx.with_key_role(role, key);
    (roles.into_iter().fold(ctx, once), ended, made_up)
}

/// The anchors of `N` a recovery sorts: the old root's, the recovery
/// anchors kept and those removed.
struct AnchorSplit {
    old_root_keys: Vec<Name>,
    kept_kits: Vec<Name>,
    removed_kits: Vec<Name>,
}

/// Sort the anchors of `ctx` for a recovery by the kit `recovery_key`,
/// refusing a kit to keep that is no recovery anchor of `ctx` (listing
/// them).
fn split_anchors(
    ctx: &SignedTrustContext,
    recovery_key: &Name,
    kept: &[Name],
) -> Result<AnchorSplit, RecoveryError> {
    let mut old_root_keys: Vec<Name> = Vec::new();
    let mut kits: Vec<Name> = Vec::new();
    for anchor in ctx.anchors().iter() {
        let key = key_name_of(anchor.key());
        let set = if ctx.has_key_role(&key, KeyRole::RECOVERY_ANCHOR) {
            &mut kits
        } else {
            &mut old_root_keys
        };
        if !set.contains(&key) {
            set.push(key);
        }
    }
    kits.sort();
    if let Some(unknown) = kept.iter().find(|k| !kits.contains(k)) {
        return Err(RecoveryError::NotARecoveryAnchor {
            key: unknown.to_string(),
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
            hint: format!(
                " (its recovery anchors: {})",
                kits.iter()
                    .map(Name::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    }
    let (kept_kits, removed_kits) = kits
        .into_iter()
        .partition(|k| k == recovery_key || kept.contains(k));
    Ok(AnchorSplit {
        old_root_keys,
        kept_kits,
        removed_kits,
    })
}

/// The device keys of `namespace` whose private half `pib` holds: before a
/// recovery makes this device a new one, the keys it had until then.
pub fn own_device_keys(pib: &FilePib, namespace: &Name) -> Result<Vec<Name>, RecoveryError> {
    let mut keys = pib.list_keys()?;
    keys.retain(|key| {
        crate::roles::parse_device_key(namespace, key).is_some() && pib.has_private_key(key)
    });
    keys.sort();
    Ok(keys)
}

/// The keys version `N+1` of a recovery revokes that `ctx` (version `N`)
/// does not: the old root's anchor keys,
/// the old root device's keys, the other devices' (`others`) and the
/// recovery anchors removed ([`AnchorSplit`]), in that order, each once.
/// Also the old root device's keys, and whether `ctx` recorded none (then
/// the CA key `ndn-fwd init` names stands for them).
fn new_revocations(
    ctx: &SignedTrustContext,
    split: &AnchorSplit,
    others: &[Name],
) -> (Vec<Name>, Vec<Name>, bool) {
    let mut device_keys: Vec<Name> = ctx.keys_with_role(KeyRole::ROOT_DEVICE).cloned().collect();
    let unrecorded = device_keys.is_empty();
    // An anchor goes whatever its name is; one that isn't a key's would end more than itself.
    let a_key = |key: &&Name| revokes_a_key(ctx.namespace(), key);
    if unrecorded {
        device_keys.push(ca_key_name(ctx.namespace()));
    }
    let mut newly: Vec<Name> = Vec::new();
    for key in split
        .old_root_keys
        .iter()
        .chain(&device_keys)
        .chain(others)
        .chain(&split.removed_kits)
        .filter(a_key)
    {
        if !ctx.is_revoked(key) && !newly.contains(key) {
            newly.push(key.clone());
        }
    }
    (newly, device_keys, unrecorded)
}

/// Refuse the revocation cuts `cuts` of a recovery from `ctx` that newly
/// revokes `newly` ([`new_revocations`]) unless each is the cut of
/// one of `newly`, at most one per key, listing only that key's device log
/// ([`crate::check_cut`]). Needs no key: checked before anything is written.
fn check_recovery_cuts(
    ctx: &SignedTrustContext,
    newly: &[Name],
    cuts: &[RevocationCut],
) -> Result<(), RecoveryError> {
    for (i, cut) in cuts.iter().enumerate() {
        if !newly.contains(cut.key()) {
            return Err(RecoveryError::CutNotRevoked {
                key: cut.key().to_string(),
                revoking: newly.iter().map(Name::to_string).collect(),
            });
        }
        if cuts[..i].iter().any(|c| c.key() == cut.key()) {
            return Err(RecoveryError::DuplicateCut(cut.key().to_string()));
        }
        check_cut(ctx, newly, cut).map_err(RecoveryError::Cut)?;
    }
    Ok(())
}

/// Version `N+1` of `held`, signed by the recovery key `recovery` (a
/// recovery anchor of `held`, else refused before anything is signed):
/// anchors = the new root + the recovery anchors kept; the new root device's keys replace the
/// old ones' [`KeyRole::ROOT_DEVICE`] entries. The old root, the old root device's keys,
/// [`RecoveryPlan::device_keys`] and
/// every recovery anchor other than the signing kit and
/// [`RecoveryPlan::kept_kits`] are removed and revoked — nothing the old
/// root could have installed keeps the power to sign the next version —
/// and [`RecoveryPlan::cuts`] are added beside those revocations (each the
/// cut of a key revoked here, else refused before anything is signed), each
/// device key's saying when it was lost ([`crate::with_loss_times`]).
/// Schema, CA endpoints, earlier revocations and their cuts are carried
/// over. The person encryption key is rotated by `enc` (stage 1d rule 5:
/// `revoke`, else refused; required whenever `held` lists one, else
/// [`RecoveryError::EncRotation`]); when the recovery removes
/// the escrow kit ([`SignedTrustContext::escrow_kit`]), the escrow key is
/// revoked and its KeyRole 4 entry dropped. Pure.
pub async fn recovery_version(
    recovery: &dyn Signer,
    held: &Data,
    plan: &RecoveryPlan<'_>,
    enc: Option<&EncRotation>,
) -> Result<RecoveryVersion, RecoveryError> {
    let (ctx, _) = SignedTrustContext::open_signed(held).await?;
    let recovery_pk = recovery.public_key().unwrap_or_default();
    let recovery_key = kit_anchor(&ctx, &recovery_pk)?;
    let (ctx, next) = open_next(recovery, held, plan.at).await?;
    let kits: Vec<&Name> = plan.kept_kits.iter().chain([&recovery_key]).collect();
    // Every key of the person's encryption that `N` names ends, also one beside the first.
    let encryption: Vec<Name> = (ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION))
        .filter(|key| ndn_security::is_enc_key_name(ctx.namespace(), key))
        .cloned()
        .collect();
    let (ctx, not_carried, made_up) = without_made_up(ctx, &kits);
    let (next, _, _) = without_made_up(next, &kits);
    for name in &made_up {
        tracing::warn!(target: "security", namespace = %ctx.namespace(), version = ctx.version(), %name, "this version names something no honest root signs: whoever had the lost root put it there, and the recovery drops it");
    }

    let split = split_anchors(&ctx, &recovery_key, plan.kept_kits)?;
    let (newly, old_root_device_keys, root_device_keys_unrecorded) =
        new_revocations(&ctx, &split, plan.device_keys);
    check_recovery_cuts(&ctx, &newly, plan.cuts)?;
    let cuts = crate::with_loss_times(&ctx, &newly, plan.cuts.to_vec(), plan.lost_at, |_| None);
    let AnchorSplit {
        old_root_keys,
        kept_kits,
        removed_kits,
    } = split;

    let mut next = next.without_key_roles(|role, key| {
        matches!(role, KeyRole::ROOT_DEVICE | KeyRole::KEY_DIGEST)
            || (role == KeyRole::RECOVERY_ANCHOR && !kept_kits.contains(key))
    });
    for (key, digest) in plan.new_root_device_keys {
        next = next
            .with_key_role(KeyRole::ROOT_DEVICE, key.clone())
            .with_key_digest(key, *digest);
    }
    if !next.add_anchor(plan.new_root.clone()) {
        return Err(RecoveryError::AnchorNotValid(
            plan.new_root.name.to_string(),
        ));
    }

    next.anchors().retain(|name, _| {
        let key = key_name_of(name);
        !old_root_keys.contains(&key) && !removed_kits.contains(&key)
    });
    for key in old_root_keys
        .iter()
        .chain(&old_root_device_keys)
        .chain(plan.device_keys)
        .chain(&removed_kits)
        .filter(|key| revokes_a_key(ctx.namespace(), key))
    {
        if let Some(anchor) = next.anchors().iter().find(|a| a.key().has_prefix(key)) {
            return Err(RecoveryError::CoversAnchor {
                name: key.to_string(),
                anchor: anchor.key().to_string(),
            });
        }
        if !next.is_revoked(key) {
            next = next.with_revocation(key.clone());
        }
    }
    // Escrow ends with its kit (stage 1d rule 10), and so does an escrow key that is of no kit
    // that stays; its code-4 entry goes in `with_enc_rotation`.
    let escrow_kept: Vec<Name> = (next.anchors().iter())
        .filter(|a| kept_kits.contains(&key_name_of(a.key())))
        .filter_map(|a| ndn_security::escrow_key_name(ctx.namespace(), &a.value().public_key))
        .collect();
    let escrow: Vec<Name> = (ctx.keys_with_role(KeyRole::ESCROW))
        .filter(|key| !escrow_kept.contains(key))
        .cloned()
        .collect();
    for key in escrow.iter().chain(&encryption) {
        if !next.is_revoked(key) {
            next = next.with_revocation(key.clone());
        }
    }
    // Nor did anybody but its thief sign a time after the loss into `N`: all that the key signed
    // until then would count as from before.
    let late = |c: &&RevocationCut| c.lost_at().is_some_and(|at| at > plan.lost_at);
    for cut in ctx.revocation_cuts().iter().filter(late) {
        let mut cut = cut.clone();
        cut.set_lost_at(plan.lost_at);
        next = next.with_revocation_cut(cut);
    }
    for cut in &cuts {
        next = next.with_revocation_cut(cut.clone());
    }
    // Whoever held the old root may have added to the list of what stood
    // before: it isn't carried unseen (trust-context.md §3.3.15).
    next = next.with_stood_before(None)?;
    next = plan.stood.apply(next)?;
    let next = with_enc_rotation(&ctx, next, enc, true).map_err(refused_bump)?;
    // The cuts carried from `N` are checked again: `N` may have been signed
    // by whoever held a compromised root. One no revocation of `N` names
    // (orphan) or that lists a name outside its key's device log is not
    // carried; its key, if revoked, is then revoked without a cut.
    let dropped_cuts = carried_cut_faults(&ctx);
    let next = next.without_revocation_cuts(|c| {
        dropped_cuts.iter().any(|d| &d.key == c.key()) && !cuts.contains(c)
    });
    let mut settings_of = None;
    let next = match plan.before {
        Some(before) => {
            let was = next.encode_content();
            let next = next.with_settings_of(before.version)?;
            settings_of = (next.encode_content() != was).then_some(before.version.version());
            next
        }
        None => next,
    };
    let may_go = |key: &Name| {
        // What this recovery ends itself, though `N` did so already.
        let ended = [
            &old_root_keys[..],
            first_few(&old_root_device_keys),
            first_few(&encryption),
            first_few(&escrow),
            plan.device_keys,
            &removed_kits,
        ];
        !ended.iter().any(|keys| keys.contains(key))
            && !cuts
                .iter()
                .any(|c| c.key() == key && c.key_digest().is_some())
            && !plan.knew(key)
    };
    let (next, left_out) = made_to_fit(next, plan, may_go)?;
    // Last, on what is signed.
    let new_keys = plan.new_root_device_keys;
    check_recovered(&next, plan.new_root, &kept_kits, &recovery_pk, new_keys)?;
    let bump = finish(recovery, &ctx, next).await?;
    Ok(RecoveryVersion {
        bump,
        settings_of,
        left_out,
        recovery_key,
        old_root_keys,
        old_root_device_keys,
        root_device_keys_unrecorded,
        kept_kits,
        removed_kits,
        dropped_cuts,
        not_carried,
        made_up,
    })
}

/// Of the keys one of `N`'s roles names, those that are revoked however large the version gets. An
/// honest version names two of the root device and one of the person's encryption; whoever had the
/// lost root may have named as many as he likes.
fn first_few(keys: &[Name]) -> &[Name] {
    &keys[..keys.len().min(16)]
}

/// The last look before the kit signs `next`: its anchors are the new root and the kits kept, by
/// their public keys, the one that signs among them, and it revokes none of them nor a key of the
/// new root device. All it is made of was chosen so; this is for what was forgotten there.
fn check_recovered(
    next: &SignedTrustContext,
    new_root: &Certificate,
    kept_kits: &[Name],
    recovery_pk: &[u8],
    new_keys: &[(Name, [u8; 32])],
) -> Result<(), RecoveryError> {
    let refuse = |name: &Name, why| RecoveryError::NotAsMade {
        name: name.to_string(),
        why,
    };
    let mut signs = false;
    for anchor in next.anchors().iter() {
        let (name, cert) = (anchor.key(), anchor.value());
        let key = recovery_key_name(next.namespace(), &cert.public_key);
        let kit = key == key_name_of(name) && kept_kits.contains(&key);
        if !kit && !same_public_key(&cert.public_key, &new_root.public_key) {
            return Err(refuse(
                name,
                "is an anchor that is neither the new root nor a kit kept",
            ));
        }
        if next.is_revoked(name) {
            return Err(refuse(name, "is an anchor and revoked"));
        }
        signs |= kit && same_public_key(&cert.public_key, recovery_pk);
    }
    if !signs || next.anchor_for(&new_root.name).is_none() {
        return Err(refuse(&new_root.name, "or the kit that signs is no anchor"));
    }
    match new_keys.iter().find(|(key, _)| next.is_revoked(key)) {
        Some((key, _)) => Err(refuse(key, "is the new root device's and revoked")),
        None => Ok(()),
    }
}

/// `next` brought under [`RECOVERY_VERSION_MAX`], what is needed least first: where nothing is known
/// from before the loss the relays above [`RELAYS_KEPT_MAX`]; the cuts, then the revocations, of the
/// keys `may_go` takes, devices' first and what no earlier version revokes first; and, again where
/// nothing is known, the settings. By their names nothing may go: who made them chose those.
///
/// A few long names would fill it all the same: those above [`NAME_LONG`] go before all that, and
/// others only if nothing else is left ([`without_longest`]).
fn made_to_fit(
    mut next: SignedTrustContext,
    plan: &RecoveryPlan<'_>,
    may_go: impl Fn(&Name) -> bool,
) -> Result<(SignedTrustContext, LeftOut), RecoveryError> {
    // The name, the SignatureInfo and the signature come on top.
    const MAX: usize = RECOVERY_VERSION_MAX - 1024;
    let over = |next: &SignedTrustContext| next.encode_content().len().saturating_sub(MAX);
    let namespace = next.namespace().clone();
    let place = |key: &Name| {
        let revoked = plan.earlier.map(|e| e.revoked.iter());
        let at = revoked.and_then(|mut keys| keys.position(|k| k == key));
        let other = crate::roles::parse_device_key(&namespace, key).is_none();
        (other, std::cmp::Reverse(at.unwrap_or(usize::MAX)))
    };
    // Keys that together take at least `octets` when each takes its name and `more`.
    let some = |mut keys: Vec<&Name>, more: usize, mut octets: usize| {
        let mut out = Vec::new();
        keys.retain(|key| may_go(key));
        keys.sort_by_cached_key(|key| place(key));
        for key in keys {
            if octets == 0 {
                break;
            }
            octets = octets.saturating_sub(key.encode_to_tlv().len() + more);
            out.push(key.clone());
        }
        out
    };
    let mut left = LeftOut::default();
    if over(&next) == 0 {
        return Ok((next, left));
    }
    next = without_longest(next, plan, NAME_LONG, over, &mut left);
    if plan.before.is_none() && next.relays().len() > RELAYS_KEPT_MAX {
        let earlier = plan.earlier.map_or(&[][..], |e| &e.relays);
        let place = |device: &Name| earlier.iter().position(|d| d == device);
        let mut relays = next.relays().to_vec();
        relays.sort_by_key(|r| place(&r.device).unwrap_or(usize::MAX));
        let gone = relays.split_off(RELAYS_KEPT_MAX);
        left.relays.extend(gone.into_iter().map(|r| r.device));
        next = next.with_relays(relays);
    }
    // A cut says the key's name, its digest and a time.
    let cut_keys = next.revocation_cuts().iter().map(RevocationCut::key);
    left.cuts = some(cut_keys.collect(), 40, over(&next));
    next = next.without_revocation_cuts(|c| left.cuts.contains(c.key()));
    let gone = some(next.revocations().iter().collect(), 0, over(&next));
    next = without_keys(next, gone, &mut left);
    if over(&next) > 0 && plan.before.is_none() {
        let relays = next.relays().to_vec();
        let ca = next.namespace().clone().append("CA");
        let new = new_settings(next.namespace())?.with_ca_endpoint(ca);
        next = next.with_settings_of(&new)?.with_relays(relays);
        left.settings = true;
    }
    next = without_longest(next, plan, 0, over, &mut left);
    left.still = (over(&next) > 0).then(|| next.encode_content().len());
    if left != LeftOut::default() {
        tracing::warn!(target: "security", namespace = %next.namespace(), relays = left.relays.len(), cuts = left.cuts.len(), revocations = left.revocations.len(), roles = left.roles.len(), settings = left.settings, still = ?left.still, "the version recovered from is too large: the recovery's leaves something out");
    }
    Ok((next, left))
}

/// Longer than any name an honest program makes (octets, encoded).
const NAME_LONG: usize = 512;

/// `next` without what isn't hers for all that is known ([`RecoveryPlan::knew`]) and takes more
/// than `above` octets, the longest first, until `over` says it fits: names in roles that nothing
/// here uses; relays, short ones only where nothing is known from before the loss; revocations with
/// their cuts, except of the devices' keys this recovery ends. What is above [`NAME_LONG`] is hers
/// for nobody's word: the version from before the loss and the kit's copy may be the thief's too.
fn without_longest(
    mut next: SignedTrustContext,
    plan: &RecoveryPlan<'_>,
    above: usize,
    over: impl Fn(&SignedTrustContext) -> usize,
    left: &mut LeftOut,
) -> SignedTrustContext {
    // Each with the octets that go with it.
    let longest = |mut all: Vec<(usize, &Name)>, mut octets: usize| {
        all.retain(|(size, _)| *size > above);
        all.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
        let mut out = Vec::new();
        for (size, name) in all {
            if octets == 0 {
                break;
            }
            octets = octets.saturating_sub(size);
            out.push(name.clone());
        }
        out
    };
    let size = |name: &Name| name.encode_to_tlv().len();
    let encrypts = (next.keys_with_role(KeyRole::PERSON_ENCRYPTION).next()).is_some();
    let used = |role: KeyRole| match role {
        KeyRole::RECOVERY_ANCHOR
        | KeyRole::ROOT_DEVICE
        | KeyRole::KEY_DIGEST
        | KeyRole::PERSON_ENCRYPTION
        | KeyRole::ESCROW => true,
        KeyRole::GRANT_SET => encrypts,
        _ => false,
    };
    let roles = next.key_roles().iter();
    let hers = |name: &Name| size(name) <= NAME_LONG && plan.knew(name);
    let roles = roles.filter(|(role, name)| !used(*role) && !hers(name));
    let roles = roles.map(|(_, name)| (size(name), name)).collect();
    let gone = longest(roles, over(&next));
    next = next.without_key_roles(|role, name| !used(role) && gone.contains(name));
    left.roles.extend(gone);
    if plan.before.is_none() || above >= NAME_LONG {
        let relays = next.relays().iter().map(|r| {
            let addresses: usize = r.endpoints.iter().map(|e| e.len()).sum();
            (size(&r.device) + addresses, &r.device)
        });
        let gone = longest(relays.collect(), over(&next));
        let mut relays = next.relays().to_vec();
        relays.retain(|r| !gone.contains(&r.device));
        next = next.with_relays(relays);
        left.relays.extend(gone);
    }
    let keys = next.revocations().iter();
    let keys = keys.filter(|key| !plan.device_keys.contains(key) && !hers(key));
    let gone = longest(keys.map(|key| (size(key), key)).collect(), over(&next));
    without_keys(next, gone, left)
}

/// `next` without the revocations of `gone` and their cuts.
fn without_keys(
    next: SignedTrustContext,
    gone: Vec<Name>,
    left: &mut LeftOut,
) -> SignedTrustContext {
    let next = next.without_revocations(|key| gone.contains(key));
    let next = next.without_revocation_cuts(|c| gone.contains(c.key()));
    left.cuts.retain(|key| !gone.contains(key));
    left.revocations.extend(gone);
    next
}

/// A cut held in `N` that a recovery does not carry, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedCut {
    pub key: Name,
    pub reason: String,
}

/// The cuts of `ctx` a version after it does not carry: orphan cuts (no
/// revocation of `ctx` names their key, [`crate::orphan_cuts`]) and cuts
/// listing a name outside their key's device log.
fn carried_cut_faults(ctx: &SignedTrustContext) -> Vec<DroppedCut> {
    let orphans = crate::orphan_cuts(ctx);
    ctx.revocation_cuts()
        .iter()
        .filter_map(|cut| {
            let reason = if orphans.contains(cut.key()) {
                format!(
                    "no revocation of v{} names {} (an honest root never signs such a cut)",
                    ctx.version(),
                    cut.key()
                )
            } else {
                crate::context_update::check_cut_names(ctx.namespace(), cut)
                    .err()?
                    .to_string()
            };
            Some(DroppedCut {
                key: cut.key().clone(),
                reason,
            })
        })
        .collect()
}

// ── Re-certifying keys revoked with a cut ──────────────────────────────────

/// Certificates issued for keys a context revokes with a cut
/// ([`recertify_cut_keys`]).
#[derive(Debug, Default)]
pub struct CutKeyCertificates {
    /// The new certificates: each for the public key the cut names
    /// (CutKeyDigest), taken from a held certificate of its key with that
    /// public key, named `<key>/NDNCERT/<version>`, issued by the CA.
    pub issued: Vec<Certificate>,
    /// The keys revoked with a cut naming its public key of which no
    /// certificate with that public key was held: the packets their cuts
    /// accept stay refused wherever their old certificates no longer
    /// chain, until such a certificate is given and they are re-certified
    /// ([`recertify_cut_keys_in_pib`]). A certificate of the key name with
    /// another public key is never certified.
    pub unheld: Vec<Name>,
    /// The keys whose cut names no public key (a cut made before cuts
    /// carried CutKeyDigest): never re-certified, as nothing ties the cut
    /// to the key that signed what it accepts.
    pub no_key_digest: Vec<Name>,
}

/// Issue, with `mgr`'s signer `ca_key`, a certificate for the key of each
/// of `cuts` from a certificate of that key in `held` whose public key is
/// the one the cut names ([`RevocationCut::key_digest`]); a key with none
/// goes to [`CutKeyCertificates::unheld`], a cut naming no public key to
/// [`CutKeyCertificates::no_key_digest`].
async fn certify_cut_keys<'a>(
    mgr: &SecurityManager,
    ca_key: &Name,
    cuts: impl Iterator<Item = &'a RevocationCut>,
    held: &[Certificate],
) -> Result<CutKeyCertificates, RecoveryError> {
    let mut out = CutKeyCertificates::default();
    for cut in cuts {
        let key = cut.key();
        let Some(digest) = cut.key_digest() else {
            out.no_key_digest.push(key.clone());
            continue;
        };
        let matching = held
            .iter()
            .find(|c| c.key_name() == *key && public_key_digest(&c.public_key) == *digest);
        let Some(cert) = matching else {
            out.unheld.push(key.clone());
            continue;
        };
        let issued = mgr
            .certify_as(
                key,
                cert.public_key.clone(),
                ca_key,
                DEVICE_CERT_VALIDITY_MS,
                NDNCERT_ISSUER,
                None,
            )
            .await?;
        out.issued.push(issued);
    }
    Ok(out)
}

/// The digest of the public key every one of `certs`, certificates of one key name, is for;
/// none when there are none, or they are for different public keys.
pub fn one_key_digest<'a>(certs: impl IntoIterator<Item = &'a Certificate>) -> Option<[u8; 32]> {
    let mut digests = certs.into_iter().map(|c| public_key_digest(&c.public_key));
    let first = digests.next()?;
    digests.all(|d| d == first).then_some(first)
}

/// The cuts of `context` re-certification considers: those of keys it
/// revokes (an orphan cut, [`crate::orphan_cuts`], is never one) that name
/// something: a cut that names nothing accepts nothing to verify.
pub fn revoked_cuts(context: &SignedTrustContext) -> impl Iterator<Item = &RevocationCut> {
    context
        .revocation_cuts()
        .iter()
        .filter(|c| !c.names_nothing() && context.revocations().contains(c.key()))
}

/// A certificate, issued by the CA key `ca`, for every key `context`
/// revokes with a revocation cut that names the key's public key
/// (CutKeyDigest), from a certificate of that key in `held` with exactly
/// that public key (a new certificate name). After a
/// recovery, the old root and CA are
/// revoked, so a device certificate the old CA issued no longer chains; an
/// honest device renews with the new CA, but a key revoked with a cut
/// cannot, and the packets its cut accepts would be refused with no
/// certificate to verify them by. This is the one case a revoked key is
/// certified: the certificate authorizes nothing outside the cut (a
/// validator excuses a revoked key only for the packet it signed itself,
/// only inside its cut, and only when the certificate's public key is the
/// one the cut names), and the CA never enrolls or renews the key.
/// `held` is what the operator vouches for (the recovering device's PIB,
/// or certificates given by hand); a certificate whose public key is not
/// the one the cut names is never used, whoever gave it. Keys of no such
/// certificate in `held` are listed in [`CutKeyCertificates::unheld`],
/// cuts naming no public key in [`CutKeyCertificates::no_key_digest`].
/// Pure: nothing is stored or served.
pub async fn recertify_cut_keys(
    ca: Arc<dyn Signer>,
    context: &SignedTrustContext,
    held: &[Certificate],
) -> Result<CutKeyCertificates, RecoveryError> {
    let ca_key = ca.key_name().clone();
    let mgr = SecurityManager::new();
    mgr.register_signer(ca_key.clone(), ca);
    certify_cut_keys(&mgr, &ca_key, revoked_cuts(context), held).await
}

/// Every certificate the PIB `pib` stores of the keys `ctx` revokes with a
/// cut.
fn pib_cut_key_certificates(
    pib: &FilePib,
    ctx: &SignedTrustContext,
) -> Result<Vec<Certificate>, RecoveryError> {
    let mut held = Vec::new();
    for cut in ctx.revocation_cuts() {
        held.extend(pib.certs(cut.key())?);
    }
    Ok(held)
}

/// Record `certs` in the CA store at `ca_dir` as issued certificates, so
/// the namespace CA serves them from its next start.
fn record_issued_in(ca_dir: &Path, certs: &[Certificate]) -> Result<(), RecoveryError> {
    let failed = |source| RecoveryError::CaStore {
        dir: ca_dir.to_path_buf(),
        source,
    };
    let store = FileCaStore::open(ca_dir).map_err(failed)?;
    for cert in certs {
        store
            .record_issued(&cert.name.to_string(), &serialize_cert(cert))
            .map_err(failed)?;
    }
    Ok(())
}

/// On the root device of `namespace` (the PIB `pib`): re-certify, with the
/// namespace CA's key, every key the held version revokes with a cut naming
/// its public key that this CA has not certified for that public key yet —
/// from a certificate of it with that public key in `given` (certificates
/// the operator vouches for) or stored in the PIB — and record the new
/// certificates in the CA's store, so the CA serves them from its next
/// start. What a recovery leaves in [`CutKeyCertificates::unheld`] is done
/// this way once such a certificate is at hand. Keys still without one are
/// listed as `unheld`; cuts naming no public key as `no_key_digest`.
pub async fn recertify_cut_keys_in_pib(
    pib: &FilePib,
    namespace: &Name,
    given: &[Certificate],
) -> Result<CutKeyCertificates, RecoveryError> {
    let root = crate::root_device::root_device(pib, Some(namespace), "keys are re-certified")
        .map_err(|e| RecoveryError::RootDevice(Box::new(e)))?;
    let ctx = &root.context;
    let ca_dir = ca_dir(pib.root(), namespace);
    let ca_cert_path = ca_dir.join(CA_CERT_FILE);
    let ca_cert = std::fs::read(&ca_cert_path)
        .map_err(|source| RecoveryError::Io {
            path: ca_cert_path.clone(),
            source,
        })
        .and_then(|wire| {
            deserialize_cert(&wire).ok_or_else(|| RecoveryError::Io {
                path: ca_cert_path.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, "not a certificate"),
            })
        })?;
    let ca_key = ca_cert.key_name();
    let mgr = SecurityManager::new();
    mgr.register_signer(ca_key.clone(), pib.get_signer(&ca_key)?);

    // Keys this CA certified already for the public key their cut names (a
    // recovery, or an earlier run).
    let issued = FileCaStore::open(&ca_dir)
        .and_then(|store| store.load())
        .map_err(|source| RecoveryError::CaStore {
            dir: ca_dir.clone(),
            source,
        })?
        .issued;
    let certified: Vec<(Name, [u8; 32])> = issued
        .iter()
        .filter_map(|(_, wire)| deserialize_cert(wire))
        .filter(|c| c.issuer.as_deref().map(key_name_of).as_ref() == Some(&ca_key))
        .map(|c| (c.key_name(), public_key_digest(&c.public_key)))
        .collect();
    let mut held = given.to_vec();
    held.extend(pib_cut_key_certificates(pib, ctx)?);
    let cuts = revoked_cuts(ctx).filter(|c| {
        !c.key_digest()
            .is_some_and(|d| certified.contains(&(c.key().clone(), *d)))
    });
    let out = certify_cut_keys(&mgr, &ca_key, cuts, &held).await?;
    record_issued_in(&ca_dir, &out.issued)?;
    Ok(out)
}

// ── Recovering into a replacement device's PIB ─────────────────────────────

/// A namespace recovered into a replacement device's PIB by
/// [`recover_namespace_in_pib`]: this device is its root device now.
#[derive(Debug)]
pub struct RecoveredNamespace {
    pub namespace: Name,
    /// The version recovered from.
    pub previous_version: u64,
    /// Version `N+1`, signed by the recovery key — to hand to the daemon,
    /// which adopts, stores and publishes it.
    pub version: RecoveryVersion,
    /// Version `N+2`: `N+1`'s content signed by the new root
    /// ([`reissue_version`]) — handed over after `N+1`. The newest version
    /// is then signed by the root, so the root's fingerprint is the
    /// namespace's expected fingerprint again: anchor links and invites
    /// minted from now on name it, and a device holding no context adopts
    /// with them.
    pub root_version: ContextBump,
    /// Where the new root key lives.
    pub root_store: RootStore,
    /// The new root's self-signed anchor certificate.
    pub anchor: Certificate,
    pub ca_key: Name,
    /// The new CA certificate, issued by the new root.
    pub ca_cert: Certificate,
    /// This device's new admin identity `<ns>/admin/<device>`.
    pub device_identity: Name,
    pub device_key: Name,
    /// Its certificate, issued by the new CA.
    pub device_cert: Certificate,
    /// The certificates of [`LostKeys::again`], in the CA's store: it serves them
    /// from its next start.
    pub again: Vec<Certificate>,
    pub ca_cert_path: PathBuf,
    pub anchor_cert_path: PathBuf,
    pub device_cert_path: PathBuf,
}

impl RecoveredNamespace {
    /// Take everything [`recover_namespace_in_pib`] wrote out of the PIB
    /// again (the daemon refused the new version): the root store, the new
    /// keys, the PIB trust anchor and the certificate files.
    pub fn undo(&self, pib: &FilePib) {
        let ca_dir = self
            .ca_cert_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ca_dir(pib.root(), &self.namespace));
        remove_recovered(
            pib,
            &self.namespace,
            Some(&self.root_store),
            &[
                self.anchor.key_name(),
                self.ca_key.clone(),
                self.device_key.clone(),
            ],
            &ca_dir,
            &self.again,
        );
    }
}

/// Best effort: remove what a recovery of `namespace` wrote (its root
/// store, `keys`, the certificate files in its CA directory `ca_dir`, and
/// `again` from the CA's store); the roots and CAs of other namespaces stay.
fn remove_recovered(
    pib: &FilePib,
    namespace: &Name,
    store: Option<&RootStore>,
    keys: &[Name],
    ca_dir: &Path,
    again: &[Certificate],
) {
    if !again.is_empty()
        && let Err(e) = FileCaStore::open(ca_dir).and_then(|store| {
            (again.iter()).try_for_each(|c| store.remove_issued(&c.name.to_string()))
        })
    {
        tracing::warn!(target: "security", error = %e, "could not remove the certificates made again");
    }
    let store = store
        .cloned()
        .or_else(|| RootStore::open_for(pib, namespace).ok().flatten());
    if let Some(store) = store
        && let Err(e) = store.destroy(pib)
    {
        tracing::warn!(target: "security", error = %e, "could not remove the new root store");
    }
    for key in keys {
        if pib.has_private_key(key) {
            let _ = pib.delete_key(key);
        }
        let _ = pib.remove_trust_anchor(key);
    }
    for file in [CA_CERT_FILE, ANCHOR_CERT_FILE, DEVICE_CERT_FILE] {
        let _ = std::fs::remove_file(ca_dir.join(file));
    }
}

/// Recover the namespace of the held context `held` (its signed Data,
/// version `N`, as this device holds it) into this device's PIB with the
/// recovery key `recovery`:
///
/// 1. the kit's key must be a recovery anchor of `N` ([`kit_anchor`]), every
///    kit in `kept_kits` too (see
///    [`RecoveryPlan::kept_kits`]), each cut of `lost` that of a key `N+1`
///    newly revokes ([`RecoveryPlan::cuts`]), and the PIB must hold no root
///    and no CA identity of the namespace (those of other namespaces may
///    stay) — checked before anything is written or signed;
/// 2. a new root `<ns>/KEY/<id>` in the root store `root` (as `ndn-fwd
///    init` creates one), self-signed; a new CA key `<ns>/CA/KEY/<id>` with
///    a certificate by the new root; a new admin identity
///    `<ns>/admin/<device>` with a key `…/KEY/<id>` certified by the new CA
///    — fresh key ids, so nothing collides with (or is revoked with) the
///    old keys;
///    `N+1` also revokes the device keys of
///    the namespace the PIB held before ([`own_device_keys`]) and
///    [`LostKeys::others`];
///    The keys of [`LostKeys::again`] are certified by the new CA under the
///    names they have, and kept in its store;
/// 3. version `N+1` — or `at`, a later one, when the recovery jumps
///    ([`RecoveryPlan::at`]) — signed by the recovery key
///    ([`recovery_version`]), and the version after it — the same content —
///    signed by the new root ([`reissue_version`]), so the newest version
///    names the root as its signer and the root's fingerprint is the
///    expected fingerprint of the namespace's anchor links and invites from
///    now on;
/// 4. the root store (`<pib>/root/<hex of ns>/`), the PIB trust anchor and
///    the CA's `{ca-cert,anchor-cert,device-cert}.data` in the namespace's
///    [`ca_dir`] written (the CA endpoint stays
///    `<ns>/CA`).
///
/// `N+1` and `N+2` are returned, not stored: the caller hands them, in that
/// order, to the running daemon (`security/context-update`), which adopts
/// each by the continuity rule, stores and publishes it; if the daemon
/// answers that it did not adopt `N+1`, [`RecoveredNamespace::undo`] (not
/// when no answer came: the daemon may still adopt it). A node that held
/// `N` follows both (it keeps them and serves them by name, so the nodes
/// behind it do too). `enc` is the rotation [`recovery_version`] takes. A
/// failure here removes
/// whatever was written.
#[allow(
    clippy::too_many_arguments,
    reason = "each is one independent input of the recovery, named at the one call site of a host"
)]
pub async fn recover_namespace_in_pib(
    pib: &FilePib,
    held: &Data,
    recovery: &dyn Signer,
    device: &str,
    kept_kits: &[Name],
    lost: LostKeys<'_>,
    root: &NewRootStore,
    at: Option<u64>,
    enc: Option<&EncRotation>,
) -> Result<RecoveredNamespace, RecoveryError> {
    let (ctx, _) = SignedTrustContext::open_signed(held).await?;
    let namespace = ctx.namespace().clone();
    validate_namespace(&namespace)?;
    if let Some(asked) = at.filter(|asked| *asked <= ctx.version()) {
        return Err(RecoveryError::VersionNotAfter {
            namespace: namespace.to_string(),
            version: ctx.version(),
            asked,
        });
    }
    let recovery_key = kit_anchor(&ctx, &recovery.public_key().unwrap_or_default())?;
    let kits: Vec<&Name> = kept_kits.iter().chain([&recovery_key]).collect();
    let (ctx, _) = recovered_from(ctx, &kits);
    let split = split_anchors(&ctx, &recovery_key, kept_kits)?;
    let mut others = own_device_keys(pib, &namespace)?;
    for key in lost.others {
        if crate::roles::parse_device_key(&namespace, key).is_none() {
            return Err(RecoveryError::NotADeviceKey {
                key: key.to_string(),
                namespace: namespace.to_string(),
            });
        }
        if !others.contains(key) {
            others.push(key.clone());
        }
    }
    let (newly, _, _) = new_revocations(&ctx, &split, &others);
    for (key, _) in lost.again {
        if crate::roles::parse_device_key(&namespace, key).is_none() {
            return Err(RecoveryError::NotADeviceKey {
                key: key.to_string(),
                namespace: namespace.to_string(),
            });
        }
        let covered = |r: &Name| key.has_prefix(r);
        if ctx.is_revoked(key) || newly.iter().any(covered) {
            return Err(RecoveryError::CertifiedAndRevoked(key.to_string()));
        }
    }
    check_recovery_cuts(&ctx, &newly, lost.cuts)?;
    let mut digests = Vec::new();
    for key in &newly {
        if let Some(digest) = one_key_digest(&pib.certs(key)?) {
            digests.push((key, digest));
        }
    }
    let cuts = crate::with_loss_times(&ctx, &newly, lost.cuts.to_vec(), lost.lost_at, |key| {
        digests.iter().find(|(k, _)| *k == key).map(|(_, d)| *d)
    });
    if let Some(store) = RootStore::open_for(pib, &namespace)? {
        return Err(RecoveryError::AlreadyRootDevice {
            pib: pib.root().display().to_string(),
            namespace: namespace.to_string(),
            kind: store.kind().to_string(),
        });
    }
    let ca_dir = ca_dir(pib.root(), &namespace);
    for file in [CA_CERT_FILE, ANCHOR_CERT_FILE, DEVICE_CERT_FILE] {
        let path = ca_dir.join(file);
        if path.exists() {
            return Err(RecoveryError::CaPresent { path });
        }
    }
    let device_identity = device_identity(&namespace, Role::Admin, device)?;
    let root_key = new_key_name(&namespace)?;
    let ca_key = new_key_name(&namespace.clone().append("CA"))?;
    let device_key = new_key_name(&device_identity)?;

    let built: Result<_, RecoveryError> = async {
        let pending = PendingRoot::create(pib, &root_key, root, None).await?;
        let mgr = SecurityManager::new();
        let root_signer = pending.signer();
        let public_key = root_signer.public_key().unwrap_or_default();
        mgr.register_signer(root_key.clone(), Arc::clone(&root_signer));
        let anchor = mgr
            .issue_self_signed_async(&root_key, public_key, u64::MAX)
            .await?;
        let ca_cert = certify_new_key(
            pib,
            &mgr,
            &ca_key,
            &root_key,
            CA_CERT_VALIDITY_MS,
            DEFAULT_ISSUER,
        )
        .await?;
        mgr.register_signer(ca_key.clone(), pib.get_signer(&ca_key)?);
        let device_cert = certify_new_key(
            pib,
            &mgr,
            &device_key,
            &ca_key,
            DEVICE_CERT_VALIDITY_MS,
            NDNCERT_ISSUER,
        )
        .await?;
        let mut again = Vec::with_capacity(lost.again.len());
        for (key, public_key) in lost.again {
            let cert = mgr.certify_as(
                key,
                public_key.clone(),
                &ca_key,
                DEVICE_CERT_VALIDITY_MS,
                NDNCERT_ISSUER,
                None,
            );
            again.push(cert.await?);
        }
        let asked = match lost.asked {
            None => AskedCuts {
                cuts,
                stood: StoodList::Carried,
            },
            Some(asked) => {
                let ca = pib.get_signer(&ca_key)?;
                let asked = asked.cuts(ca, &newly, cuts).await;
                let asked = asked.map_err(RecoveryError::Asked)?;
                check_recovery_cuts(&ctx, &newly, &asked.cuts)?;
                asked
            }
        };
        let version = recovery_version(
            recovery,
            held,
            &RecoveryPlan {
                new_root: &anchor,
                new_root_device_keys: &[&ca_cert, &device_cert]
                    .map(|cert| (cert.key_name(), public_key_digest(&cert.public_key))),
                kept_kits,
                device_keys: &others,
                cuts: &asked.cuts,
                lost_at: lost.lost_at,
                stood: asked.stood,
                before: lost.before,
                earlier: lost.earlier,
                at,
            },
            enc,
        )
        .await?;
        let root_version = reissue_version(root_signer.as_ref(), &version.bump.data).await?;
        let root_store = pending.commit(pib, &namespace, &anchor)?;
        pib.add_trust_anchor(&root_key, &anchor)?;
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| RecoveryError::Io { path, source }
        };
        ndn_security::secure_fs::create_private_dir_all(&ca_dir).map_err(io(&ca_dir))?;
        let mut paths = Vec::new();
        for (file, cert) in [
            (CA_CERT_FILE, &ca_cert),
            (ANCHOR_CERT_FILE, &anchor),
            (DEVICE_CERT_FILE, &device_cert),
        ] {
            let path = ca_dir.join(file);
            ndn_security::secure_fs::write_private(&path, serialize_cert(cert))
                .map_err(io(&path))?;
            paths.push(path);
        }
        if !again.is_empty()
            && let Err(e) = record_issued_in(&ca_dir, &again)
        {
            remove_recovered(pib, &namespace, None, &[], &ca_dir, &again);
            return Err(e);
        }
        Ok((
            version,
            root_version,
            root_store,
            anchor,
            ca_cert,
            device_cert,
            again,
            paths,
        ))
    }
    .await;

    match built {
        Ok((version, root_version, root_store, anchor, ca_cert, device_cert, again, paths)) => {
            let [ca_cert_path, anchor_cert_path, device_cert_path]: [PathBuf; 3] =
                paths.try_into().expect("three certificate files");
            Ok(RecoveredNamespace {
                namespace,
                previous_version: ctx.version(),
                version,
                root_version,
                root_store,
                anchor,
                ca_key,
                ca_cert,
                device_identity,
                device_key,
                device_cert,
                again,
                ca_cert_path,
                anchor_cert_path,
                device_cert_path,
            })
        }
        Err(e) => {
            remove_recovered(
                pib,
                &namespace,
                None,
                &[root_key, ca_key, device_key],
                &ca_dir,
                &[],
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_yubikey_kit_is_refused_on_firmware_before_5_3() {
        for old in [[4, 3, 7], [5, 1, 2], [5, 2, 7]] {
            let refused = check_kit_firmware(old).unwrap_err();
            let [major, minor, patch] = old;
            let text = refused.to_string();
            assert!(
                text.contains(&format!("firmware is {major}.{minor}.{patch}")),
                "{text}"
            );
            assert!(text.contains("could never be opened"), "{text}");
        }
        for new in [[5, 3, 0], [5, 4, 3], [5, 7, 1], [6, 0, 0]] {
            assert!(check_kit_firmware(new).is_ok(), "{new:?}");
        }
    }

    async fn kit_anchor_of(seed: &RecoverySeed) -> Certificate {
        recovery_anchor(Arc::new(seed.signer(&"/home/bob".parse().unwrap())))
            .await
            .unwrap()
    }

    /// A kit given by what its file holds is the kit its path gives; what is
    /// longer than any kit, or no text, is none either way.
    #[tokio::test]
    async fn a_kit_given_by_its_text_is_the_one_its_path_gives() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kit");
        let seed = RecoverySeed::generate().unwrap();
        let anchor = kit_anchor_of(&seed).await;
        let ns: Name = "/home/bob".parse().unwrap();
        let secret = RootSecret::new(b"a passphrase".to_vec());
        let text = seal_file_kit(&seed, &anchor, &ns, &KitPublic::default(), &secret).unwrap();
        std::fs::write(&path, &text).unwrap();
        let read = FileKit::read(&path).unwrap();
        let text = KitText::new(&text);
        let given = FileKit::given(&text).unwrap();
        assert_eq!(
            (given.namespace.clone(), given.key_name.clone()),
            (ns, read.key_name)
        );
        assert!(given.open(&secret).is_ok());
        assert_eq!(format!("{text:?}"), "KitText");

        let mut long = text.0.to_vec();
        long.resize(KIT_FILE_OCTETS_MAX + 1, b' ');
        let photo = [0xff, 0xd8, 0xff, 0xe0];
        for (held, why) in [(&long[..], "more than"), (&photo, "isn't text")] {
            std::fs::write(&path, held).unwrap();
            for refused in [FileKit::read(&path), FileKit::given(&KitText::new(held))] {
                let refused = refused.unwrap_err();
                assert!(matches!(refused, RecoveryError::NotAKit { .. }));
                assert!(refused.to_string().contains(why), "{refused}");
            }
        }
    }

    /// Write a kit file carrying `bag` for `anchor`.
    fn write_kit(dir: &Path, file: &str, anchor: &Certificate, bag: &SafeBag) -> PathBuf {
        let uri = TrustEnvelope::Bag {
            key_name: anchor.key_name().to_string(),
            safebag: bag.encode(),
            namespace: Some("/home/bob".into()),
            fingerprint: None,
            lineage: Vec::new(),
            lineage_at: None,
            endpoints: Vec::new(),
        }
        .to_uri();
        let path = dir.join(file);
        std::fs::write(&path, uri).unwrap();
        path
    }

    #[tokio::test]
    async fn a_file_kit_opens_with_its_passphrase_in_either_unicode_normalization() {
        let dir = tempfile::tempdir().unwrap();
        let seed = RecoverySeed::generate().unwrap();
        let anchor = kit_anchor_of(&seed).await;
        let nfc = RootSecret::new("caf\u{e9} cr\u{e8}me".as_bytes().to_vec());
        let nfd = RootSecret::new("cafe\u{301} cre\u{300}me".as_bytes().to_vec());
        let public_key = seed.signer(&Name::root()).public_key_bytes();

        // Sealed from NFD input: sealed in NFC, opens with either.
        let uri = seal_file_kit(
            &seed,
            &anchor,
            &"/home/bob".parse().unwrap(),
            &KitPublic::default(),
            &nfd,
        )
        .unwrap();
        let path = dir.path().join("new.kit");
        std::fs::write(&path, uri).unwrap();
        let kit = FileKit::read(&path).unwrap();
        for passphrase in [&nfc, &nfd] {
            let ns = "/home/bob".parse().unwrap();
            let opened = kit.open(passphrase).unwrap();
            assert_eq!(opened.signer(&ns).public_key_bytes(), public_key);
        }
        assert!(matches!(
            kit.open(&RootSecret::new(b"cafe creme".to_vec())),
            Err(RecoveryError::WrongKitPassphrase { .. })
        ));

        // A kit sealed before with the NFD bytes as given still opens with them.
        let wire = anchor.data_wire().unwrap();
        let raw = SafeBag::encrypt(wire, &seed.pkcs8().unwrap(), nfd.expose()).unwrap();
        let kit = FileKit::read(&write_kit(dir.path(), "old.kit", &anchor, &raw)).unwrap();
        let ns = "/home/bob".parse().unwrap();
        assert_eq!(
            kit.open(&nfd).unwrap().signer(&ns).public_key_bytes(),
            public_key
        );
    }

    /// An EncryptedPrivateKeyInfo (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC)
    /// whose iterationCount INTEGER holds `iterations`.
    fn sealed_key_with_iterations(iterations: &[u8]) -> Vec<u8> {
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() >= 0x80 {
                out.push(0x81);
            }
            out.push(content.len() as u8);
            out.extend_from_slice(content);
            out
        }
        let oid = |bytes: &[u8]| tlv(0x06, bytes);
        let prf = tlv(
            0x30,
            &[
                oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09]),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let pbkdf2 = tlv(
            0x30,
            &[
                oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]),
                tlv(
                    0x30,
                    &[tlv(0x04, &[1; 16]), tlv(0x02, iterations), prf].concat(),
                ),
            ]
            .concat(),
        );
        let aes = tlv(
            0x30,
            &[
                oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]),
                tlv(0x04, &[2; 16]),
            ]
            .concat(),
        );
        let pbes2 = tlv(
            0x30,
            &[
                oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]),
                tlv(0x30, &[pbkdf2, aes].concat()),
            ]
            .concat(),
        );
        tlv(0x30, &[pbes2, tlv(0x04, &[0; 16])].concat())
    }

    #[tokio::test]
    async fn a_file_kit_asking_for_too_many_iterations_is_refused_before_its_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let seed = RecoverySeed::generate().unwrap();
        let anchor = kit_anchor_of(&seed).await;
        let bag = |iterations: &[u8]| SafeBag {
            certificate: anchor.data_wire().unwrap(),
            encrypted_key: sealed_key_with_iterations(iterations).into(),
        };
        // 600 000, as kits are sealed: read (the key itself is junk).
        let usual = bag(&[0x09, 0x27, 0xc0]);
        assert!(FileKit::read(&write_kit(dir.path(), "usual.kit", &anchor, &usual)).is_ok());
        // 10 000 001 and u32::MAX: refused when read.
        for (file, iterations) in [
            ("over.kit", &[0x00, 0x98, 0x96, 0x81][..]),
            ("max.kit", &[0x00, 0xff, 0xff, 0xff, 0xff][..]),
        ] {
            let path = write_kit(dir.path(), file, &anchor, &bag(iterations));
            match FileKit::read(&path) {
                Err(RecoveryError::NotAKit { reason, .. }) => {
                    assert!(reason.contains("too costly"), "{reason}")
                }
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }
}
