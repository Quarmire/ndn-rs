//! Namespace creation on the root device: mint a namespace's root key, publish its
//! [`SignedTrustContext`] (signed by the root) + an `ndn-trust://anchor`
//! [`TrustEnvelope`], and the clockless validity policy that offline/embedded
//! nodes degrade to.
//!
//! The root device holds the namespace root and runs its issuing CA. Other
//! devices scan a QR (or overhear an advert), adopt the context (free), and —
//! only if they want to *produce* — enroll: by invite, or for the roles the
//! context's enrollment hint names, by an admin's approval
//! ([`crate::policy::ApprovalPolicy`]).
//! The context carries the generated namespace schema
//! ([`crate::roles::namespace_schema`]) and makes it authoritative, so names
//! carry roles: `/<ns>/<role>/<device>` (`docs/specs/personal-namespace.md`
//! §2, §4). [`init_namespace_in_pib`] is the persistent form `ndn-fwd init`
//! runs: the root key lands in the root store the operator chose
//! ([`crate::root_store`]); the CA identity, the primary device's admin
//! identity and the signed context land in the node's PIB (same document, §6).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ndn_packet::{Data, Name, SignatureType};
use ndn_security::cert_name::{SELF_ISSUER, cert_name};
use ndn_security::self_certifying::{
    Genesis, GenesisError, SelfCertifyingNameError, self_certifying_digest, self_certifying_name,
};
use ndn_security::{
    AdvertisedRelay, Certificate, EnrollmentHint, FilePib, KeyRole, LinkPolicy, PibError,
    SecurityManager, SignedTrustContext, SignedTrustContextError, Signer, TrustError,
    encode_cert_data, public_key_digest,
};
use ndn_trust_envelope::TrustEnvelope;
use zeroize::Zeroizing;

use crate::ca::{deserialize_cert, serialize_cert};
use crate::ca_policy::NamespacePolicies;
use crate::client::CaExchange;
use crate::context_store::{
    ContextStoreError, context_file_path, namespace_hex, persist_context, remove_stored_context,
};
use crate::error::CertError;
use crate::onboarding::{anchor_fingerprint, fetch_versioned_context, rdr_prefix};
use crate::roles::{Role, RoleError, device_identity, namespace_schema, validate_namespace};
use crate::root_store::{NewRootStore, PendingRoot, RootStore, RootStoreError};

/// Directory (under the PIB root) of the CAs a root device runs: each
/// CA's certificate Data wires (CA, root anchor, primary device) and its
/// persistent state, in the CA's own directory ([`ca_dir`]).
pub const CA_DIR: &str = "ca";
/// The CA signing cert (issued by the namespace root), as raw signed Data TLV.
pub const CA_CERT_FILE: &str = "ca-cert.data";
/// The namespace root's self-signed anchor cert, as raw signed Data TLV.
pub const ANCHOR_CERT_FILE: &str = "anchor-cert.data";
/// The primary device's admin cert (issued by the CA), as raw signed Data
/// TLV. The PIB keeps only a summary of it, without the CA's signature.
pub const DEVICE_CERT_FILE: &str = "device-cert.data";
/// Lifetime of the CA signing cert minted by [`init_namespace_in_pib`] (10 years).
pub const CA_CERT_VALIDITY_MS: u64 = 10 * 365 * 24 * 3600 * 1000;
/// Lifetime of the primary device's cert minted by [`init_namespace_in_pib`]: a day
/// short of the CA's, so it ends inside the issuer's validity.
pub const DEVICE_CERT_VALIDITY_MS: u64 = CA_CERT_VALIDITY_MS - 24 * 3600 * 1000;
/// Lifetime of a person encryption or escrow key certificate
/// ([`certify_enc_key`]): 365 days. The root device renews it in the last
/// third (stage 1d rule 4).
pub const ENC_CERT_VALIDITY_MS: u64 = 365 * 24 * 3600 * 1000;
/// Lifetime of a delegated CA signing cert ([`certify_delegated_ca`]): 90 days.
pub const DELEGATED_CA_VALIDITY_MS: u64 = 90 * 24 * 3600 * 1000;
/// Version of the root anchor certificate a self-certifying namespace's
/// genesis lists, `<root key>/self/v=0` ([`sign_genesis`]): fixed, where
/// an ordinary certificate's version is the time it was issued, so the
/// genesis is a pure function of its key.
pub const GENESIS_ROOT_CERT_VERSION: u64 = 0;
/// Start of that certificate's validity, in nanoseconds since the Unix
/// epoch: the epoch itself (`19700101T000000`), the earliest a
/// [`Certificate`] holds. Fixed, never the time of signing.
pub const GENESIS_ROOT_VALID_FROM_NS: u64 = 0;
/// End of that certificate's validity: the last instant a [`Certificate`]
/// holds (`u64::MAX` nanoseconds, `25540721T233433`), as for every
/// non-expiring anchor. With [`GENESIS_ROOT_VALID_FROM_NS`], the widest
/// window ndn-rs represents.
pub const GENESIS_ROOT_VALID_UNTIL_NS: u64 = u64::MAX;

/// The namespace root key name: `<namespace>/KEY/root`.
pub fn root_key_name(namespace: &Name) -> Name {
    namespace.clone().append("KEY").append("root")
}

/// The namespace CA signing key name: `<namespace>/CA/KEY/ca` (identity `<ns>/CA`).
pub fn ca_key_name(namespace: &Name) -> Name {
    namespace.clone().append("CA").append("KEY").append("ca")
}

/// A delegated CA signing key name for `device`: `<namespace>/CA/KEY/ca-<device>`.
/// Matches `#ca: /<ns>/CA/KEY/_ <= #root` in the existing namespace LVS schema.
pub fn delegated_ca_key_name(namespace: &Name, device: &str) -> Result<Name, RoleError> {
    crate::roles::validate_device_name(device)?;
    Ok(namespace
        .clone()
        .append("CA")
        .append("KEY")
        .append(format!("ca-{device}")))
}

/// The primary device's signing key name: `<device identity>/KEY/device`.
pub fn device_key_name(device_identity: &Name) -> Name {
    device_identity.clone().append("KEY").append("device")
}

/// The directory of the CA of `namespace` (identity `<namespace>/CA`):
/// [`ca_dir_of`] that identity.
pub fn ca_dir(pib_root: &Path, namespace: &Name) -> PathBuf {
    ca_dir_of(pib_root, &namespace.clone().append("CA"))
}

/// The directory of the CA whose signing identity is `ca_identity`: its
/// certificates ([`CA_CERT_FILE`], [`ANCHOR_CERT_FILE`],
/// [`DEVICE_CERT_FILE`]) and its state ([`crate::FileCaStore`]).
/// `<pib>/ca` itself when the CA certificate there certifies a key of
/// `ca_identity` — a PIB from before several CAs, whose CA stays where it
/// is — else `<pib>/ca/<hex of the namespace URI>` for a namespace CA
/// `<ns>/CA` (the hex rule of [`crate::context_store`]), or of the
/// identity's URI for any other.
pub fn ca_dir_of(pib_root: &Path, ca_identity: &Name) -> PathBuf {
    let legacy = pib_root.join(CA_DIR);
    let legacy_identity = std::fs::read(legacy.join(CA_CERT_FILE))
        .ok()
        .and_then(|wire| deserialize_cert(&wire))
        .map(|cert| cert.key_name())
        .filter(|key| key.len() >= 2)
        .map(|key| Name::from_components(key.components()[..key.len() - 2].iter().cloned()));
    if legacy_identity.as_ref() == Some(ca_identity) {
        return legacy;
    }
    let comps = ca_identity.components();
    let keyed = match comps.split_last() {
        Some((last, parent)) if last.value.as_ref() == b"CA" && !parent.is_empty() => {
            Name::from_components(parent.iter().cloned())
        }
        _ => ca_identity.clone(),
    };
    legacy.join(namespace_hex(&keyed))
}

/// Result of initializing a namespace on its root device.
pub struct NamespaceInit {
    /// The namespace anchor's key name (`<namespace>/KEY/root`).
    pub anchor_key: Name,
    /// The self-signed namespace anchor certificate.
    pub anchor: Certificate,
    /// The published, versioned trust context (generated namespace
    /// schema, authoritative; the default enrollment policy:
    /// [`ApprovalPolicy::new_namespace`](crate::policy::ApprovalPolicy::new_namespace)):
    /// version 1, or version 2 of a self-certifying namespace, whose
    /// version 1 is its [`genesis`](Self::genesis).
    pub context: Arc<SignedTrustContext>,
    /// The context as signed NDN Data at [`SignedTrustContext::rdr_name`],
    /// signed by the root anchor — what is published and what adopters verify.
    pub context_data: Data,
    /// The out-of-band anchor envelope (QR / deep link):
    /// [`TrustEnvelope::Anchor`] carrying the namespace, the anchor
    /// fingerprint, and the signed context Data inline.
    pub envelope: TrustEnvelope,
    /// A self-certifying namespace's version 1, its genesis
    /// ([`sign_genesis`]): the root anchor alone, the same bytes whenever
    /// its key makes it. Kept and served with [`context`](Self::context),
    /// which follows from it by continuity. `None` for a namespace named
    /// otherwise.
    pub genesis: Option<Genesis>,
    /// Whether a genesis of a self-certifying namespace's key could exist
    /// elsewhere, and was looked for ([`GenesisKey::check`]). `None` for a
    /// namespace named otherwise.
    pub genesis_check: Option<GenesisCheck>,
}

impl NamespaceInit {
    /// The context `Content` to publish at
    /// [`SignedTrustContext::rdr_name`].
    pub fn published_content(&self) -> bytes::Bytes {
        self.context.encode_content()
    }
}

/// Initialize the namespace `namespace`: generate a signing key in `mgr`,
/// self-sign the namespace anchor, build a context carrying the generated
/// namespace schema ([`namespace_schema`], authoritative) with the default
/// enrollment policy ([`EnrollmentHint::namespace_default`]), sign it into Data with the
/// anchor, and mint an anchor envelope committing to the anchor fingerprint.
///
/// The default deployment keeps the *root* offline and runs a delegated
/// context-signer online; this in-process helper signs directly for the
/// self-contained case (tests, single-box root devices). The signing key never leaves
/// `mgr`, and is lost with it — use [`init_namespace_in_pib`] for a namespace that
/// must survive a restart.
pub fn init_namespace(
    mgr: &SecurityManager,
    namespace: &Name,
) -> Result<NamespaceInit, NamespaceInitError> {
    refuse_self_certifying(namespace)?;
    validate_namespace(namespace)?;
    let anchor_key = root_key_name(namespace);
    mgr.generate_ed25519(anchor_key)?;
    // In-memory Ed25519 signers never suspend: drive the future inline.
    futures::executor::block_on(build_namespace(
        mgr,
        namespace,
        None,
        None,
        &[],
        EnrollmentHint::namespace_default(),
        LinkPolicy::default(),
        Vec::new(),
        None,
    ))
}

/// [`init_namespace`] of the self-certifying namespace of `key`
/// (`/user/<0xA1: SHA-256 of its public key>`): `key` is its root, held by
/// `mgr`, and signs its version 1, the genesis ([`sign_genesis`]: the root
/// anchor alone, a pure function of the key), then version 2, which
/// carries the schema and policies ([`NamespaceInit::context`]).
///
/// A key held already is looked for on the network first
/// ([`ExistingGenesisKey::probe`]), or explicitly not
/// ([`ExistingGenesisKey::offline`]); the result says which
/// ([`NamespaceInit::genesis_check`]).
pub fn init_self_certifying(
    mgr: &SecurityManager,
    key: &GenesisKey,
) -> Result<NamespaceInit, NamespaceInitError> {
    let namespace = key.namespace();
    mgr.generate_ed25519_from_seed(root_key_name(&namespace), &key.seed)?;
    // In-memory Ed25519 signers never suspend: drive the future inline.
    futures::executor::block_on(build_namespace(
        mgr,
        &namespace,
        Some(key.check.clone()),
        None,
        &[],
        EnrollmentHint::namespace_default(),
        LinkPolicy::default(),
        Vec::new(),
        None,
    ))
}

/// The Ed25519 key a self-certifying namespace is created from — its
/// genesis root, whose public key's SHA-256 is the namespace's last
/// component: new ([`generate`](Self::generate)), or one held already
/// ([`from_seed`](Self::from_seed), e.g. an ndf-rs personal key, whose
/// `record::personal_root` is this same name), looked for on the network
/// first ([`ExistingGenesisKey::probe`]) or explicitly not
/// ([`ExistingGenesisKey::offline`]).
pub struct GenesisKey {
    seed: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    check: GenesisCheck,
}

/// Whether a genesis of a [`GenesisKey`] could exist already, and was
/// looked for — what an init from it states
/// ([`NamespaceInit::genesis_check`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisCheck {
    /// A key made now ([`GenesisKey::generate`]): no genesis of it exists
    /// anywhere, so none was looked for.
    NewKey,
    /// A key held already, whose genesis was asked of the network
    /// ([`ExistingGenesisKey::probe`]) and did not answer: `reason`, what
    /// the fetch of its version 1 met instead. A network that drops or
    /// hides an existing genesis cannot be told from one without it.
    NoneReachable { reason: String },
    /// A key held already, not looked for ([`ExistingGenesisKey::offline`]):
    /// a namespace made from it elsewhere may exist. The genesis made now
    /// is the same bytes as its, but the versions after it are not: every
    /// holder of that namespace refuses this device's version 2 as a fork.
    Unchecked,
}

impl GenesisKey {
    /// A new key from the system RNG. No genesis of it can exist, so an
    /// init from it looks for none ([`GenesisCheck::NewKey`]).
    pub fn generate() -> Result<Self, TrustError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut seed[..])
            .map_err(|_| TrustError::KeyStore("system RNG unavailable".into()))?;
        Ok(Self::from_zeroizing(seed, GenesisCheck::NewKey))
    }

    /// The key of the Ed25519 secret `seed` (RFC 8032's 32-byte private
    /// key, as `ed25519_dalek::SigningKey::to_bytes` gives it), held
    /// already — so its namespace may have been made before, on another
    /// device or before a reinstall. It makes a namespace only once looked
    /// for: [`ExistingGenesisKey::probe`] over the network, which refuses
    /// a key whose genesis answers, or [`ExistingGenesisKey::offline`],
    /// whose init states it was not checked.
    pub fn from_seed(seed: [u8; 32]) -> ExistingGenesisKey {
        ExistingGenesisKey(Self::from_zeroizing(
            Zeroizing::new(seed),
            GenesisCheck::Unchecked,
        ))
    }

    fn from_zeroizing(seed: Zeroizing<[u8; 32]>, check: GenesisCheck) -> Self {
        let public = ndn_security::Ed25519Signer::from_seed(&seed, Name::root()).public_key_bytes();
        Self {
            seed,
            public,
            check,
        }
    }

    /// The raw 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// The namespace this key names: `/user/<0xA1: SHA-256(public key)>`.
    pub fn namespace(&self) -> Name {
        self_certifying_name(&self.public)
    }

    /// Whether a genesis of this key could exist already, and was looked
    /// for.
    pub fn check(&self) -> &GenesisCheck {
        &self.check
    }
}

impl std::fmt::Debug for GenesisKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenesisKey")
            .field("namespace", &self.namespace().to_string())
            .field("check", &self.check)
            .finish_non_exhaustive()
    }
}

/// An Ed25519 key held already ([`GenesisKey::from_seed`]), not yet a
/// [`GenesisKey`]: its namespace may exist, made from it before, and a
/// second root device making it again would sign versions every holder
/// of the first refuses. [`probe`](Self::probe) looks for its genesis on
/// the network, [`offline`](Self::offline) states it was not looked for.
#[derive(Debug)]
pub struct ExistingGenesisKey(GenesisKey);

impl ExistingGenesisKey {
    /// The raw 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    /// The namespace this key names: `/user/<0xA1: SHA-256(public key)>`.
    pub fn namespace(&self) -> Name {
        self.0.namespace()
    }

    /// Look for the genesis of this key's namespace through `exchange`
    /// (the network the caller is on): fetch
    /// `<ns>/32=trust-context/v=1` and check it ([`Genesis::open_stored`]:
    /// signed by this very key, which no one else holds). A genesis that
    /// answers is refused ([`NamespaceInitError::GenesisReachable`]):
    /// the namespace exists, and is adopted by its name and recovered, not
    /// made again. Anything else — no answer, or an answer that is not its
    /// genesis — is no evidence of it, and the key is returned stating
    /// what the fetch met ([`GenesisCheck::NoneReachable`]). Only a
    /// genesis refuses: the RDR pointer to a newest version is
    /// unauthenticated, and anyone answering it would stop the init.
    pub async fn probe<E>(self, exchange: &mut E) -> Result<GenesisKey, NamespaceInitError>
    where
        E: CaExchange + ?Sized,
    {
        let namespace = self.namespace();
        let at = rdr_prefix(&namespace).append_version(1);
        let reason = match fetch_versioned_context(exchange, &at).await {
            Err(e) => format!("no genesis answered: {e}"),
            Ok(data) => match Genesis::open_stored(&data).await {
                Ok(genesis) if *genesis.namespace() == namespace => {
                    return Err(NamespaceInitError::GenesisReachable {
                        namespace: namespace.to_string(),
                        at: at.to_string(),
                    });
                }
                Ok(genesis) => format!(
                    "{at} answered with the genesis of {}, not of this key",
                    genesis.namespace()
                ),
                Err(e) => format!("{at} answered with no genesis of this key: {e}"),
            },
        };
        Ok(GenesisKey {
            check: GenesisCheck::NoneReachable { reason },
            ..self.0
        })
    }

    /// This key, not looked for on the network (no network, or the caller
    /// knows its namespace was never made): an init from it states so
    /// ([`GenesisCheck::Unchecked`]).
    pub fn offline(self) -> GenesisKey {
        self.0
    }
}

/// Version 1 of the self-certifying namespace of the Ed25519 key `root`
/// — its genesis — signed by `root`: the namespace `/user/<0xA1: SHA-256
/// of its raw public key>` and its root anchor certificate
/// (`<root key>/self/v=0`, [`GENESIS_ROOT_CERT_VERSION`], valid over the
/// fixed window [`GENESIS_ROOT_VALID_FROM_NS`] to
/// [`GENESIS_ROOT_VALID_UNTIL_NS`]), under the hierarchical schema, and
/// nothing else: no CA, schema of its own, policy or relay, and no time of
/// signing. Ed25519 signatures are deterministic, so the same key under
/// the same key name signs the same bytes on every device at any time: a
/// namespace made again from its key never forks at its genesis.
/// Whatever it states besides is in the versions after it, each signed by
/// an anchor of the one before. Refused unless `root` is a raw Ed25519 key
/// ([`NamespaceInitError::GenesisKeyNotEd25519`]).
pub async fn sign_genesis(root: &dyn Signer) -> Result<Genesis, NamespaceInitError> {
    let public: Option<[u8; 32]> = root
        .public_key()
        .and_then(|key| key.as_ref().try_into().ok());
    let public = match (root.sig_type(), public) {
        (SignatureType::SignatureEd25519, Some(public)) => public,
        _ => {
            return Err(NamespaceInitError::GenesisKeyNotEd25519 {
                key: root.key_name().to_string(),
            });
        }
    };
    let name = cert_name(root.key_name(), SELF_ISSUER, GENESIS_ROOT_CERT_VERSION);
    let wire = encode_cert_data(
        &name,
        &public,
        root,
        GENESIS_ROOT_VALID_FROM_NS,
        GENESIS_ROOT_VALID_UNTIL_NS,
    )
    .await?;
    let cert = Data::decode(wire)
        .map_err(|e| TrustError::KeyStore(format!("the genesis root certificate: {e}")))?;
    let context = SignedTrustContext::hierarchical(self_certifying_name(&public)).with_version(1);
    context.add_anchor(Certificate::decode(&cert)?);
    let data = context.sign_into_data_async(root).await?;
    Ok(Genesis::open_stored(&data).await?)
}

/// Refuse to make `namespace` from a new root: a self-certifying name is
/// its root's hash, which a key made now never matches.
fn refuse_self_certifying(namespace: &Name) -> Result<(), NamespaceInitError> {
    match self_certifying_digest(namespace)? {
        Some(_) => Err(NamespaceInitError::SelfCertifying {
            namespace: namespace.to_string(),
        }),
        None => Ok(()),
    }
}

/// A version with nothing but the settings of a new namespace: its schema, and the roles whose Data
/// needs a cut.
pub(crate) fn new_settings(namespace: &Name) -> Result<SignedTrustContext, NamespaceInitError> {
    let schema = namespace_schema(namespace)?;
    let context = SignedTrustContext::hierarchical(namespace.clone())
        .with_schema_blobs(schema.blobs())?
        .schema_authoritative();
    let roles = Role::DATA_REQUIRES_CUT.into_iter();
    Ok(roles.fold(context, |c, role| c.with_data_requires_cut(role.as_str())))
}

/// Build the namespace around the root key `root_key_name(namespace)` already held
/// by `mgr` (in memory or a hardware signer registered with it). The
/// `root_device_keys` (the CA and admin keys that will live beside the root)
/// get the [`KeyRole::ROOT_DEVICE`] role in the context, which says the
/// digests of their public keys, advertises `relays` and lists `enc_key` as
/// [`KeyRole::PERSON_ENCRYPTION`] when given.
///
/// Given `genesis_check`, the namespace is self-certifying: the root first
/// signs its genesis ([`sign_genesis`]), whose anchor certificate is the
/// root's, then the context as version 2.
#[allow(clippy::too_many_arguments)]
async fn build_namespace(
    mgr: &SecurityManager,
    namespace: &Name,
    genesis_check: Option<GenesisCheck>,
    ca_endpoint: Option<Name>,
    root_device_keys: &[&Certificate],
    hint: EnrollmentHint,
    link: LinkPolicy,
    relays: Vec<AdvertisedRelay>,
    enc_key: Option<&Name>,
) -> Result<NamespaceInit, NamespaceInitError> {
    let anchor_key = root_key_name(namespace);
    let signer = mgr.get_signer_sync(&anchor_key)?;
    let (anchor, genesis) = if genesis_check.is_some() {
        let genesis = sign_genesis(signer.as_ref()).await?;
        let anchor = genesis.root().clone();
        // As `issue_self_signed_async` keeps an anchor it issues.
        mgr.cert_cache().insert(anchor.clone());
        mgr.add_trust_anchor(anchor.clone());
        (anchor, Some(genesis))
    } else {
        let pk = signer.public_key().unwrap_or_default();
        let anchor = mgr
            .issue_self_signed_async(&anchor_key, pk, u64::MAX)
            .await?;
        (anchor, None)
    };

    let mut context = new_settings(namespace)?
        .with_version(if genesis.is_some() { 2 } else { 1 })
        .with_enrollment_hint(hint)
        .with_link_policy(link)
        .with_relays(relays);
    if let Some(ca) = ca_endpoint {
        context = context.with_ca_endpoint(ca);
    }
    for cert in root_device_keys {
        let key = cert.key_name();
        context = context
            .with_key_role(KeyRole::ROOT_DEVICE, key.clone())
            .with_key_digest(&key, public_key_digest(&cert.public_key));
    }
    if let Some(key) = enc_key {
        context = context.with_key_role(KeyRole::PERSON_ENCRYPTION, key.clone());
    }
    context.add_anchor(anchor.clone());
    let context_data = context.sign_into_data_async(signer.as_ref()).await?;
    let context = Arc::new(context);

    let envelope = TrustEnvelope::Anchor {
        namespace: Some(namespace.to_string()),
        fingerprint: Some(anchor_fingerprint(&anchor)),
        version: Some(context.version()),
        context_data: Some(context_data.raw().clone()),
        context_content: None,
    };
    Ok(NamespaceInit {
        anchor_key,
        anchor,
        context,
        context_data,
        envelope,
        genesis,
        genesis_check,
    })
}

/// A namespace initialized into its root device's PIB by [`init_namespace_in_pib`].
pub struct PersistedNamespace {
    /// The root, context and envelope (as [`init_namespace`]).
    pub init: NamespaceInit,
    /// The CA signing key name (`<ns>/CA/KEY/ca`).
    pub ca_key: Name,
    /// The CA signing cert, issued by the namespace root.
    pub ca_cert: Certificate,
    /// The primary device's own identity (`<ns>/admin/<device>`), for the
    /// forwarder's `[security] identity`.
    pub device_identity: Name,
    /// The device's signing key (`<device identity>/KEY/device`), in the PIB.
    pub device_key: Name,
    /// The device's admin cert, issued by the CA (the schema's device-key
    /// rule: device keys are certified by `<ns>/CA`, the CA by the root).
    pub device_cert: Certificate,
    /// Where the signed context was stored (the node's adopted-context store).
    pub context_path: PathBuf,
    /// [`CA_CERT_FILE`] in the namespace's [`ca_dir`].
    pub ca_cert_path: PathBuf,
    /// [`ANCHOR_CERT_FILE`] in the namespace's [`ca_dir`].
    pub anchor_cert_path: PathBuf,
    /// [`DEVICE_CERT_FILE`] in the namespace's [`ca_dir`].
    pub device_cert_path: PathBuf,
    /// Where the root key lives now.
    pub root_store: RootStore,
    /// The certificate of the person encryption key the first version
    /// lists ([`NamespacePolicies::enc_key`]), issued by the new CA;
    /// `None` when none was given. Not stored: the caller keeps it.
    pub enc_cert: Option<Data>,
}

/// Why [`init_namespace_in_pib`] failed.
#[derive(Debug, thiserror::Error)]
pub enum NamespaceInitError {
    #[error(
        "{namespace} is already initialized in {pib} ({what} exists); refusing to replace \
         its root — re-run with force to mint a new root (every adopter must then re-adopt)"
    )]
    AlreadyInitialized {
        namespace: String,
        pib: String,
        what: String,
    },
    /// A self-certifying namespace that exists in the PIB, made again: never
    /// done, not even with force.
    #[error(
        "{namespace} is already initialized in {pib} ({what} exists); a self-certifying \
         namespace is never made again, not even with force: its key would sign a second line \
         of versions after its genesis, a fork every holder of the first refuses. To replace its \
         root, recover the namespace with a recovery kit (`ndn-fwd recover`), which keeps the \
         name"
    )]
    GenesisExists {
        namespace: String,
        pib: String,
        what: String,
    },
    /// A self-certifying namespace made from a key held already, whose
    /// genesis answered on the network ([`ExistingGenesisKey::probe`]).
    #[error(
        "a genesis of {namespace} already exists: its version 1, signed by this very key, \
         answered at {at}. The namespace was made before — on another device, or before a \
         reinstall — and making it again would sign a second line of versions after it, a \
         fork every holder of the first refuses. Nothing was written. Adopt {namespace} by its \
         name instead (its name-only anchor link, `ndn-fwd adopt`) and enroll this device in \
         it; if its root device is lost, recover the namespace with its recovery kit \
         (`ndn-fwd recover`), which keeps the name"
    )]
    GenesisReachable { namespace: String, at: String },
    /// A genesis asked of a key that is not a raw Ed25519 key.
    #[error(
        "{key} is not a raw Ed25519 key: a self-certifying namespace is named from the Ed25519 \
         key that signs its genesis (SHA-256 of its 32-byte public key). Sign it with that key"
    )]
    GenesisKeyNotEd25519 { key: String },
    /// The genesis signed does not check as one.
    #[error(transparent)]
    Genesis(#[from] GenesisError),
    #[error(transparent)]
    RootStore(#[from] RootStoreError),
    /// The namespace or the device name does not fit the role layout.
    #[error(transparent)]
    Role(#[from] RoleError),
    #[error(transparent)]
    Trust(#[from] TrustError),
    /// A self-certifying name given to a root made for it.
    #[error(
        "{namespace} is self-certifying: its last component must be SHA-256 of the \
         namespace's genesis root key, and a root key made now never hashes to a name chosen \
         before it. Create a namespace named from its new root key instead (`ndn-fwd init \
         --self-certifying`), or create {namespace} from the Ed25519 key it names \
         (`init_self_certifying_in_pib_with`)"
    )]
    SelfCertifying { namespace: String },
    /// A self-certifying component where none may be.
    #[error(transparent)]
    SelfCertifyingName(#[from] SelfCertifyingNameError),
    /// A self-certifying namespace asked for on a YubiKey.
    #[error(
        "a self-certifying namespace is named from its Ed25519 root key, and a YubiKey's PIV \
         slot takes no Ed25519 key: create it with the os-keyring or sealed-file root store. Its \
         root can later be replaced by a recovery onto a YubiKey: the name stays"
    )]
    GenesisOnToken,
    #[error("trust context: {0}")]
    Context(#[from] SignedTrustContextError),
    #[error(transparent)]
    Pib(#[from] PibError),
    #[error("I/O on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    Store(#[from] ContextStoreError),
}

/// Persistent namespace init: the [`init_namespace`] flow with every secret and
/// artefact written so the root device survives restarts —
///
/// - root key `<ns>/KEY/root` in the root store `root` ([`crate::root_store`]:
///   OS keychain, passphrase-sealed file, YubiKey PIV, or plaintext `file`),
///   recorded in `<pib>/root/<hex of ns>/store.toml`; its self-signed anchor
///   cert is a PIB trust anchor;
/// - CA signing identity `<ns>/CA` (key `<ns>/CA/KEY/ca`) with a cert issued
///   by the root, plus both certs as signed Data in the namespace's
///   [`ca_dir`];
/// - the primary device's admin identity `<ns>/admin/<device>` (key
///   `<ns>/admin/<device>/KEY/device`) with a cert issued by the CA, so the
///   forwarder loads it with `[security] identity` instead of falling back to
///   an ephemeral key; its signed cert Data is [`DEVICE_CERT_FILE`] there;
/// - the root-signed context (generated schema, advertising the CA endpoint
///   `<ns>/CA`) in the node's adopted-context store, so the root device validates its
///   own namespace.
///
/// The root signs the anchor, the context and the CA cert through its async
/// signer, so a hardware root works. The CA and device keys stay in the
/// FilePib: the daemon uses them unattended.
///
/// `device` must pass [`crate::roles::validate_device_name`]. An existing
/// root (a root store of `namespace`, or its root key in the PIB), CA key,
/// device key or stored context for `namespace` is never silently
/// replaced: without `force` this fails with
/// [`NamespaceInitError::AlreadyInitialized`]. The roots of other
/// namespaces the PIB holds are neither a refusal nor touched: a device can
/// be the root device of several namespaces.
///
/// The context advertises the default enrollment policy
/// ([`ApprovalPolicy::new_namespace`](crate::policy::ApprovalPolicy::new_namespace)), states the default link policy
/// ([`LinkPolicy::default`]) and advertises no relay;
/// [`init_namespace_in_pib_with`] takes others.
pub async fn init_namespace_in_pib(
    pib: &FilePib,
    namespace: &Name,
    device: &str,
    force: bool,
    root: &NewRootStore,
) -> Result<PersistedNamespace, NamespaceInitError> {
    init_namespace_in_pib_with(
        pib,
        namespace,
        device,
        force,
        root,
        &NamespacePolicies::default(),
    )
    .await
}

/// [`init_namespace_in_pib`] whose context advertises `policies`: which
/// roles enroll only on an admin's approval, and whether with an invite
/// too — the policy the namespace's CA (`[ca]`) then enforces; which
/// devices may link, relay and make direct paths (stated); and the relays
/// every member learns.
pub async fn init_namespace_in_pib_with(
    pib: &FilePib,
    namespace: &Name,
    device: &str,
    force: bool,
    root: &NewRootStore,
    policies: &NamespacePolicies,
) -> Result<PersistedNamespace, NamespaceInitError> {
    refuse_self_certifying(namespace)?;
    init_in_pib(pib, namespace, None, device, force, root, policies).await
}

/// [`init_namespace_in_pib`] of the self-certifying namespace of `key`
/// ([`init_self_certifying_in_pib_with`]).
pub async fn init_self_certifying_in_pib(
    pib: &FilePib,
    key: &GenesisKey,
    device: &str,
    root: &NewRootStore,
) -> Result<PersistedNamespace, NamespaceInitError> {
    init_self_certifying_in_pib_with(pib, key, device, root, &NamespacePolicies::default()).await
}

/// [`init_namespace_in_pib_with`] of the self-certifying namespace of
/// `key`, `/user/<0xA1: SHA-256 of its public key>` (`key.namespace()`):
/// `key` is stored as its root in the store `root` and signs version 1, the
/// genesis every adopter checks against the name
/// ([`ndn_security::self_certifying`]) — the root anchor alone, the same
/// bytes whenever this key makes it ([`sign_genesis`]) — then version 2,
/// carrying the CA, schema, policies and relays ([`NamespaceInit::context`]).
/// Both are stored, version 1 to be served beside the newest. A YubiKey
/// store is refused ([`NamespaceInitError::GenesisOnToken`]): it takes no
/// Ed25519 key.
///
/// A key held already ([`GenesisKey::from_seed`]) is looked for on the
/// network first ([`ExistingGenesisKey::probe`], which refuses a key whose
/// genesis answers before anything is written), or explicitly not
/// ([`ExistingGenesisKey::offline`]); [`NamespaceInit::genesis_check`]
/// says which.
///
/// A namespace that exists in the PIB is never made again, not even with
/// force: the same key would sign a second line of versions after its
/// genesis, a fork every holder of the first refuses
/// ([`NamespaceInitError::GenesisExists`]). Its root is replaced by a
/// recovery instead, which keeps the name.
pub async fn init_self_certifying_in_pib_with(
    pib: &FilePib,
    key: &GenesisKey,
    device: &str,
    root: &NewRootStore,
    policies: &NamespacePolicies,
) -> Result<PersistedNamespace, NamespaceInitError> {
    if matches!(root, NewRootStore::YubikeyPiv { .. }) {
        return Err(NamespaceInitError::GenesisOnToken);
    }
    let namespace = key.namespace();
    init_in_pib(pib, &namespace, Some(key), device, false, root, policies).await
}

/// The namespace `namespace` made in `pib`, its root generated in `root` —
/// or, given `genesis`, that Ed25519 key (a self-certifying namespace's).
async fn init_in_pib(
    pib: &FilePib,
    namespace: &Name,
    genesis: Option<&GenesisKey>,
    device: &str,
    force: bool,
    root: &NewRootStore,
    policies: &NamespacePolicies,
) -> Result<PersistedNamespace, NamespaceInitError> {
    validate_namespace(namespace)?;
    let anchor_key = root_key_name(namespace);
    let ca_key = ca_key_name(namespace);
    let device_identity = device_identity(namespace, Role::Admin, device)?;
    let device_key = device_key_name(&device_identity);
    let context_path = context_file_path(pib.root(), namespace);
    let held_root = RootStore::open_for(pib, namespace)?;
    let ca_dir = ca_dir(pib.root(), namespace);
    let existing = if let Some(held) = &held_root {
        Some(format!(
            "root key {} ({} root store)",
            held.key_name(),
            held.kind()
        ))
    } else if pib.has_private_key(&anchor_key) {
        Some(format!("root key {anchor_key}"))
    } else if pib.has_private_key(&ca_key) {
        Some(format!("CA key {ca_key}"))
    } else if pib.has_private_key(&device_key) {
        Some(format!("device key {device_key}"))
    } else if context_path.exists() {
        Some(format!("trust context {}", context_path.display()))
    } else {
        None
    };
    if let Some(what) = existing {
        if genesis.is_some() {
            return Err(NamespaceInitError::GenesisExists {
                namespace: namespace.to_string(),
                pib: pib.root().display().to_string(),
                what,
            });
        }
        if !force {
            return Err(NamespaceInitError::AlreadyInitialized {
                namespace: namespace.to_string(),
                pib: pib.root().display().to_string(),
                what,
            });
        }
        if let Some(held) = &held_root {
            held.destroy(pib)?;
        }
        pib.delete_key(&anchor_key)?;
        pib.delete_key(&ca_key)?;
        pib.delete_key(&device_key)?;
        pib.remove_trust_anchor(&anchor_key)?;
        // The versions of the namespace being replaced are not the new
        // root's: none of them may be served beside its v1.
        remove_stored_context(pib.root(), namespace).map_err(ContextStoreError::from)?;
    }

    // Root: generated in its store (in memory for a sealed one, on the token
    // for a YubiKey), held by an in-process manager for the signing steps
    // below, and recorded once the anchor is signed.
    let seed = genesis.map(|key| &*key.seed);
    let pending = PendingRoot::create(pib, &anchor_key, root, seed).await?;
    let mgr = SecurityManager::new();
    mgr.register_signer(anchor_key.clone(), pending.signer());
    // The CA is certified by the root; the primary device by the CA, as the
    // schema's chain requires of every device. Certificates are cert-v2
    // named: the CA's `<ca key>/NA/<v>` (ndn-cxx's default issuer id), the
    // device's `<device key>/NDNCERT/<v>` like every certificate the CA issues.
    // Both keys come before the version, which says their digests.
    let made: Result<_, NamespaceInitError> = async {
        let ca_cert = certify_new_key(
            pib,
            &mgr,
            &ca_key,
            &anchor_key,
            CA_CERT_VALIDITY_MS,
            ndn_security::cert_name::DEFAULT_ISSUER,
        )
        .await?;
        mgr.register_signer(ca_key.clone(), pib.get_signer(&ca_key)?);
        let device_cert = certify_new_key(
            pib,
            &mgr,
            &device_key,
            &ca_key,
            DEVICE_CERT_VALIDITY_MS,
            ndn_security::cert_name::NDNCERT_ISSUER,
        )
        .await?;
        let init = build_namespace(
            &mgr,
            namespace,
            genesis.map(|key| key.check.clone()),
            Some(namespace.clone().append("CA")),
            &[&ca_cert, &device_cert],
            policies.approval.to_hint(),
            policies.link.clone(),
            policies.relays.clone(),
            policies.enc_key.as_ref().map(|k| &k.key),
        )
        .await?;
        let root_store = pending.commit(pib, namespace, &init.anchor)?;
        Ok((ca_cert, device_cert, init, root_store))
    }
    .await;
    let (ca_cert, device_cert, init, root_store) = match made {
        Ok(made) => made,
        Err(e) => {
            // Without a root these two would only refuse the next try.
            for key in [&ca_key, &device_key] {
                if let Err(e) = pib.delete_key(key) {
                    tracing::warn!(target: "security", %key, error = %e, "a key of the namespace that wasn't made stays here");
                }
            }
            return Err(e);
        }
    };
    pib.add_trust_anchor(&anchor_key, &init.anchor)?;
    let enc_cert = match &policies.enc_key {
        Some(enc) => Some(
            certify_enc_key(&mgr, &enc.key, enc.spki, &ca_key, ENC_CERT_VALIDITY_MS)
                .await
                .map_err(|e| TrustError::KeyStore(e.to_string()))?,
        ),
        None => None,
    };

    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| NamespaceInitError::Io { path, source }
    };
    // Owner-only like the rest of the PIB (`ndn_security::secure_fs`).
    ndn_security::secure_fs::create_private_dir_all(&ca_dir).map_err(io(&ca_dir))?;
    let ca_cert_path = ca_dir.join(CA_CERT_FILE);
    ndn_security::secure_fs::write_private(&ca_cert_path, serialize_cert(&ca_cert))
        .map_err(io(&ca_cert_path))?;
    let anchor_cert_path = ca_dir.join(ANCHOR_CERT_FILE);
    ndn_security::secure_fs::write_private(&anchor_cert_path, serialize_cert(&init.anchor))
        .map_err(io(&anchor_cert_path))?;
    let device_cert_path = ca_dir.join(DEVICE_CERT_FILE);
    ndn_security::secure_fs::write_private(&device_cert_path, serialize_cert(&device_cert))
        .map_err(io(&device_cert_path))?;

    // A self-certifying namespace's genesis first: adopters fetch it by
    // name, and a restart takes the namespace again only from it.
    if let Some(genesis) = &init.genesis {
        persist_context(pib.root(), genesis.context(), genesis.data())?;
    }
    let context_path = persist_context(pib.root(), &init.context, &init.context_data)?;
    Ok(PersistedNamespace {
        init,
        ca_key,
        ca_cert,
        device_identity,
        device_key,
        device_cert,
        context_path,
        ca_cert_path,
        anchor_cert_path,
        device_cert_path,
        root_store,
        enc_cert,
    })
}

/// Generate `key` in the PIB and store a cert for it issued by `issuer`
/// (held by `mgr`, possibly a hardware signer), named
/// `<key>/<issuer_id>/<version>`.
pub(crate) async fn certify_new_key(
    pib: &FilePib,
    mgr: &SecurityManager,
    key: &Name,
    issuer: &Name,
    validity_ms: u64,
    issuer_id: &str,
) -> Result<Certificate, NamespaceInitError> {
    let signer = pib.generate_ed25519(key)?;
    let pk = ndn_security::Signer::public_key(&signer).unwrap_or_default();
    let cert = mgr
        .certify_as(key, pk, issuer, validity_ms, issuer_id, None)
        .await?;
    pib.store_cert(key, &cert)?;
    Ok(cert)
}

/// The certificate of the person encryption key or escrow key `key`
/// (`<ns>/32=enc/KEY/<id>` or `<ns>/32=enc/ESCROW/<id>`) with the X25519
/// SPKI `spki`, issued by the CA key `ca_key` (held by `mgr`) for
/// `validity_ms` ([`ENC_CERT_VALIDITY_MS`]) and named
/// `<key>/NDNCERT/v=<N>`, as its signed Data. Issued on the root device,
/// never over NDNCERT (stage 1d rule 4). The SPKI is kept as given, so the
/// certificate never reads as an Ed25519 key; anything else is refused.
pub async fn certify_enc_key(
    mgr: &SecurityManager,
    key: &Name,
    spki: [u8; ndn_security::X25519_SPKI_LEN],
    ca_key: &Name,
    validity_ms: u64,
) -> Result<Data, CertError> {
    let comps = key.components();
    let namespace = Name::from_components(comps[..comps.len().saturating_sub(3)].iter().cloned());
    if !ndn_security::is_enc_key_name(&namespace, key)
        && !ndn_security::is_escrow_key_name(&namespace, key)
    {
        return Err(CertError::InvalidRequest(format!(
            "{key} is not a person encryption or escrow key name \
             (<ns>/32=enc/KEY/<id> or <ns>/32=enc/ESCROW/<id>): make it with enc_key_name"
        )));
    }
    if !ndn_security::is_x25519_spki(&spki) {
        return Err(CertError::InvalidRequest(format!(
            "the public key given for {key} is not an X25519 SPKI: wrap the raw key with \
             wrap_x25519"
        )));
    }
    let cert = mgr
        .certify_as(
            key,
            bytes::Bytes::copy_from_slice(&spki),
            ca_key,
            validity_ms,
            ndn_security::cert_name::NDNCERT_ISSUER,
            None,
        )
        .await?;
    let wire = cert.data_wire().ok_or_else(|| {
        CertError::InvalidRequest(format!(
            "the certificate of {key} was minted without its signature"
        ))
    })?;
    Data::decode(wire).map_err(|e| CertError::InvalidRequest(format!("certificate of {key}: {e}")))
}

/// Certify a delegated CA key (`<namespace>/CA/KEY/<id>`, e.g. from
/// [`delegated_ca_key_name`]) under the namespace root `root_signer`, bounded
/// to `validity_ms` (at most [`CA_CERT_VALIDITY_MS`]). No private key leaves the
/// promoted device: only its public key crosses to the root for signing.
pub async fn certify_delegated_ca(
    namespace: &Name,
    root_signer: &dyn Signer,
    ca_key_name: &Name,
    ca_public_key: &[u8],
    validity_ms: u64,
) -> Result<Certificate, CertError> {
    let ca_keys_prefix = namespace.clone().append("CA").append("KEY");
    if !(ca_key_name.has_prefix(&ca_keys_prefix) && ca_key_name.len() == ca_keys_prefix.len() + 1) {
        return Err(CertError::InvalidRequest(format!(
            "{ca_key_name} is not a CA key name under {ca_keys_prefix}/<id>"
        )));
    }
    if validity_ms == 0 || validity_ms > CA_CERT_VALIDITY_MS {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA validity must be between 1 ms and {CA_CERT_VALIDITY_MS} ms"
        )));
    }
    if ca_public_key.is_empty() {
        return Err(CertError::InvalidRequest(
            "delegated CA public key is empty".into(),
        ));
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let not_before_ns = now_ms.saturating_mul(1_000_000);
    let not_after_ns = now_ms
        .saturating_add(validity_ms)
        .saturating_mul(1_000_000);
    let name = cert_name(ca_key_name, "NA", now_ms);
    let wire = encode_cert_data(
        &name,
        ca_public_key,
        root_signer,
        not_before_ns,
        not_after_ns,
    )
    .await
    .map_err(|e| CertError::InvalidRequest(format!("signing delegated CA cert: {e}")))?;
    let data = Data::decode(wire)
        .map_err(|e| CertError::InvalidRequest(format!("decoding delegated CA cert: {e}")))?;
    Certificate::decode(&data)
        .map_err(|e| CertError::InvalidRequest(format!("parsing delegated CA cert: {e}")))
}

/// Verify and install a root-issued delegated CA certificate into `pib` so
/// `CaHost` (`PreparedCa`) starts for `<namespace>/CA` on this device.
/// Requires the matching private key to already exist in `pib`, `ca_cert` to be
/// valid now and unrevoked in `held`, and `ca_cert`'s signature to verify under
/// a held root anchor of `held`.
pub async fn install_delegated_ca_in_pib(
    pib: &FilePib,
    namespace: &Name,
    ca_cert: &Certificate,
    held: &SignedTrustContext,
) -> Result<PathBuf, CertError> {
    let ca_identity = namespace.clone().append("CA");
    let ca_keys_prefix = ca_identity.clone().append("KEY");
    let key_name = ca_cert.key_name();
    if !(key_name.has_prefix(&ca_keys_prefix) && key_name.len() == ca_keys_prefix.len() + 1) {
        return Err(CertError::InvalidRequest(format!(
            "{} is not a CA certificate under {ca_keys_prefix}/<id>",
            ca_cert.name
        )));
    }
    if !ca_cert.is_valid_now() {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA certificate {} is expired or not yet valid",
            ca_cert.name
        )));
    }
    if held.is_revoked(&ca_cert.name) || held.is_revoked(&key_name) {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA certificate {} is revoked in held trust context",
            ca_cert.name
        )));
    }
    let signer = pib.get_signer(&key_name).map_err(|e| {
        CertError::InvalidRequest(format!(
            "delegated CA private key {key_name} not found in PIB: {e}"
        ))
    })?;
    let Some(pk) = signer.public_key() else {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA key {key_name} exposes no public key"
        )));
    };
    if !crate::root_store::same_public_key(&pk, &ca_cert.public_key) {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA certificate {} does not match the local private key {key_name}",
            ca_cert.name
        )));
    }
    let issuer = ca_cert.issuer.as_ref().ok_or_else(|| {
        CertError::InvalidRequest(format!(
            "delegated CA certificate {} has no issuer KeyLocator",
            ca_cert.name
        ))
    })?;
    let anchor = held.anchor_for(issuer).ok_or_else(|| {
        CertError::InvalidRequest(format!(
            "delegated CA certificate {} is issued by {issuer}, which is not a held anchor of {namespace}",
            ca_cert.name
        ))
    })?;
    let (Some(region), Some(sig)) = (&ca_cert.signed_region, &ca_cert.sig_value) else {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA certificate {} has no signature",
            ca_cert.name
        )));
    };
    let verdict = ndn_security::verifier::verify_by_sig_type(
        ca_cert.sig_type,
        region,
        sig,
        &anchor.public_key,
    )
    .await;
    if !matches!(verdict, Ok(ndn_security::VerifyOutcome::Valid)) {
        return Err(CertError::InvalidRequest(format!(
            "delegated CA certificate {} failed signature verification under anchor {}",
            ca_cert.name, anchor.name
        )));
    }

    let dir = ca_dir(pib.root(), namespace);
    std::fs::create_dir_all(&dir)
        .map_err(|e| CertError::InvalidRequest(format!("creating CA dir {}: {e}", dir.display())))?;
    let ca_cert_path = dir.join(CA_CERT_FILE);
    let anchor_cert_path = dir.join(ANCHOR_CERT_FILE);
    ndn_security::secure_fs::write_private(&ca_cert_path, serialize_cert(ca_cert))
        .map_err(|e| CertError::InvalidRequest(format!("writing {}: {e}", ca_cert_path.display())))?;
    ndn_security::secure_fs::write_private(&anchor_cert_path, serialize_cert(&anchor))
        .map_err(|e| {
            CertError::InvalidRequest(format!("writing {}: {e}", anchor_cert_path.display()))
        })?;
    let _ = &ca_identity;
    pib.store_cert(&key_name, ca_cert)
        .map_err(|e| CertError::InvalidRequest(format!("storing delegated CA cert in PIB: {e}")))?;
    Ok(ca_cert_path)
}


/// What a name under a namespace's `<ns>/32=enc` is, by its shape alone
/// ([`enc_material`]): the namespace's sealed encryption material a
/// recovery fetches, every node that adopts the namespace keeps and
/// serves, and a stranger's first contact carries (R53). A delivery key
/// (`<ns>/<role>/<device>/32=enc/<id>`) is its device's, never this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncMaterial {
    /// A person or escrow key `<ns>/32=enc/{KEY,ESCROW}/<id>`: what a
    /// CanBePrefix Interest for its newest certificate names.
    Key,
    /// Its certificate `<key>/NDNCERT/v=<N>`.
    Certificate,
    /// `<ns>/32=enc/32=grant/<kid>/32=set`: what a CanBePrefix Interest
    /// for the newest grant set of a key names.
    GrantSets,
    /// A grant set `<ns>/32=enc/32=grant/<kid>/32=set/v=<N>`.
    GrantSet,
    /// A grant `<ns>/32=enc/32=grant/<kid>/<r>` (`<r>` 16 octets).
    Grant,
}

/// The shape of `name` when it is `ns`'s sealed encryption material
/// ([`EncMaterial`]); `None` for anything else, under `<ns>/32=enc` or not.
/// The one name-shape rule ndn-namespace keeps and serves these packets
/// by, and ndn-link's enrollment scope carries them by.
pub fn enc_material(ns: &Name, name: &Name) -> Option<EncMaterial> {
    let enc = ndn_packet::NameComponent::keyword(bytes::Bytes::from_static(b"enc"));
    let keyword =
        |w: &'static [u8]| ndn_packet::NameComponent::keyword(bytes::Bytes::from_static(w));
    if !name.has_prefix(ns) {
        return None;
    }
    let rest = &name.components()[ns.len()..];
    if rest.first() != Some(&enc) {
        return None;
    }
    let rest = &rest[1..];
    if rest.first() == Some(&keyword(b"grant")) {
        // `<kid>` is a person key's id: `<ns>/32=enc/KEY/<kid>` is a key name.
        let kid_ok = |kid: &ndn_packet::NameComponent| {
            let key = ns
                .clone()
                .append_component(enc.clone())
                .append("KEY")
                .append_component(kid.clone());
            ndn_security::is_enc_key_name(ns, &key)
        };
        let set = keyword(b"set");
        return match rest {
            [_, kid, s] if kid_ok(kid) && *s == set => Some(EncMaterial::GrantSets),
            [_, kid, s, v] if kid_ok(kid) && *s == set && v.as_version().is_some() => {
                Some(EncMaterial::GrantSet)
            }
            [_, kid, r]
                if kid_ok(kid)
                    && r.typ == ndn_packet::tlv_type::NAME_COMPONENT
                    && r.value.len() == 16 =>
            {
                Some(EncMaterial::Grant)
            }
            _ => None,
        };
    }
    if rest.len() < 2 {
        return None;
    }
    let key = Name::from_components(name.components()[..ns.len() + 3].iter().cloned());
    if !ndn_security::is_enc_key_name(ns, &key) && !ndn_security::is_escrow_key_name(ns, &key) {
        return None;
    }
    match &rest[2..] {
        [] => Some(EncMaterial::Key),
        [issuer, v]
            if issuer.typ == ndn_packet::tlv_type::NAME_COMPONENT
                && issuer.value.as_ref() == ndn_security::cert_name::NDNCERT_ISSUER.as_bytes()
                && v.as_version().is_some() =>
        {
            Some(EncMaterial::Certificate)
        }
        _ => None,
    }
}

/// How a node enforces validity, given whether it has a reliable clock (N4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidityMode {
    /// Wall-clock present: enforce `ValidityPeriod` against the current time.
    WallClock,
    /// No reliable clock (embedded / freshly-imaged): rely on the keyring's
    /// **monotonic context version** plus **single-use / scoped tokens**
    /// instead of TTL. `ValidityPeriod` is still encoded but is not the sole
    /// offline gate; the `baked` archetype prefers approval + scope over TTL.
    Clockless,
}

impl ValidityMode {
    /// Pick a mode from whether a trusted wall-clock is available.
    pub fn detect(has_wall_clock: bool) -> Self {
        if has_wall_clock {
            ValidityMode::WallClock
        } else {
            ValidityMode::Clockless
        }
    }

    /// Whether validity may rely on TTL/`ValidityPeriod`. In `Clockless` mode
    /// it cannot — the caller must fall back to version + single-use tokens.
    pub fn ttl_enforceable(&self) -> bool {
        matches!(self, ValidityMode::WallClock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn init_namespace_builds_anchored_gated_context() {
        let mgr = SecurityManager::new();
        let init = init_namespace(&mgr, &n("/home/bob")).unwrap();
        assert_eq!(init.anchor_key, n("/home/bob/KEY/root"));
        assert_eq!(init.context.namespace(), &n("/home/bob"));
        assert_eq!(init.context.version(), 1);
        // The generated schema governs alone (no hierarchy floor) and is
        // carried as LVS plus native rules.
        assert!(!init.context.enforces_hierarchy());
        let schemas = init.context.published_schemas();
        assert_eq!(schemas.len(), 2);
        assert_eq!(schemas[0].format, ndn_security::SchemaFormat::Lvs);
        assert_eq!(
            schemas[0].body.as_ref(),
            namespace_schema(&n("/home/bob")).unwrap().lvs_binary
        );
        // The root certifies the CA (judged by the root's certificate name).
        assert!(ndn_security::cert_name::is_cert_name(&init.anchor.name));
        assert!(init.context.authorizes_hop(
            &n("/home/bob/CA/KEY/ca/NA/v=1"),
            &init.anchor_key,
            Some(&init.anchor.name)
        ));
        assert!(
            !init
                .context
                .authorizes(&n("/home/bob/anything"), &init.anchor_key)
        );
        assert_eq!(
            init.context.enrollment_hint(),
            Some(&EnrollmentHint::namespace_default())
        );
        assert!(init.context.is_anchor(&init.anchor_key));
        // The envelope commits to the anchor we just minted, with the context
        // inline as root-signed Data (no unsigned content).
        let TrustEnvelope::Anchor {
            namespace,
            fingerprint,
            version,
            context_data,
            context_content,
        } = &init.envelope
        else {
            panic!("init_namespace must yield an anchor envelope");
        };
        assert_eq!(namespace.as_deref(), Some("/home/bob"));
        assert_eq!(*fingerprint, Some(anchor_fingerprint(&init.anchor)));
        assert_eq!(*version, Some(1));
        assert_eq!(context_data.as_ref(), Some(init.context_data.raw()));
        assert_eq!(*context_content, None);
        assert_eq!(*init.context_data.name, init.context.rdr_name());
        assert_eq!(init.context_data.content(), Some(&init.published_content()));
        // …and it verifies under that very anchor.
        let (_, signer) = crate::onboarding::open_signed_context(&init.context_data).unwrap();
        assert_eq!(signer.name, init.anchor.name);
    }

    /// A namespace the creation path makes refuses the Data of a lapsed key
    /// until it is ended, for every role: its context lists all four.
    #[test]
    fn init_namespace_lists_every_role_in_data_requires_cut() {
        let mgr = SecurityManager::new();
        let init = init_namespace(&mgr, &n("/home/bob")).unwrap();
        let mut every: Vec<String> = Role::ALL.iter().map(|r| r.as_str().to_string()).collect();
        every.sort();
        assert_eq!(init.context.data_requires_cut(), every.as_slice());
        for role in ["admin", "member", "node", "guest"] {
            let key = n(&format!("/home/bob/{role}/dev/KEY/k"));
            assert!(
                init.context.requires_cut_for(&key),
                "a {role} key's lapsed Data is accepted without a cut"
            );
        }
        // …and the signed context says so, not only the in-memory one.
        let opened =
            futures::executor::block_on(SignedTrustContext::open_signed(&init.context_data))
                .unwrap()
                .0;
        assert_eq!(opened.data_requires_cut(), every.as_slice());
    }

    fn root_public_key(pib: &FilePib, ns: &Name) -> bytes::Bytes {
        pib.get_signer(&root_key_name(ns))
            .unwrap()
            .public_key()
            .unwrap()
    }

    /// `init_namespace_in_pib` with the root in the FilePib (`file` store).
    fn init_in_pib(
        pib: &FilePib,
        ns: &Name,
        device: &str,
        force: bool,
    ) -> Result<PersistedNamespace, NamespaceInitError> {
        futures::executor::block_on(init_namespace_in_pib(
            pib,
            ns,
            device,
            force,
            &NewRootStore::File,
        ))
    }

    /// `ndn-fwd init` regression: the root, the CA identity and the signed
    /// context must outlive the process (they used to live in a dropped
    /// in-memory manager), and a re-run must not silently replace the root.
    #[test]
    fn init_namespace_in_pib_persists_root_ca_and_context() {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let ns = n("/home/bob");
        let out = init_in_pib(&pib, &ns, "laptop", false).unwrap();

        // Root key + cert + anchor are in the PIB.
        let root = root_key_name(&ns);
        assert_eq!(root_public_key(&pib, &ns), out.init.anchor.public_key);
        assert_eq!(
            pib.get_cert(&root).unwrap().public_key,
            out.init.anchor.public_key
        );
        assert!(pib.list_anchors().unwrap().contains(&root));

        // CA identity: key in the PIB, cert issued (and signed) by the root.
        assert_eq!(out.ca_key, n("/home/bob/CA/KEY/ca"));
        let ca_pk = pib.get_signer(&out.ca_key).unwrap().public_key().unwrap();
        assert_eq!(out.ca_cert.public_key, ca_pk);
        assert_eq!(out.ca_cert.issuer.as_deref(), Some(&root));
        let ca_wire = std::fs::read(&out.ca_cert_path).unwrap();
        let ca_data = Data::decode(bytes::Bytes::from(ca_wire)).unwrap();
        let outcome = futures::executor::block_on(ndn_security::verifier::verify_by_sig_type(
            ca_data.sig_info().unwrap().sig_type,
            ca_data.signed_region(),
            ca_data.sig_value(),
            &out.init.anchor.public_key,
        ))
        .unwrap();
        assert_eq!(outcome, ndn_security::VerifyOutcome::Valid);
        assert!(out.anchor_cert_path.exists());

        // The signed context is stored, names the CA, and re-loads verified.
        assert_eq!(out.init.context.ca_endpoints(), &[n("/home/bob/CA")]);
        // The anchor link fits one QR code as the renderers draw it
        // (`ndn_trust_envelope::qr`): inline when the context fits, else by
        // reference (namespace, expected fingerprint, version).
        let inline = out.init.envelope.to_uri();
        let shown = out
            .init
            .envelope
            .qr_uri()
            .expect("the anchor link has a QR form");
        assert!(
            ndn_trust_envelope::qr::encode(&shown).is_ok(),
            "{} bytes",
            shown.len()
        );
        if inline.len() <= ndn_trust_envelope::qr::MAX_TEXT_LEN {
            assert_eq!(shown, inline);
        } else {
            let TrustEnvelope::Anchor {
                namespace,
                fingerprint,
                version,
                context_data: None,
                context_content: None,
            } = TrustEnvelope::from_uri(&shown).unwrap()
            else {
                panic!("an inline link too large for a QR is shown by reference");
            };
            assert_eq!(namespace.as_deref(), Some("/home/bob"));
            assert_eq!(fingerprint, Some(anchor_fingerprint(&out.init.anchor)));
            assert_eq!(version, Some(1));
        }
        let keyring = ndn_security::Keyring::new();
        let loaded = crate::context_store::load_persisted_contexts(dir.path(), &keyring).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, out.context_path);
        assert!(loaded[0].1.is_ok());
        assert_eq!(keyring.version_of(&ns), Some(1));
    }

    /// The primary device gets its own admin identity `<ns>/admin/<device>`,
    /// certified by the CA (not the root), loadable by `from_pib`.
    #[test]
    fn init_namespace_in_pib_mints_loadable_admin_device_identity() {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let ns = n("/home/bob");
        let out = init_in_pib(&pib, &ns, "laptop", false).unwrap();
        let root = root_key_name(&ns);

        assert_eq!(out.device_identity, n("/home/bob/admin/laptop"));
        assert_eq!(out.device_key, n("/home/bob/admin/laptop/KEY/device"));
        assert_eq!(out.device_cert.issuer.as_deref(), Some(&out.ca_key));
        assert!(out.device_cert.is_valid_now());
        assert!(out.device_cert.valid_until <= out.ca_cert.valid_until);
        // The persisted signed cert is signed by the CA key.
        let wire = std::fs::read(&out.device_cert_path).unwrap();
        let data = Data::decode(bytes::Bytes::from(wire)).unwrap();
        assert!(
            data.name.has_prefix(&out.device_key) && data.name.len() == out.device_key.len() + 2
        );
        assert_eq!(
            data.name.components()[out.device_key.len()].value.as_ref(),
            b"NDNCERT"
        );
        let outcome = futures::executor::block_on(ndn_security::verifier::verify_by_sig_type(
            data.sig_info().unwrap().sig_type,
            data.signed_region(),
            data.sig_value(),
            &out.ca_cert.public_key,
        ))
        .unwrap();
        assert_eq!(outcome, ndn_security::VerifyOutcome::Valid);

        // A restarted forwarder with `[security] identity = /home/bob/admin/laptop`
        // loads exactly this key, its cert and the root anchor.
        let reopened = FilePib::open(dir.path(), None).unwrap();
        let mgr = SecurityManager::from_pib(&reopened, &out.device_identity).unwrap();
        assert_eq!(
            mgr.identity_key_name(&out.device_identity),
            Some(out.device_key.clone())
        );
        let signer = mgr.get_signer_sync(&out.device_key).unwrap();
        assert_eq!(signer.public_key().unwrap(), out.device_cert.public_key);
        assert!(mgr.trust_anchor(&root).is_some());
        // …and the namespace's own identity still resolves to the root.
        assert_eq!(reopened.default_key(&ns).unwrap(), Some(root));
    }

    #[test]
    fn init_namespace_in_pib_rejects_invalid_device_names_and_namespaces() {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let ns = n("/home/bob");
        for bad in ["", "KEY", "CA", "admin", "guest", "a/b", "-x"] {
            let err = init_in_pib(&pib, &ns, bad, false)
                .err()
                .expect("invalid device name must be refused");
            assert!(
                matches!(
                    err,
                    NamespaceInitError::Role(RoleError::InvalidDevice { .. })
                ),
                "{bad:?}: {err}"
            );
        }
        let err = init_in_pib(&pib, &n("/"), "laptop", false).err().unwrap();
        assert!(matches!(
            err,
            NamespaceInitError::Role(RoleError::InvalidNamespace { .. })
        ));
        assert!(pib.list_keys().unwrap().is_empty(), "nothing written");
    }

    #[test]
    fn init_namespace_in_pib_refuses_to_replace_root_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let ns = n("/home/bob");
        let first = init_in_pib(&pib, &ns, "laptop", false).unwrap();
        let root_before = root_public_key(&pib, &ns);

        let err = init_in_pib(&pib, &ns, "laptop", false)
            .err()
            .expect("re-init must fail");
        assert!(
            matches!(err, NamespaceInitError::AlreadyInitialized { .. }),
            "{err}"
        );
        assert_eq!(root_public_key(&pib, &ns), root_before, "root untouched");

        // With force a fresh root replaces it (and the stored context follows).
        let second = init_in_pib(&pib, &ns, "laptop", true).unwrap();
        assert_ne!(second.device_cert.public_key, first.device_cert.public_key);
        assert_ne!(root_public_key(&pib, &ns), root_before);
        assert_ne!(
            anchor_fingerprint(&second.init.anchor),
            anchor_fingerprint(&first.init.anchor)
        );
        let keyring = ndn_security::Keyring::new();
        let loaded = crate::context_store::load_persisted_contexts(dir.path(), &keyring).unwrap();
        assert_eq!(loaded.len(), 1);
        let ctx = loaded[0].1.as_ref().unwrap();
        let fps: Vec<_> = ctx
            .anchors()
            .iter()
            .map(|r| anchor_fingerprint(r.value()))
            .collect();
        assert_eq!(fps, vec![anchor_fingerprint(&second.init.anchor)]);
    }

    /// Sign `name` with `key` held by `mgr`.
    fn signed(mgr: &SecurityManager, key: &Name, name: &str) -> Data {
        let signer = mgr.get_signer_sync(key).unwrap();
        let wire = ndn_packet::encode::DataBuilder::new(n(name), b"x").sign_sync(
            signer.sig_type(),
            Some(key),
            |r| signer.sign_sync(r).unwrap_or_default(),
        );
        Data::decode(wire).unwrap()
    }

    /// End to end through a validator whose keyring is loaded from the root device's
    /// PIB: the generated schema admits the role layout's signing chains and
    /// refuses what the roles forbid — on every certificate hop, so a device
    /// cannot self-issue a key, least of all an admin one.
    #[tokio::test]
    async fn namespace_context_validates_role_chains_on_every_hop() {
        use ndn_security::{CertCache, TrustSchema, ValidationResult, Validator};

        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let ns = n("/home/bob");
        let out = init_namespace_in_pib(&pib, &ns, "laptop", false, &NewRootStore::File)
            .await
            .unwrap();
        let v = Validator::with_chain(
            TrustSchema::new(),
            Arc::new(CertCache::new()),
            Arc::new(dashmap::DashMap::new()),
            None,
            5,
        );
        crate::context_store::load_persisted_contexts(dir.path(), v.keyring()).unwrap();
        v.cert_cache().insert(out.ca_cert.clone());
        v.cert_cache().insert(out.device_cert.clone());

        let mgr = SecurityManager::new();
        mgr.register_signer(
            out.device_key.clone(),
            pib.get_signer(&out.device_key).unwrap(),
        );
        mgr.register_signer(out.ca_key.clone(), pib.get_signer(&out.ca_key).unwrap());
        // A member enrolled through the CA.
        let member = n("/home/bob/member/phone/KEY/k1");
        mgr.generate_ed25519(member.clone()).unwrap();
        let pk = mgr.get_signer_sync(&member).unwrap().public_key().unwrap();
        let cert = mgr
            .certify_as(&member, pk, &out.ca_key, 3_600_000, "NDNCERT", None)
            .await
            .unwrap();
        assert!(
            ndn_security::cert_name::is_cert_name(&cert.name),
            "{}",
            cert.name
        );
        v.cert_cache().insert(cert);
        // The member self-issues an "admin" key.
        let forged = n("/home/bob/admin/phone/KEY/k1");
        mgr.generate_ed25519(forged.clone()).unwrap();
        let pk = mgr.get_signer_sync(&forged).unwrap().public_key().unwrap();
        let cert = mgr.certify(&forged, pk, &member, 3_600_000).await.unwrap();
        v.cert_cache().insert(cert);

        let valid = |r: &ValidationResult| matches!(r, ValidationResult::Valid(_));
        let approval = "/home/bob/member/tablet/KEY/k1/ndncert-approve/req-1";
        let admin = &out.device_key;
        for (key, name, ok) in [
            (admin, "/home/bob/admin/laptop/status", true),
            (admin, approval, true),
            (&member, "/home/bob/shared/list", true),
            (&member, "/home/bob/member/phone/notes", true),
            (&member, approval, false),
            (&member, "/home/bob/admin/laptop/status", false),
            (&forged, approval, false),
        ] {
            let result = v.validate_chain(&signed(&mgr, key, name)).await;
            assert_eq!(valid(&result), ok, "{name} by {key}: {result:?}");
        }
        // The CA cert itself validates as Data under the context.
        let ca_data = Data::decode(bytes::Bytes::from(serialize_cert(&out.ca_cert))).unwrap();
        assert!(valid(&v.validate_chain(&ca_data).await));
    }

    #[test]
    fn validity_mode_clockless_disables_ttl() {
        assert_eq!(ValidityMode::detect(true), ValidityMode::WallClock);
        assert_eq!(ValidityMode::detect(false), ValidityMode::Clockless);
        assert!(ValidityMode::WallClock.ttl_enforceable());
        assert!(!ValidityMode::Clockless.ttl_enforceable());
    }
}
