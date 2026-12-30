//! Onboarding artefacts: the anchor [`anchor_fingerprint`], the verified
//! adoption of a trust context against the fingerprint an out-of-band link
//! expects ([`adopt_with_tofu`], [`adopt_anchor_link`]), RDR naming and
//! fetching of the published context, and the privacy-preserving link-local
//! [`AnchorAdvert`].
//!
//! A node does not "join a network" — it *adopts* a namespace's anchor-rooted
//! [`SignedTrustContext`]. The one irreducible bit a face cannot give for free is
//! **root authenticity**. An out-of-band `ndn-trust://anchor/…` link
//! (`ndn_trust_envelope::TrustEnvelope::Anchor`, a QR / deep link, *not* an NDN
//! wire packet) carries that bit: the namespace and the **expected
//! fingerprint** of the root anchor (a public hash, not a secret), optionally
//! with the signed context Data inline. Adoption is never automatic — the
//! context Data's signature must verify under an anchor whose fingerprint is
//! the expected one (TOFU), so neither a flooded fake advert nor a tampered
//! context (e.g. a weakened schema riding a genuine anchor) can poison a
//! keyring. See `docs/wiki/src/reference/trust-policies.md` and
//! `docs/wiki/src/reference/context-adoption.md`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name, NameComponent};
use ndn_security::self_certifying::{
    Genesis, GenesisError, SelfCertifyingNameError, self_certifying_digest,
};
use ndn_security::{
    AdoptRefusal, Certificate, Keyring, OpenContextError, SignedTrustContext,
    SignedTrustContextError, Validator,
};
use ndn_tlv::TlvReader;
use ndn_trust_envelope::TrustEnvelope;

use crate::client::CaExchange;
use crate::context_update::{
    ContextStep, Follow, UpdateRefusal, check_recoveries, open_context_update,
};
use crate::error::CertError;

/// The RDR keyword component naming a published context: `/<ns>/32=trust-context`.
/// Canonical definition lives in `ndn-security` (the `SignedTrustContext`
/// owner); re-exported here so there is one source of truth.
pub const TRUST_CONTEXT_KEYWORD: &[u8] = ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
/// The RDR metadata keyword (`32=metadata`).
pub const METADATA_KEYWORD: &[u8] = b"metadata";

/// SHA-256 over an anchor's public key — the fingerprint an anchor link
/// carries. Defined in `ndn-security` so the validator's expected-context
/// admission computes exactly the same value.
pub use ndn_security::anchor_fingerprint;

/// How long a forwarder admits the context it expects while
/// [`adopt_anchor_link`] fetches it: covers the metadata and the context
/// Interest (each bounded by the fetch timeout); the expectation is withdrawn
/// as soon as the adoption returns, so this only bounds a lost one.
pub const CONTEXT_EXPECTATION_TTL: Duration = Duration::from_secs(30);

/// `/<namespace>/32=trust-context`: the prefix a namespace's context is
/// published under — its versioned Data ([`SignedTrustContext::rdr_name`])
/// and its RDR metadata ([`rdr_metadata_name`]) — so one FIB entry serves both.
pub fn rdr_prefix(namespace: &Name) -> Name {
    namespace
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(
            TRUST_CONTEXT_KEYWORD,
        )))
}

/// The prefixes a recovery's first contact with a Hub endpoint routes over
/// its link, for as long as the recovery runs: the whole namespace — its
/// trust contexts (`<ns>/32=trust-context`), its encryption packets
/// (`<ns>/32=enc`: person and escrow certificates, grant sets, grants) and
/// the issuer certificates they validate through (the CA's and the admin
/// devices', under `<ns>`). Hints only: everything fetched over it is
/// validated before it is kept.
pub fn recovery_prefixes(namespace: &Name) -> Vec<Name> {
    vec![namespace.clone()]
}

/// The RDR metadata name: `/<namespace>/32=trust-context/32=metadata`. The
/// versioned context itself is named by [`SignedTrustContext::rdr_name`].
pub fn rdr_metadata_name(namespace: &Name) -> Name {
    rdr_prefix(namespace)
        .append_component(NameComponent::keyword(Bytes::from_static(METADATA_KEYWORD)))
}

/// Why a trust context was not adopted. Every message says what is wrong and,
/// where the user can act, what to do instead.
#[derive(Debug, thiserror::Error)]
pub enum AdoptError {
    #[error("context Data is not a decodable NDN Data packet: {0}")]
    BadData(String),
    #[error("context Data name {0} is not /<namespace>/32=trust-context/v=<version>")]
    BadName(String),
    #[error("context Data carries no Content")]
    MissingContent,
    #[error("malformed trust context: {0}")]
    Malformed(#[from] SignedTrustContextError),
    #[error("context namespace {found} does not match the namespace {expected} from the invite/QR")]
    NamespaceMismatch { expected: String, found: String },
    #[error("context Data carries no KeyLocator naming its signer")]
    MissingKeyLocator,
    #[error("context signer {0} is not one of the context's own anchors")]
    SignerNotAnchor(String),
    #[error(
        "context signer {0} does not have the expected fingerprint from the invite/QR: this is \
         not the namespace the link names (check the code you scanned, and that this node's \
         route for the namespace leads to a node serving that namespace's context)"
    )]
    FingerprintMismatch(String),
    #[error("no anchor of the context has the expected fingerprint from the invite/QR")]
    NoExpectedAnchor,
    #[error("context signature type {0} is not a public-key signature")]
    UnsupportedSignature(u64),
    #[error("context signature does not verify under anchor {0}")]
    BadSignature(String),
    #[error(
        "context signer {0} is outside its certificate's ValidityPeriod now (expired, or not \
         yet valid: check this device's clock); ask the namespace's owner for a current version"
    )]
    SignerNotValid(String),
    #[error("refused: context version {offered} is older than the held version {held}")]
    Rollback { offered: u64, held: u64 },
    #[error(
        "refused: this context is version {0}, the version held, but its content differs from \
         the held one (a fork); only a newer version replaces it"
    )]
    Fork(u64),
    #[error(
        "refused: {namespace} is already trusted (version {held} held), and this context, \
         version {offered}, does not follow from it ({refusal}). A link never replaces the \
         anchors of a namespace this node trusts: if this is {namespace}'s newer version, \
         refresh {namespace} — a refresh follows each version its owner signs with a held \
         anchor, a recovery's included (an owner who lost its root recovers the namespace with \
         its recovery key). Whoever holds another root of {namespace} cannot take it over"
    )]
    NotContinuous {
        namespace: String,
        held: u64,
        offered: u64,
        #[source]
        refusal: Box<UpdateRefusal>,
    },
    #[error(
        "refused: {namespace} is already trusted (version {held} held), and an unsigned \
         context (version {offered}) cannot show it follows from it; refresh {namespace} for \
         its owner's newer version"
    )]
    UnsignedOverHeld {
        namespace: String,
        held: u64,
        offered: u64,
    },
    #[error(
        "refused: the fetched context is version {offered}, older than version {required} \
         named by the invite/QR (an outdated or replayed context); retry once the namespace \
         serves version {required} or newer, or use an anchor link with the context inline"
    )]
    Downgrade { offered: u64, required: u64 },
    #[error("expected an anchor link, got a {0} link")]
    NotAnchor(&'static str),
    #[error("not a readable trust link: {0}")]
    BadLink(String),
    #[error(
        "the anchor link carries no {0}; ask the namespace's owner for a new invite/QR (the \
         root device shows its anchor link)"
    )]
    LinkMissing(&'static str),
    #[error("anchor link carries an invalid namespace {0:?}")]
    BadNamespace(String),
    #[error(
        "the anchor link carries only a fingerprint, so the context has to be fetched over \
         NDN: that needs the running forwarder with a link and a route toward a node serving \
         the context (start it and retry), or use an anchor link with the context inline"
    )]
    InlineContextRequired,
    #[error(
        "anchor link carries an unsigned legacy context; its integrity cannot be \
         verified, so it is not adopted (re-issue the link with a signed context)"
    )]
    UnsignedLegacyContext,
    #[error(
        "could not fetch the trust context of {namespace}: {source}. Check that this node \
         has a route for {namespace} toward a node that holds the namespace's context, or use \
         an anchor link with the context inline"
    )]
    Fetch {
        namespace: String,
        #[source]
        source: FetchContextError,
    },
    #[error(
        "the reply for {namespace} carried a trust context that this node refused \
         ({reason}): it is not the namespace the link names. This node's route for {namespace} \
         leads to another namespace's node or to an impersonator — check the route and that \
         you scanned the right code"
    )]
    WrongContext { namespace: String, reason: String },
    /// A self-certifying namespace whose genesis is refused.
    #[error(transparent)]
    Genesis(#[from] GenesisError),
    /// A self-certifying component where none may be.
    #[error(transparent)]
    SelfCertifyingName(#[from] SelfCertifyingNameError),
    #[error(
        "{namespace} is self-certifying and not trusted here yet, and this is its version \
         {version}: it is trusted only from its version 1 (its genesis, signed by the key the \
         name hashes) and the versions after it. Adopt it by name over NDN (any anchor link \
         naming {namespace}, on a node with a route toward its devices)"
    )]
    GenesisRequired { namespace: String, version: u64 },
    #[error(
        "refused: the link's version 1 of {namespace} differs from the version 1 its network \
         serves. Both are signed by the key the name hashes, so that key signed two versions 1: \
         evidence of a fork (the key stolen, or misused). Nothing of {namespace} was adopted. \
         Do not use this link or code; ask {namespace}'s owner, by another channel than the one \
         that brought it, which line is theirs"
    )]
    GenesisFork { namespace: String },
    #[error(
        "{namespace} is self-certifying and not trusted here yet, so it is adopted by name — \
         its version 1 and newest version fetched over NDN — and that failed: {source}. A \
         version 1 a link or an introduction carries is never taken alone by a node with a \
         network (whoever stole the key the name hashes could sign another one). Retry once \
         {namespace}'s devices are reachable: this node needs a route for {namespace} toward a \
         node serving its context"
    )]
    GenesisUnreachable {
        namespace: String,
        /// Boxed: beside [`Self::Fetch`], it would grow every `AdoptError`.
        #[source]
        source: Box<FetchContextError>,
    },
    #[error(
        "{namespace} answered — its version 1 and a newest version v{offered} — and then v{offered} \
         could not be fetched: {source}. Something serves {namespace} and named a newer version \
         than it delivered (it is stalling, or withholding it); nothing was adopted. Retry once \
         it serves v{offered}, or through another of the namespace's devices"
    )]
    NewestUnreachable {
        namespace: String,
        /// The newest version the namespace's pointer named.
        offered: u64,
        /// Boxed: beside [`Self::Fetch`], it would grow every `AdoptError`.
        #[source]
        source: Box<FetchContextError>,
    },
    #[error(
        "the genesis of {namespace} checks against the name, but its newest version \
         v{version} does not follow from it ({refusal}); nothing was adopted"
    )]
    NotReached {
        namespace: String,
        version: u64,
        #[source]
        refusal: Box<UpdateRefusal>,
    },
    #[error(
        "the introduction carries a lineage of {namespace} of {versions} versions and {octets} \
         octets: at most {max_versions} versions and {max_octets} octets are read. Nothing was \
         adopted; the person's device must present a shorter lineage (its namespace's versions \
         since its genesis), or be adopted by name over NDN",
        max_versions = ndn_security::self_certifying::LINEAGE_VERSIONS_MAX,
        max_octets = ndn_security::self_certifying::LINEAGE_OCTETS_MAX
    )]
    LineageTooLong {
        namespace: String,
        versions: usize,
        octets: usize,
    },
    #[error(
        "the introduction presents {namespace} at version {presented}, and the lineage it \
         carries does not reach it from the namespace's genesis ({why}); nothing was adopted. \
         The person's device must present its namespace's versions from version 1, each in \
         turn"
    )]
    LineageGap {
        namespace: String,
        presented: u64,
        why: String,
    },
    #[error(
        "refused: version {version} of {namespace} that its network serves differs from the \
         one this node took offline from an introduction, and both follow validly from the \
         same version {before}: two lines of {namespace} exist (a fork; a key that was an \
         anchor of version {before} signed both). Ask {namespace}'s owner, by another channel \
         than the one that brought it, which line is theirs",
        before = .version - 1
    )]
    LineageFork { namespace: String, version: u64 },
    #[error(
        "version {version} of {namespace}, taken offline from an introduction, is not \
         confirmed by name now ({why}): no evidence either way; it is checked again at the \
         next refresh"
    )]
    Unconfirmed {
        namespace: String,
        version: u64,
        why: String,
    },
    #[error(
        "{namespace} would be adopted offline from an introduction's lineage, and its offline \
         mark could not be kept ({error}): nothing was adopted. Fix this device's storage, \
         then ask again"
    )]
    MarkNotStored { namespace: String, error: String },
}

impl From<OpenContextError> for AdoptError {
    fn from(e: OpenContextError) -> Self {
        match e {
            OpenContextError::BadName(n) => Self::BadName(n),
            OpenContextError::MissingContent => Self::MissingContent,
            OpenContextError::Malformed(e) => Self::Malformed(e),
            OpenContextError::MissingKeyLocator => Self::MissingKeyLocator,
            OpenContextError::SignerNotAnchor(s) => Self::SignerNotAnchor(s),
            OpenContextError::UnsupportedSignature(t) => Self::UnsupportedSignature(t),
            OpenContextError::BadSignature(a) => Self::BadSignature(a),
            OpenContextError::SignerNotValid(a) => Self::SignerNotValid(a),
        }
    }
}

/// Decode and authenticate a signed trust-context Data (see
/// [`SignedTrustContext::open_signed`]): named at its own RDR name and signed
/// by one of its own anchors. Returns the context and the anchor that signed
/// it. Whether that anchor is trusted is the caller's decision —
/// [`adopt_with_tofu`] compares it with the expected fingerprint.
pub fn open_signed_context(data: &Data) -> Result<(SignedTrustContext, Certificate), AdoptError> {
    // The verifiers never suspend; drive the future inline.
    Ok(futures::executor::block_on(
        SignedTrustContext::open_signed(data),
    )?)
}

/// [`SignedTrustContext::open_received`] plus the out-of-band checks: the
/// context roots `namespace`, its signing anchor is valid now and has
/// `expected_fingerprint`. Adopts nothing. A self-certifying namespace has
/// no expected fingerprint: its name is checked against its genesis on
/// adoption ([`adopt_checked`]).
async fn authenticate(
    context_data: &Data,
    namespace: &Name,
    expected_fingerprint: &[u8; 32],
) -> Result<SignedTrustContext, AdoptError> {
    let (ctx, signer) = SignedTrustContext::open_received(context_data).await?;
    if ctx.namespace() != namespace {
        return Err(AdoptError::NamespaceMismatch {
            expected: namespace.to_string(),
            found: ctx.namespace().to_string(),
        });
    }
    if self_certifying_digest(namespace)?.is_none()
        && &anchor_fingerprint(&signer) != expected_fingerprint
    {
        return Err(AdoptError::FingerprintMismatch(signer.name.to_string()));
    }
    Ok(ctx)
}

/// Adopt the signed context `context_data` into `keyring` **only** if it
/// roots `namespace`, its signature verifies, and the anchor that signed it
/// has the out-of-band `expected_fingerprint` (TOFU). This is the sanctioned
/// path from "received a context" to "trust a context": a context whose
/// signing anchor was not authenticated out-of-band (QR/NFC/pre-baked), or
/// whose content was altered after signing, never enters the keyring.
///
/// No network is bound here: a version 1 of a self-certifying namespace not
/// held is checked as its genesis against the name alone and adopted
/// ([`LinkAdoption::OFFLINE_GENESIS_NOTE`] says what that leaves
/// unchecked). A caller with a network adopts such a namespace by name
/// instead ([`adopt_anchor_link`], [`crate::adopt_by_name`]), which compares
/// a version 1 it was handed with the fetched one.
pub fn adopt_with_tofu(
    keyring: &Keyring,
    context_data: &Data,
    namespace: &Name,
    expected_fingerprint: &[u8; 32],
) -> Result<Arc<SignedTrustContext>, AdoptError> {
    // The verifiers never suspend; drive the future inline.
    let ctx =
        futures::executor::block_on(authenticate(context_data, namespace, expected_fingerprint))?;
    futures::executor::block_on(adopt_checked(keyring, Arc::new(ctx), Some(context_data)))
}

/// What an `ndn-trust://anchor` link asks a device to adopt.
#[derive(Debug)]
pub struct AnchorLink {
    /// The namespace the anchor roots.
    pub namespace: Name,
    /// SHA-256 of the namespace root's public key ([`anchor_fingerprint`]).
    /// Not used for a self-certifying namespace, whose name is the
    /// fingerprint of its genesis root ([`adopt_anchor_link`]).
    pub expected_fingerprint: [u8; 32],
    /// The context version the link names: a fetched context older than this
    /// is refused ([`AdoptError::Downgrade`]).
    pub min_version: Option<u64>,
    /// The signed context Data, when the link carries it inline.
    pub context_data: Option<Data>,
}

impl AnchorLink {
    /// The link to the self-certifying namespace `namespace` by its name
    /// alone: its context is fetched and its genesis checked against it.
    pub fn by_name(namespace: &Name) -> Result<Self, AdoptError> {
        let digest =
            self_certifying_digest(namespace)?.ok_or_else(|| GenesisError::NotSelfCertifying {
                namespace: namespace.to_string(),
            })?;
        Ok(Self {
            namespace: namespace.clone(),
            expected_fingerprint: digest,
            min_version: None,
            context_data: None,
        })
    }

    /// Whether the link names a self-certifying namespace.
    pub fn is_self_certifying(&self) -> bool {
        matches!(self_certifying_digest(&self.namespace), Ok(Some(_)))
    }

    /// Whether [`adopt_anchor_link`] of this link into `keyring` fetches
    /// over the network: when the context is not inline, and for a
    /// self-certifying namespace `keyring` does not hold, whatever the link
    /// carries — such a namespace is adopted by name
    /// ([`crate::adopt_by_name`]): version 1 fetched and checked as its
    /// genesis, the newest reached from it; an inline version 1 is only
    /// compared with the fetched one (a different one is a fork). A host
    /// binding the adoption to a network (an engine) gives it one whenever
    /// this holds. Only with no network bound is an inline version 1 taken
    /// alone ([`adopt_anchor_envelope`]).
    pub fn fetches(&self, keyring: &Keyring) -> bool {
        self.context_data.is_none() || self.genesis_not_held(keyring)
    }

    /// A self-certifying namespace `keyring` does not hold: taken only from
    /// its genesis.
    fn genesis_not_held(&self, keyring: &Keyring) -> bool {
        self.is_self_certifying() && keyring.held(&self.namespace).is_none()
    }

    /// The version 1 the link carries inline, if it does.
    fn inline_genesis(&self) -> Option<&Data> {
        self.context_data
            .as_ref()
            .filter(|d| crate::context_update::version_of(d) == Some(1))
    }

    /// Read an anchor envelope: it must name a namespace and an expected
    /// fingerprint — none for a self-certifying namespace, whose name is the
    /// fingerprint of its genesis root — and an inline context must be the
    /// signed Data form.
    pub fn from_envelope(envelope: &TrustEnvelope) -> Result<Self, AdoptError> {
        let TrustEnvelope::Anchor {
            namespace,
            fingerprint,
            version,
            context_data,
            context_content,
        } = envelope
        else {
            return Err(AdoptError::NotAnchor(envelope.kind().as_str()));
        };
        let namespace = namespace
            .as_deref()
            .ok_or(AdoptError::LinkMissing("namespace"))?;
        let namespace: Name = namespace
            .parse()
            .ok()
            .filter(|name: &Name| !name.is_host_scoped())
            .ok_or_else(|| AdoptError::BadNamespace(namespace.to_string()))?;
        let self_certifying = self_certifying_digest(&namespace)?;
        let expected_fingerprint = match (self_certifying, fingerprint) {
            (Some(digest), _) => digest,
            (None, Some(fingerprint)) => *fingerprint,
            (None, None) => return Err(AdoptError::LinkMissing("expected fingerprint")),
        };
        let context_data = match (context_data, context_content) {
            (Some(wire), _) => {
                Some(Data::decode(wire.clone()).map_err(|e| AdoptError::BadData(e.to_string()))?)
            }
            (None, Some(_)) => return Err(AdoptError::UnsignedLegacyContext),
            (None, None) => None,
        };
        Ok(Self {
            namespace,
            expected_fingerprint,
            min_version: *version,
            context_data,
        })
    }

    /// Parse an `ndn-trust://anchor/…` URI (or its https mirror).
    pub fn from_uri(uri: &str) -> Result<Self, AdoptError> {
        let envelope =
            TrustEnvelope::from_uri(uri.trim()).map_err(|e| AdoptError::BadLink(e.to_string()))?;
        Self::from_envelope(&envelope)
    }

    /// Authenticate `data` as this link's context (namespace, expected
    /// fingerprint, version not below the link's) without adopting it.
    async fn authenticate(&self, data: &Data) -> Result<SignedTrustContext, AdoptError> {
        let ctx = authenticate(data, &self.namespace, &self.expected_fingerprint).await?;
        self.check_version(&ctx)?;
        Ok(ctx)
    }

    fn check_version(&self, ctx: &SignedTrustContext) -> Result<(), AdoptError> {
        match self.min_version {
            Some(required) if ctx.version() < required => Err(AdoptError::Downgrade {
                offered: ctx.version(),
                required,
            }),
            _ => Ok(()),
        }
    }
}

/// The offline adoption of a scanned anchor envelope, with no network
/// bound: the envelope must name a namespace and expected fingerprint and
/// carry the signed context inline, which is checked against it as
/// [`adopt_with_tofu`] checks. Fingerprint-only envelopes
/// ([`AdoptError::InlineContextRequired`]) need a fetch over NDN:
/// [`adopt_anchor_link`]. Unsigned legacy content
/// ([`AdoptError::UnsignedLegacyContext`]) is refused.
///
/// A self-certifying namespace not held is taken from an inline version 1
/// checked as its genesis against the name alone
/// ([`LinkAdoption::offline_genesis`]): nothing shows it is the version 1
/// its owner's devices serve. A node with a network adopts the link with
/// [`adopt_anchor_link`] instead, which fetches version 1 and refuses an
/// inline one that differs as a fork.
///
/// Returns the adoption: the context and its signed Data (for persistence).
pub fn adopt_anchor_envelope(
    keyring: &Keyring,
    envelope: &TrustEnvelope,
) -> Result<LinkAdoption, AdoptError> {
    let link = AnchorLink::from_envelope(envelope)?;
    let data = link.context_data.ok_or(AdoptError::InlineContextRequired)?;
    let link = AnchorLink {
        context_data: None,
        ..link
    };
    // The verifiers never suspend; drive the future inline.
    let ctx = futures::executor::block_on(link.authenticate(&data))?;
    let (context, offline_genesis) = futures::executor::block_on(adopt_checked_as(
        keyring,
        Arc::new(ctx),
        Some(&data),
        InlineGenesis::Taken,
    ))?;
    Ok(LinkAdoption {
        context,
        data,
        fetched: false,
        earlier: Vec::new(),
        offline_genesis,
    })
}

/// A context adopted from an anchor link.
#[derive(Debug)]
pub struct LinkAdoption {
    pub context: Arc<SignedTrustContext>,
    /// The signed Data exactly as received (what to persist and publish).
    pub data: Data,
    /// Whether it was fetched over NDN (else it came inline).
    pub fetched: bool,
    /// The versions before `context` it was reached through, oldest first,
    /// to keep and serve with it: for a self-certifying namespace not held
    /// before, its genesis and the versions walked from it (a restart takes
    /// the namespace again only from its genesis); for one held and adopted
    /// by name again, the versions walked from the held one; empty
    /// otherwise.
    pub earlier: Vec<ContextStep>,
    /// A self-certifying namespace not held before, taken from the link's
    /// own version 1 without checking the network (no network was bound,
    /// [`adopt_anchor_envelope`]): checked against the name only, so if
    /// whoever holds the key the name hashes signed another version 1
    /// (that key stolen), this may be the other line. Say so to the user.
    pub offline_genesis: bool,
}

impl LinkAdoption {
    /// What to tell the user of an [`Self::offline_genesis`] adoption.
    pub const OFFLINE_GENESIS_NOTE: &'static str = "adopted from the link's own version 1 \
        without checking the network: it checks against the name, but nothing shows it is the \
        version 1 the owner's devices serve (a stolen genesis key can sign another). Adopt \
        this namespace's links on a node with a network, which fetches version 1 and refuses a \
        different one as a fork; check with the owner if in doubt";
}

/// Adopt the namespace an anchor link names into `keyring`, `exchange`
/// being this node's network.
///
/// - Context inline: verify it against the link (namespace, expected
///   fingerprint, version) and adopt; nothing fetched.
/// - Fingerprint only: fetch the context by name through `exchange`
///   ([`fetch_context`]), then verify and adopt it the same way. When the
///   Interests go through a validating forwarder, pass its `forwarder`
///   validator: an expectation for this namespace and fingerprint is
///   registered for the fetch, so that forwarder admits the not-yet-trusted
///   context Data (and drops a forged one) instead of dropping it for lack of
///   an anchor. If the forwarder admitted exactly the Data that arrived, its
///   verified result is reused instead of verifying again.
/// - A self-certifying namespace (`/user/<0xA1: …>`) not held, whatever the
///   link carries: the name is the expected fingerprint of its genesis
///   root, so the link needs no other. It is adopted by name
///   ([`crate::adopt_by_name`]): version 1 fetched and checked against the
///   name, then the newest reached from it by the continuity rule. A
///   version 1 the link carries inline is checked as a genesis and compared
///   with the fetched one: a different one is refused as a fork
///   ([`AdoptError::GenesisFork`]); it is never taken alone here (offline:
///   [`adopt_anchor_envelope`]). A later version inline is not used.
///
/// A fetched version older than the link's `version` is refused
/// ([`AdoptError::Downgrade`]), closing the first-contact downgrade an on-path
/// forger could otherwise attempt by pointing at an old genuine context. A
/// namespace already held changes only by the continuity rule
/// ([`crate::context_update::open_context_update`], then
/// [`Keyring::adopt_update_from`]): a link never replaces its anchors.
/// Persistence is the caller's (the Data is returned verbatim).
pub async fn adopt_anchor_link<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    link: &AnchorLink,
) -> Result<LinkAdoption, AdoptError>
where
    E: CaExchange + Send + ?Sized,
{
    if link.is_self_certifying() && link.fetches(keyring) {
        return crate::context_update::adopt_by_name_checking(
            keyring,
            forwarder,
            exchange,
            &link.namespace,
            link.min_version,
            link.inline_genesis(),
        )
        .await;
    }
    if let Some(data) = &link.context_data {
        let ctx = link.authenticate(data).await?;
        // A self-certifying namespace is held here (else adopted by name
        // above): one forgotten meanwhile is not taken from this version.
        let (context, _) =
            adopt_checked_as(keyring, Arc::new(ctx), Some(data), InlineGenesis::Refused).await?;
        return Ok(LinkAdoption {
            context,
            data: Data::decode(data.raw().clone())
                .map_err(|e| AdoptError::BadData(e.to_string()))?,
            fetched: false,
            earlier: Vec::new(),
            offline_genesis: false,
        });
    }
    adopt_fetched(keyring, forwarder, exchange, link).await
}

/// Adopt the namespace an introduction presents (invite.md §9.3 step 2, §8.2
/// step 5): `link` is the inline anchor link of the context its credentials
/// carry, `lineage` the versions before it the introduction carried
/// (`LINEAGE`, oldest first). Only an introduction whose secret was proved
/// reaches this; a link from a QR code or a URI never carries a lineage, and
/// is adopted by [`adopt_anchor_link`].
///
/// - A namespace held, or not self-certifying: the presented context alone,
///   as an inline link is adopted (a held one moves on only by continuity,
///   never back); the lineage is not read.
/// - A self-certifying namespace not held: its version 1 is the lineage's
///   first (or the presented context, at version 1), checked as the genesis
///   the name hashes ([`Genesis::open_received`]); each version carried
///   after it, strictly newer, must follow from the one carried before it by
///   the continuity rule ([`open_context_update`]), and the presented
///   context from the last; versions between may be absent (the presenter
///   carries its [`shortest_lineage`]). Adopted with no
///   network, and never without its mark: `mark` is called with the
///   [`crate::OfflineMark`] of every version taken (their digests) right
///   before the keyring takes the namespace, and must return only once that
///   mark is durable; when it cannot, nothing is adopted
///   ([`AdoptError::MarkNotStored`]). [`LinkAdoption::offline_genesis`]
///   says the adoption is offline; a fetch by name later confirms every
///   version taken ([`crate::confirm_lineage`]) or finds a fork. When
///   another adoption took the namespace meanwhile, this one moves it on by
///   continuity alone (`offline_genesis` false), and the mark it kept guards
///   nothing: the caller removes it. At most
///   [`LINEAGE_VERSIONS_MAX`](ndn_security::self_certifying::LINEAGE_VERSIONS_MAX)
///   versions and
///   [`LINEAGE_OCTETS_MAX`](ndn_security::self_certifying::LINEAGE_OCTETS_MAX)
///   octets are read ([`AdoptError::LineageTooLong`]); a lineage that does not
///   reach the presented context is [`AdoptError::LineageGap`] or
///   [`AdoptError::NotReached`], and adopts nothing.
pub async fn adopt_introduced(
    keyring: &Keyring,
    link: &AnchorLink,
    lineage: &[Data],
    mark: impl FnOnce(&crate::OfflineMark) -> Result<(), String>,
) -> Result<LinkAdoption, AdoptError> {
    let data = link
        .context_data
        .as_ref()
        .ok_or(AdoptError::InlineContextRequired)?;
    let presented = link.authenticate(data).await?;
    let copy =
        |d: &Data| Data::decode(d.raw().clone()).map_err(|e| AdoptError::BadData(e.to_string()));
    if !link.genesis_not_held(keyring) {
        let (context, _) = adopt_checked_as(
            keyring,
            Arc::new(presented),
            Some(data),
            InlineGenesis::Refused,
        )
        .await?;
        return Ok(LinkAdoption {
            context,
            data: copy(data)?,
            fetched: false,
            earlier: Vec::new(),
            offline_genesis: false,
        });
    }

    let (genesis, steps, newest) = walk_lineage(&link.namespace, &presented, data, lineage).await?;
    let taken = crate::OfflineMark::taking(
        &link.namespace,
        steps
            .iter()
            .map(|s| &s.data)
            .chain(std::iter::once(&newest.data)),
    );
    mark(&taken).map_err(|error| AdoptError::MarkNotStored {
        namespace: link.namespace.to_string(),
        error,
    })?;
    let offline_genesis = match keyring.adopt_genesis(&genesis, Arc::clone(&newest.context)) {
        Ok(()) => true,
        Err(refusal) => {
            // Taken meanwhile by another adoption: this one moves it on only
            // by continuity from what is held.
            refused(refusal, newest.context.version())?;
            adopt_checked(keyring, Arc::clone(&newest.context), Some(&newest.data)).await?;
            false
        }
    };
    Ok(LinkAdoption {
        context: newest.context,
        data: newest.data,
        fetched: false,
        earlier: if offline_genesis { steps } else { Vec::new() },
        offline_genesis,
    })
}

/// Whether `lineage` reaches the context `link` carries inline, checked
/// offline as [`adopt_introduced`] checks it, adopting nothing: `Ok` when it
/// reaches, and when it is not read (a namespace `keyring` holds, or one not
/// self-certifying). Its errors are [`adopt_introduced`]'s for the lineage:
/// [`AdoptError::LineageTooLong`], [`AdoptError::LineageGap`],
/// [`AdoptError::NotReached`], or a version 1 that is not the name's genesis.
/// An introduction judges the presenter by it before its host adopts, so a
/// lineage that does not reach is the presenter's conflict, told to it, not a
/// refusal of the host's.
pub async fn lineage_reaches(
    keyring: &Keyring,
    link: &AnchorLink,
    lineage: &[Data],
) -> Result<(), AdoptError> {
    if !link.genesis_not_held(keyring) {
        return Ok(());
    }
    let data = link
        .context_data
        .as_ref()
        .ok_or(AdoptError::InlineContextRequired)?;
    let presented = link.authenticate(data).await?;
    walk_lineage(&link.namespace, &presented, data, lineage).await?;
    Ok(())
}

/// The shortest lineage of a self-certifying namespace (invite.md §12
/// `anchor`, trust-context.md §1): from `versions`, the versions held
/// oldest first ending with the one presented, version 1 and each version
/// whose successor is signed by a key that is not an anchor of the version
/// kept before it; and each version that lists a new recovery kit, with the
/// one right before it, for a kit counts only where nothing is missing
/// between the two ([`Kits`](ndn_security::Kits)). Every kept version follows the one kept
/// before it by the continuity rule (§5.2), and the presented version follows
/// the last one kept, so the result reaches it ([`adopt_introduced`]). A
/// person whose versions are all signed by the genesis root gets version 1
/// and what tells of the kits. What tells of a kit is left out where the
/// result would be over [`LINEAGE_VERSIONS_MAX`](ndn_security::self_certifying::LINEAGE_VERSIONS_MAX) or
/// [`LINEAGE_OCTETS_MAX`](ndn_security::self_certifying::LINEAGE_OCTETS_MAX), of the first kit last: the
/// later ones count by it. Empty when only version 1 is held (it is presented
/// with no lineage). A version that does not open as a signed context counts
/// as signed by no anchor, so the version before it is kept.
pub fn shortest_lineage(versions: &[Data]) -> Vec<Data> {
    use ndn_security::self_certifying::{LINEAGE_OCTETS_MAX, LINEAGE_VERSIONS_MAX};
    lineage_within(versions, LINEAGE_VERSIONS_MAX, LINEAGE_OCTETS_MAX)
}

/// [`shortest_lineage`], with what tells of the kits only as far as it stays
/// within `most` versions of `octets` together.
pub(crate) fn lineage_within(versions: &[Data], most: usize, octets: usize) -> Vec<Data> {
    if versions.len() < 2 {
        return Vec::new();
    }
    let opened: Vec<_> = versions
        .iter()
        .map(|d| open_signed_context(d).ok())
        .collect();
    let signed_by = |kept: usize, x: usize| match (&opened[kept], &opened[x]) {
        (Some((held, _)), Some((_, signer))) => held
            .anchors()
            .iter()
            .any(|a| a.value().public_key == signer.public_key),
        _ => false,
    };
    let newest = versions.len() - 1;
    // What must be kept beside `with`.
    let line = |with: &BTreeSet<usize>| {
        let mut kept = vec![0];
        let mut last = 0;
        for x in 1..=newest {
            if last != x - 1 && !signed_by(last, x) {
                last = x - 1;
                kept.push(last);
            }
            if x < newest && with.contains(&x) {
                last = x;
                kept.push(last);
            }
        }
        kept
    };
    let fits = |kept: &[usize]| {
        kept.len() <= most && kept.iter().map(|i| versions[*i].raw().len()).sum::<usize>() <= octets
    };
    let adds_kit = |x: &usize| match (&opened[x - 1], &opened[*x]) {
        (Some((before, _)), Some((version, _))) => before.adds_kit(version),
        _ => false,
    };
    let mut with = BTreeSet::new();
    let mut kept = line(&with);
    for x in (1..=newest).filter(adds_kit) {
        let more = &with | &BTreeSet::from([x - 1, x]);
        let longer = line(&more);
        // Not a later one instead: without the first, nothing would say that there was a kit before
        // it, and one that only the root signed for would count.
        if !fits(&longer) {
            break;
        }
        (with, kept) = (more, longer);
    }
    let copy = |i: usize| Data::decode(versions[i].raw().clone());
    let copies = kept.into_iter().map(copy);
    copies
        .map(|d| d.expect("a Data decodes from its own wire"))
        .collect()
}

/// The walk of [`adopt_introduced`]: version 1 checked as `namespace`'s
/// genesis, then each version carried, strictly newer than the one carried
/// before it, by continuity from that one, up to `presented` (whose signed
/// Data is `data`); versions between may be absent ([`shortest_lineage`]).
/// The genesis, the versions before the presented one, and the presented
/// one.
async fn walk_lineage(
    namespace: &Name,
    presented: &SignedTrustContext,
    data: &Data,
    lineage: &[Data],
) -> Result<(Genesis, Vec<ContextStep>, ContextStep), AdoptError> {
    let copy =
        |d: &Data| Data::decode(d.raw().clone()).map_err(|e| AdoptError::BadData(e.to_string()));
    let octets: usize = lineage.iter().map(|d| d.raw().len()).sum();
    if lineage.len() > ndn_security::self_certifying::LINEAGE_VERSIONS_MAX
        || octets > ndn_security::self_certifying::LINEAGE_OCTETS_MAX
    {
        return Err(AdoptError::LineageTooLong {
            namespace: namespace.to_string(),
            versions: lineage.len(),
            octets,
        });
    }
    let gap = |why: String| AdoptError::LineageGap {
        namespace: namespace.to_string(),
        presented: presented.version(),
        why,
    };
    let (first, rest) = match lineage.split_first() {
        Some((first, rest)) => (first, rest),
        None if presented.version() == 1 => (data, &[][..]),
        None => return Err(gap("it carries no version 1".into())),
    };
    if crate::context_update::version_of(first) != Some(1) {
        return Err(gap(format!(
            "its first version is not version 1: {}",
            first.name
        )));
    }
    let genesis = Genesis::open_received(first).await?;
    if genesis.namespace() != namespace {
        return Err(AdoptError::NamespaceMismatch {
            expected: namespace.to_string(),
            found: genesis.namespace().to_string(),
        });
    }
    let mut steps = vec![ContextStep {
        context: Arc::clone(genesis.context()),
        data: copy(first)?,
        signer: genesis.root().clone(),
    }];
    let after = rest
        .iter()
        .chain(std::iter::once(data).filter(|_| !lineage.is_empty()));
    for next in after {
        let from = Arc::clone(&steps.last().expect("the genesis is the first step").context);
        if crate::context_update::version_of(next).is_none_or(|v| v <= from.version()) {
            return Err(gap(format!(
                "{} follows version {}: the versions carried must be strictly increasing",
                next.name,
                from.version(),
            )));
        }
        // Not held: by the signatures alone (`Follow::Signatures`).
        let (context, signer) =
            (Follow::Signatures.open(&from, next).await).map_err(|refusal| {
                AdoptError::NotReached {
                    namespace: namespace.to_string(),
                    version: presented.version(),
                    refusal: Box::new(refusal),
                }
            })?;
        steps.push(ContextStep {
            context: Arc::new(context),
            data: copy(next)?,
            signer,
        });
    }
    let newest = steps.pop().expect("the walk holds the presented context");
    if newest.context.version() != presented.version() {
        return Err(gap(format!(
            "it ends at version {}",
            newest.context.version()
        )));
    }
    Ok((genesis, steps, newest))
}

/// [`adopt_anchor_link`] of a link without its context inline: fetched by
/// name, checked against the link, adopted.
pub(crate) async fn adopt_fetched<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    link: &AnchorLink,
) -> Result<LinkAdoption, AdoptError>
where
    E: CaExchange + ?Sized,
{
    let expectation = forwarder.map(|v| {
        v.expect_context(
            link.namespace.clone(),
            link.expected_fingerprint,
            CONTEXT_EXPECTATION_TTL,
        )
    });
    let fetched = fetch_context(exchange, &link.namespace).await;
    let outcome = expectation.map(|e| e.finish()).unwrap_or_default();
    let data = fetched.map_err(|source| match outcome.refused.clone() {
        // Something answered, and this node's forwarder dropped it: say why.
        Some(reason) => AdoptError::WrongContext {
            namespace: link.namespace.to_string(),
            reason,
        },
        None => AdoptError::Fetch {
            namespace: link.namespace.to_string(),
            source,
        },
    })?;
    let context = match outcome.admitted {
        // The forwarder checked exactly these bytes against this link's
        // namespace (by name) and expected fingerprint: verified once.
        Some(a) if a.wire == *data.raw() => {
            link.check_version(&a.context)?;
            a.context
        }
        _ => Arc::new(link.authenticate(&data).await?),
    };
    Ok(LinkAdoption {
        context: adopt_checked(keyring, context, Some(&data)).await?,
        data,
        fetched: true,
        earlier: Vec::new(),
        offline_genesis: false,
    })
}

/// **Explicit opt-in, unverified.** Adopt a legacy *unsigned* context
/// (`encode_content()` / `ndn-ctx:1:` payloads) if it roots `namespace` and
/// any of its anchors has `expected_fingerprint`. Nothing authenticates the
/// schema, revocations or CA endpoints of such a context — whoever handed it
/// over could have weakened them — so no default path calls this; use it
/// only when the operator has deliberately chosen to trust the unsigned
/// payload.
pub fn adopt_unsigned_legacy_with_tofu(
    keyring: &Keyring,
    ctx: SignedTrustContext,
    namespace: &Name,
    expected_fingerprint: &[u8; 32],
) -> Result<Arc<SignedTrustContext>, AdoptError> {
    if ctx.namespace() != namespace {
        return Err(AdoptError::NamespaceMismatch {
            expected: namespace.to_string(),
            found: ctx.namespace().to_string(),
        });
    }
    let matches = ctx
        .anchors()
        .iter()
        .any(|r| &anchor_fingerprint(r.value()) == expected_fingerprint);
    if !matches {
        return Err(AdoptError::NoExpectedAnchor);
    }
    futures::executor::block_on(adopt_checked(keyring, Arc::new(ctx), None))
}

/// Adopt `ctx` into `keyring` — authenticated from its signed Data `data`,
/// `None` for an unsigned legacy context.
///
/// A namespace not held is adopted, and the held version again changes
/// nothing. A held namespace moves on only by the continuity rule: `ctx`
/// strictly newer and signed by an anchor of the held version
/// ([`open_context_update`]), adopted over exactly the version it was
/// checked against ([`Keyring::adopt_update_from`]; a version adopted
/// meanwhile is judged again). Anything else is refused — an older version
/// ([`AdoptError::Rollback`]), a fork ([`AdoptError::Fork`]), a newer one
/// that does not follow ([`AdoptError::NotContinuous`],
/// [`AdoptError::UnsignedOverHeld`]): a link, an envelope or a stored copy
/// never replaces a held namespace's anchors, whatever fingerprint it was
/// checked against.
///
/// A self-certifying namespace not held is adopted only at version 1,
/// signed, and checked as its genesis ([`Genesis::open_received`]): a later
/// version needs the walk from it ([`AdoptError::GenesisRequired`]). That
/// version 1 is taken as given: callers with a network adopt such a
/// namespace by name ([`crate::adopt_by_name`]) and reach this only with
/// what they fetched, or with no network bound.
pub(crate) async fn adopt_checked(
    keyring: &Keyring,
    ctx: Arc<SignedTrustContext>,
    data: Option<&Data>,
) -> Result<Arc<SignedTrustContext>, AdoptError> {
    adopt_checked_as(keyring, ctx, data, InlineGenesis::Taken)
        .await
        .map(|(ctx, _)| ctx)
}

/// Whether [`adopt_checked_as`] takes a self-certifying namespace not held
/// from the version 1 it is given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InlineGenesis {
    /// Checked as its genesis and adopted.
    Taken,
    /// Refused ([`AdoptError::GenesisRequired`]): it is adopted by name.
    Refused,
}

/// [`adopt_checked`], a version 1 of a self-certifying namespace not held
/// taken as `take` says. The context adopted (or held), and whether it
/// was taken as the namespace's genesis.
pub(crate) async fn adopt_checked_as(
    keyring: &Keyring,
    ctx: Arc<SignedTrustContext>,
    data: Option<&Data>,
    take: InlineGenesis,
) -> Result<(Arc<SignedTrustContext>, bool), AdoptError> {
    loop {
        let held = match adopt_or_held(keyring, &ctx) {
            Err(AdoptError::GenesisRequired { .. })
                if take == InlineGenesis::Taken && ctx.version() == 1 && data.is_some() =>
            {
                let genesis = Genesis::open_received(data.expect("checked above")).await?;
                match keyring.adopt_genesis(&genesis, Arc::clone(genesis.context())) {
                    Ok(()) => return Ok((Arc::clone(genesis.context()), true)),
                    // Taken meanwhile by another adoption: judged as held.
                    Err(refusal) => refused(refusal, 1)?,
                }
            }
            other => match other? {
                Some(held) => held,
                None => return Ok((ctx, false)),
            },
        };
        let Some(data) = data else {
            return Err(AdoptError::UnsignedOverHeld {
                namespace: ctx.namespace().to_string(),
                held: held.version(),
                offered: ctx.version(),
            });
        };
        let opened = match open_context_update(&held, data).await {
            Ok((opened, signer)) => {
                ctx.set_kits(opened.kits());
                let data = Data::decode(data.raw().clone()).expect("decoded before");
                let step = ContextStep {
                    context: Arc::clone(&ctx),
                    data,
                    signer,
                };
                check_recoveries(keyring, &held, &[], &step).await
            }
            Err(refusal) => Err(refusal),
        };
        if let Err(refusal) = opened {
            return Err(not_continuous(&ctx, &held, refusal));
        }
        if keyring.adopt_update_from(&held, Arc::clone(&ctx)).is_ok() {
            return Ok((ctx, false));
        }
        // Another version was adopted meanwhile: judge against it.
    }
}

/// [`Keyring::adopt`] `ctx`: `None` once adopted (or held as is), the held
/// context when `ctx` is newer — it replaces it only if it follows from it
/// (the continuity rule) — and refused when older or a fork, or a
/// self-certifying namespace not held ([`AdoptError::GenesisRequired`]).
pub(crate) fn adopt_or_held(
    keyring: &Keyring,
    ctx: &Arc<SignedTrustContext>,
) -> Result<Option<Arc<SignedTrustContext>>, AdoptError> {
    match keyring.adopt(Arc::clone(ctx)) {
        Ok(()) => Ok(None),
        Err(refusal) => refused(refusal, ctx.version()).map(Some),
    }
}

/// What a keyring's refusal of version `offered` means for an adoption:
/// the held context to judge it against by continuity, or why it is
/// refused.
pub(crate) fn refused(
    refusal: AdoptRefusal,
    offered: u64,
) -> Result<Arc<SignedTrustContext>, AdoptError> {
    match refusal {
        AdoptRefusal::Older { held_ctx, offered } => Err(AdoptError::Rollback {
            offered,
            held: held_ctx.version(),
        }),
        AdoptRefusal::Fork { held_ctx } => Err(AdoptError::Fork(held_ctx.version())),
        AdoptRefusal::Held { held_ctx, .. } => Ok(held_ctx),
        AdoptRefusal::GenesisRequired { namespace }
        | AdoptRefusal::NotFromGenesis {
            genesis: namespace, ..
        } => Err(AdoptError::GenesisRequired {
            namespace: namespace.to_string(),
            version: offered,
        }),
        AdoptRefusal::Name(e) => Err(e.into()),
    }
}

/// The refusal of `ctx`, which does not follow from the held `held`.
pub(crate) fn not_continuous(
    ctx: &SignedTrustContext,
    held: &SignedTrustContext,
    refusal: UpdateRefusal,
) -> AdoptError {
    AdoptError::NotContinuous {
        namespace: ctx.namespace().to_string(),
        held: held.version(),
        offered: ctx.version(),
        refusal: Box::new(refusal),
    }
}

/// TLV type of the Name inside RDR metadata Content.
const TLV_NAME: u64 = 0x07;

/// Why [`fetch_context`] returned no context Data.
#[derive(Debug, thiserror::Error)]
pub enum FetchContextError {
    #[error("fetching {name}: {source}")]
    Transport {
        name: String,
        #[source]
        source: CertError,
    },
    #[error("metadata reply {found} is not under the requested {expected}")]
    MetadataName { expected: String, found: String },
    #[error("metadata Data carries no Content")]
    MetadataEmpty,
    #[error("malformed RDR metadata: {0}")]
    MetadataMalformed(String),
    #[error("metadata points at {found}, which is not {namespace}/32=trust-context/v=<version>")]
    ForeignPointer { namespace: String, found: String },
    #[error("context reply is named {found}, not the announced {expected}")]
    ContextName { expected: String, found: String },
}

/// Fetch the signed trust context `namespace` publishes, by name, over RDR:
///
/// 1. Interest `/<ns>/32=trust-context/32=metadata` (CanBePrefix,
///    MustBeFresh) → metadata Data whose Content is the versioned Name.
/// 2. That Name must be exactly `/<ns>/32=trust-context/v=<N>` under the
///    asked `namespace` ([`context_pointer`]).
/// 3. Interest for that exact name → the context Data, which must carry that
///    exact name.
///
/// The returned Data is **name-checked but not verified**: authenticating it
/// is the adopter's job ([`adopt_anchor_link`] / [`adopt_with_tofu`]:
/// signature under the context's own anchor, that anchor's fingerprint equal
/// to the expected one from the out-of-band link, anti-rollback), so it is
/// checked once, at the one place that decides trust.
///
/// The metadata is an unauthenticated pointer and needs no signature check
/// here: the adopter holds nothing but a fingerprint, so it could not verify
/// one anyway. The pointer is confined to `<ns>/32=trust-context/v=<N>`, so
/// a forged one can only point at (a) a forged or foreign context, which
/// fails the expected-fingerprint check; (b) an older genuine version, which
/// the keyring's anti-rollback refuses once a newer one is held; or (c) a
/// name nobody serves, which fails as a fetch error. On first contact
/// (nothing held yet) (b) means adopting an older context the owner did
/// sign; an on-path forger could equally replay an old *signed* metadata Data
/// that named it, so signing the pointer would not close it.
/// [`adopt_anchor_link`] closes it by demanding at least the version the link
/// names (`TrustEnvelope::Anchor::version`). A forger who can answer
/// Interests can also withhold the context, so the pointer adds no new power.
pub async fn fetch_context<E>(exchange: &mut E, namespace: &Name) -> Result<Data, FetchContextError>
where
    E: CaExchange + ?Sized,
{
    let versioned = fetch_context_pointer(exchange, namespace).await?;
    fetch_versioned_context(exchange, &versioned).await
}

/// Step 1–2 of [`fetch_context`]: ask for the newest version's name
/// (`/<ns>/32=trust-context/32=metadata`, MustBeFresh) and return it, confined
/// to `/<ns>/32=trust-context/v=<N>`. An updater compares `N` with the version
/// it holds before fetching anything else.
pub async fn fetch_context_pointer<E>(
    exchange: &mut E,
    namespace: &Name,
) -> Result<Name, FetchContextError>
where
    E: CaExchange + ?Sized,
{
    let meta_name = rdr_metadata_name(namespace);
    let meta = exchange
        .express(
            InterestBuilder::new(meta_name.clone())
                .can_be_prefix()
                .must_be_fresh()
                .build(),
        )
        .await
        .map_err(|source| FetchContextError::Transport {
            name: meta_name.to_string(),
            source,
        })?;
    // RDR names the metadata Data `<meta_name>/v=<ver>/seg=0`.
    if !meta.name.has_prefix(&meta_name) {
        return Err(FetchContextError::MetadataName {
            expected: meta_name.to_string(),
            found: meta.name.to_string(),
        });
    }
    let content = meta.content().ok_or(FetchContextError::MetadataEmpty)?;
    context_pointer(namespace, content)
}

/// Step 3 of [`fetch_context`]: fetch the context Data named exactly
/// `versioned` (a [`context_pointer`]); a reply under another name is refused.
pub async fn fetch_versioned_context<E>(
    exchange: &mut E,
    versioned: &Name,
) -> Result<Data, FetchContextError>
where
    E: CaExchange + ?Sized,
{
    let data = exchange
        .express(InterestBuilder::new(versioned.clone()).build())
        .await
        .map_err(|source| FetchContextError::Transport {
            name: versioned.to_string(),
            source,
        })?;
    if *data.name != *versioned {
        return Err(FetchContextError::ContextName {
            expected: versioned.to_string(),
            found: data.name.to_string(),
        });
    }
    Ok(data)
}

/// Decode RDR metadata `content` (its Name TLV; other fields, e.g. segment
/// counts, are ignored) and accept the Name only if it is
/// `/<namespace>/32=trust-context/v=<N>`.
pub fn context_pointer(namespace: &Name, content: &Bytes) -> Result<Name, FetchContextError> {
    let mut reader = TlvReader::new(content.clone());
    let mut pointer = None;
    while !reader.is_empty() {
        let (typ, value) = reader
            .read_tlv()
            .map_err(|e| FetchContextError::MetadataMalformed(e.to_string()))?;
        if typ == TLV_NAME {
            pointer = Some(
                Name::decode(value)
                    .map_err(|e| FetchContextError::MetadataMalformed(format!("Name: {e}")))?,
            );
            break;
        }
    }
    let pointer = pointer.ok_or_else(|| FetchContextError::MetadataMalformed("no Name".into()))?;
    let prefix = rdr_prefix(namespace);
    let is_context = pointer.len() == prefix.len() + 1
        && pointer.has_prefix(&prefix)
        && pointer
            .components()
            .last()
            .and_then(NameComponent::as_version)
            .is_some();
    if !is_context {
        return Err(FetchContextError::ForeignPointer {
            namespace: namespace.to_string(),
            found: pointer.to_string(),
        });
    }
    Ok(pointer)
}

/// Whether a node advertises its contexts on the link by default.
///
/// **Off by default** (N3 privacy): silent adopt/consume is the norm; only a
/// root device or relay opts in. A passive listener of a non-advertising node sees
/// nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdvertConfig {
    pub enabled: bool,
}

/// A cold-discovery advertisement carried on the link-local
/// `/localhop/trust-context` prefix. It exposes **only** an opaque anchor
/// fingerprint — never the namespace in cleartext — so a passive listener
/// cannot learn which namespaces a node holds. Discovery-by-namespace is
/// pull-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorAdvert {
    pub fingerprint: [u8; 32],
}

impl AnchorAdvert {
    /// Build an advert from a context's first anchor. Returns `None` for an
    /// anchorless context.
    pub fn from_context(ctx: &SignedTrustContext) -> Option<Self> {
        ctx.anchors().iter().next().map(|r| Self {
            fingerprint: anchor_fingerprint(r.value()),
        })
    }

    /// The link-local advert prefix — no namespace, by design.
    pub fn advert_prefix() -> Name {
        "/localhop/trust-context".parse().expect("static name")
    }

    /// The opaque wire payload: just the 32-byte fingerprint.
    pub fn encode(&self) -> Bytes {
        Bytes::copy_from_slice(&self.fingerprint)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        (bytes.len() == 32).then(|| {
            let mut fp = [0u8; 32];
            fp.copy_from_slice(bytes);
            Self { fingerprint: fp }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn rdr_metadata_name_sits_beside_the_context() {
        let ctx = SignedTrustContext::hierarchical(n("/home/bob")).with_version(3);
        let meta = rdr_metadata_name(ctx.namespace());
        let rdr = ctx.rdr_name();
        // Same `/<ns>/32=trust-context` stem; versioned name vs metadata keyword.
        assert_eq!(meta.len(), rdr.len());
        assert_eq!(
            meta.components()[..meta.len() - 1],
            rdr.components()[..rdr.len() - 1]
        );
    }

    #[test]
    fn advert_carries_no_namespace() {
        let advert = AnchorAdvert {
            fingerprint: [0x11u8; 32],
        };
        let wire = advert.encode();
        assert_eq!(wire.len(), 32);
        assert_eq!(AnchorAdvert::decode(&wire), Some(advert));
        // The advert prefix is link-local and namespace-free.
        assert_eq!(AnchorAdvert::advert_prefix(), n("/localhop/trust-context"));
        assert!(!AdvertConfig::default().enabled);
    }

    /// An in-memory "network": answers an Interest whose name equals a
    /// registered name with that Data wire, records every Interest it saw.
    struct FakeNet {
        replies: Vec<(Name, Bytes)>,
        sent: Vec<ndn_packet::Interest>,
    }

    impl FakeNet {
        fn new(replies: Vec<(Name, Bytes)>) -> Self {
            Self {
                replies,
                sent: Vec::new(),
            }
        }
    }

    impl CaExchange for FakeNet {
        fn express(
            &mut self,
            interest: Bytes,
        ) -> impl Future<Output = Result<Data, CertError>> + Send {
            let interest = ndn_packet::Interest::decode(interest).expect("well-formed Interest");
            let reply = self
                .replies
                .iter()
                .find(|(name, _)| *name == *interest.name)
                .map(|(_, wire)| Data::decode(wire.clone()).expect("well-formed Data"))
                .ok_or_else(|| CertError::Transport(format!("no reply for {}", interest.name)));
            self.sent.push(interest);
            std::future::ready(reply)
        }
    }

    fn data(name: Name, content: &[u8]) -> Bytes {
        ndn_packet::encode::DataBuilder::new(name, content).build()
    }

    /// RDR metadata Data for `ns` as a publisher names it, with `content`.
    fn metadata(ns: &Name, content: &[u8]) -> (Name, Bytes) {
        let asked = rdr_metadata_name(ns);
        let named = asked.clone().append_version(1).append_segment(0);
        (asked, data(named, content))
    }

    fn root_dev(ns: &str) -> crate::namespace::NamespaceInit {
        crate::namespace::init_namespace(&ndn_security::SecurityManager::new(), &n(ns)).unwrap()
    }

    #[test]
    fn fetched_context_is_the_asked_namespace_and_passes_tofu() {
        let ns = n("/home/bob");
        let root_dev = root_dev("/home/bob");
        let versioned = root_dev.context.rdr_name();
        let mut net = FakeNet::new(vec![
            metadata(&ns, &versioned.encode_to_tlv()),
            (versioned.clone(), root_dev.context_data.raw().clone()),
        ]);

        let fetched = futures::executor::block_on(fetch_context(&mut net, &ns)).unwrap();
        assert_eq!(fetched.raw(), root_dev.context_data.raw());
        let discovery = net.sent[0].selectors();
        assert!(discovery.can_be_prefix && discovery.must_be_fresh);
        assert_eq!(*net.sent[1].name, versioned);

        let keyring = Keyring::new();
        let fp = anchor_fingerprint(&root_dev.anchor);
        let ctx = adopt_with_tofu(&keyring, &fetched, &ns, &fp).unwrap();
        assert_eq!(ctx.namespace(), &ns);
    }

    #[test]
    fn forged_or_malformed_metadata_is_refused_before_any_context_fetch() {
        let ns = n("/home/bob");
        let eve = root_dev("/home/eve");
        let foreign_pointers = [
            eve.context.rdr_name(),                    // another namespace's context
            n("/home/bob/32=trust-context"),           // no version
            n("/home/bob/32=trust-context/v=1/extra"), // deeper than a context
            n("/home/bob/32=trust-context/seg=1"),     // not a version component
            n("/home/bob/KEY/root"),                   // outside the context prefix
            n("/home/bob/x/32=trust-context/v=1"),     // a sub-namespace's context
        ];
        // Invariant: a pointer outside `<ns>/32=trust-context/v=<N>` is refused
        // and never fetched; malformed content is refused without a panic.
        for pointer in foreign_pointers {
            let mut net = FakeNet::new(vec![metadata(&ns, &pointer.encode_to_tlv())]);
            let res = futures::executor::block_on(fetch_context(&mut net, &ns));
            assert!(res.is_err(), "{pointer} must be refused");
            assert_eq!(net.sent.len(), 1, "{pointer} must not be fetched");
        }

        let malformed: [&[u8]; 4] = [
            &[],                       // no Name at all
            &[0x07, 0x05, 0x08],       // truncated Name TLV
            &[0x07, 0x02, 0x00, 0x00], // Name holding a type-0 component
            &[0xfd],                   // not TLV
        ];
        for content in malformed {
            let mut net = FakeNet::new(vec![metadata(&ns, content)]);
            let res = futures::executor::block_on(fetch_context(&mut net, &ns));
            assert!(res.is_err(), "{content:02x?} must be refused");
            assert_eq!(net.sent.len(), 1, "{content:02x?}: nothing may be fetched");
        }

        // A metadata reply named outside the metadata name.
        let mut net = FakeNet::new(vec![(
            rdr_metadata_name(&ns),
            data(
                n("/home/bob/other"),
                &eve.context.rdr_name().encode_to_tlv(),
            ),
        )]);
        let res = futures::executor::block_on(fetch_context(&mut net, &ns));
        assert!(
            res.is_err(),
            "a metadata reply under another name must be refused"
        );
        assert_eq!(net.sent.len(), 1);

        // No metadata at all.
        let mut net = FakeNet::new(Vec::new());
        assert!(futures::executor::block_on(fetch_context(&mut net, &ns)).is_err());
    }

    #[test]
    fn context_reply_under_another_name_is_refused() {
        let ns = n("/home/bob");
        let bob = root_dev("/home/bob");
        let eve = root_dev("/home/eve");
        let versioned = bob.context.rdr_name();
        // The announced name answered with eve's (validly signed) context.
        let mut net = FakeNet::new(vec![
            metadata(&ns, &versioned.encode_to_tlv()),
            (versioned, eve.context_data.raw().clone()),
        ]);
        let res = futures::executor::block_on(fetch_context(&mut net, &ns));
        assert!(
            res.is_err(),
            "a context under another name must never be returned"
        );
    }

    /// A forger serving its own context under the right name gets through the
    /// name check by construction; the expected-fingerprint check refuses it.
    #[test]
    fn forged_context_at_the_right_name_fails_the_expected_fingerprint() {
        let ns = n("/home/bob");
        let genuine = root_dev("/home/bob");
        let forged = root_dev("/home/bob");
        let versioned = forged.context.rdr_name();
        let mut net = FakeNet::new(vec![
            metadata(&ns, &versioned.encode_to_tlv()),
            (versioned, forged.context_data.raw().clone()),
        ]);
        let fetched = futures::executor::block_on(fetch_context(&mut net, &ns)).unwrap();
        let keyring = Keyring::new();
        assert!(
            adopt_with_tofu(
                &keyring,
                &fetched,
                &ns,
                &anchor_fingerprint(&genuine.anchor)
            )
            .is_err()
        );
        assert!(keyring.is_empty(), "a forged context must not be adopted");
    }

    // ── Expected-context admission + adoption from a fingerprint-only link ──

    fn forwarder() -> Validator {
        Validator::new(ndn_security::TrustSchema::hierarchical())
    }

    fn decode(wire: &Bytes) -> Data {
        Data::decode(wire.clone()).unwrap()
    }

    fn verdict(v: &Validator, data: &Data) -> ndn_security::ValidationResult {
        futures::executor::block_on(v.validate_chain_cached(data)).0
    }

    fn same_kind(a: &ndn_security::ValidationResult, b: &ndn_security::ValidationResult) -> bool {
        std::mem::discriminant(a) == std::mem::discriminant(b)
    }

    /// The validator admits a context Data only while an expectation for its
    /// namespace is live, and only when its signing anchor has the expected
    /// fingerprint; otherwise it behaves exactly as without expectations.
    #[test]
    fn forwarder_admits_only_the_expected_context_while_expected() {
        let ns = n("/home/bob");
        let genuine = root_dev("/home/bob");
        let forged = root_dev("/home/bob");
        let v = forwarder();
        let before = verdict(&v, &genuine.context_data);
        let forged_before = verdict(&v, &forged.context_data);
        assert!(!matches!(before, ndn_security::ValidationResult::Valid(_)));

        let fp = anchor_fingerprint(&genuine.anchor);
        {
            let expectation = v.expect_context(ns.clone(), fp, Duration::from_secs(30));
            assert!(matches!(
                verdict(&v, &forged.context_data),
                ndn_security::ValidationResult::Invalid(_)
            ));
            match verdict(&v, &genuine.context_data) {
                ndn_security::ValidationResult::Valid(safe) => assert!(matches!(
                    safe.trust_path(),
                    ndn_security::safe_data::TrustPath::ExpectedContext { .. }
                )),
                other => panic!("expected context not admitted: {other:?}"),
            }
            // Other names are untouched by the expectation.
            let other = root_dev("/home/alice");
            assert!(same_kind(
                &verdict(&v, &other.context_data),
                &verdict(&forwarder(), &other.context_data)
            ));
            let outcome = expectation.finish();
            let admitted = outcome.admitted.expect("admitted result kept");
            assert!(
                outcome.refused.is_some(),
                "the forged context's refusal is kept"
            );
            assert_eq!(admitted.wire, *genuine.context_data.raw());
        }
        // Withdrawn: exactly as before any expectation.
        assert!(same_kind(&verdict(&v, &genuine.context_data), &before));
        assert!(same_kind(
            &verdict(&v, &forged.context_data),
            &forged_before
        ));

        // An expired expectation admits nothing.
        let _expired = v.expect_context(ns.clone(), fp, Duration::ZERO);
        assert!(same_kind(&verdict(&v, &genuine.context_data), &before));
    }

    /// A network seen through a validating forwarder: a reply the forwarder's
    /// validator does not admit is dropped, as `ndn-fwd` drops it.
    struct ForwardedNet<'a> {
        net: FakeNet,
        forwarder: &'a Validator,
    }

    impl CaExchange for ForwardedNet<'_> {
        async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
            let data = self.net.express(interest).await?;
            match self.forwarder.validate_chain_cached(&data).await.0 {
                ndn_security::ValidationResult::Valid(_) => Ok(data),
                other => Err(CertError::Transport(format!(
                    "dropped by the forwarder: {other:?}"
                ))),
            }
        }
    }

    fn serving(root_dev: &crate::namespace::NamespaceInit) -> FakeNet {
        let ns = root_dev.context.namespace().clone();
        let versioned = root_dev.context.rdr_name();
        FakeNet::new(vec![
            metadata(&ns, &versioned.encode_to_tlv()),
            (versioned, root_dev.context_data.raw().clone()),
        ])
    }

    fn link(ns: &str, fp: [u8; 32], min_version: Option<u64>) -> AnchorLink {
        AnchorLink {
            namespace: n(ns),
            expected_fingerprint: fp,
            min_version,
            context_data: None,
        }
    }

    #[test]
    fn fingerprint_only_link_adopts_through_a_validating_forwarder() {
        let genuine = root_dev("/home/bob");
        let fp = anchor_fingerprint(&genuine.anchor);
        let v = forwarder();
        let keyring = Keyring::new();
        let mut net = ForwardedNet {
            net: serving(&genuine),
            forwarder: &v,
        };
        let adopted = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            Some(&v),
            &mut net,
            &link("/home/bob", fp, Some(1)),
        ))
        .unwrap();
        assert!(adopted.fetched);
        assert_eq!(adopted.data.raw(), genuine.context_data.raw());
        assert_eq!(keyring.version_of(&n("/home/bob")), Some(1));
        // The expectation ended with the adoption.
        assert!(!matches!(
            verdict(&v, &genuine.context_data),
            ndn_security::ValidationResult::Valid(_)
        ));
    }

    /// Invariant: a context whose anchor fingerprint differs from the
    /// expected one is never admitted by the forwarder nor adopted — whether
    /// it comes through a validating forwarder, a non-validating one, or
    /// inline.
    #[test]
    fn forged_context_is_never_admitted_or_adopted() {
        let genuine = root_dev("/home/bob");
        let forged = root_dev("/home/bob");
        let fp = anchor_fingerprint(&genuine.anchor);
        let keyring = Keyring::new();

        let v = forwarder();
        let mut through_forwarder = ForwardedNet {
            net: serving(&forged),
            forwarder: &v,
        };
        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            Some(&v),
            &mut through_forwarder,
            &link("/home/bob", fp, None),
        ));
        assert!(
            matches!(res, Err(AdoptError::WrongContext { .. })),
            "{res:?}"
        );

        let mut direct = serving(&forged);
        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut direct,
            &link("/home/bob", fp, None),
        ));
        assert!(
            matches!(res, Err(AdoptError::FingerprintMismatch(_))),
            "{res:?}"
        );

        let inline = AnchorLink {
            context_data: Some(decode(forged.context_data.raw())),
            ..link("/home/bob", fp, None)
        };
        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut FakeNet::new(Vec::new()),
            &inline,
        ));
        assert!(res.is_err());
        assert!(keyring.is_empty(), "a forged context must never be adopted");
    }

    /// Invariant: a fetched version below the link's version is refused.
    #[test]
    fn fetched_version_below_the_links_is_refused() {
        let genuine = root_dev("/home/bob");
        let fp = anchor_fingerprint(&genuine.anchor);
        let keyring = Keyring::new();
        let v = forwarder();
        for forwarder in [Some(&v), None] {
            let mut net = serving(&genuine);
            let res = futures::executor::block_on(adopt_anchor_link(
                &keyring,
                forwarder,
                &mut net,
                &link("/home/bob", fp, Some(2)),
            ));
            assert!(
                matches!(
                    res,
                    Err(AdoptError::Downgrade {
                        offered: 1,
                        required: 2
                    })
                ),
                "{res:?}"
            );
        }
        assert!(keyring.is_empty());
    }

    /// A root of `ns` whose key `keys` holds.
    fn root_of(
        ns: &str,
    ) -> (
        ndn_security::SecurityManager,
        crate::namespace::NamespaceInit,
    ) {
        let keys = ndn_security::SecurityManager::new();
        let init = crate::namespace::init_namespace(&keys, &n(ns)).unwrap();
        (keys, init)
    }

    /// Version `version` of `init`'s context, signed by its root.
    fn signed_version(
        keys: &ndn_security::SecurityManager,
        init: &crate::namespace::NamespaceInit,
        version: u64,
    ) -> Data {
        SignedTrustContext::decode_content(&init.context.encode_content(), version)
            .unwrap()
            .sign_into_data(keys.get_signer_sync(&init.anchor_key).unwrap().as_ref())
            .unwrap()
    }

    /// A network serving `data` as the newest context of its namespace.
    fn serving_version(ns: &str, data: &Data) -> FakeNet {
        FakeNet::new(vec![
            metadata(&n(ns), &data.name.encode_to_tlv()),
            ((*data.name).clone(), data.raw().clone()),
        ])
    }

    /// Invariant: a link never replaces a held namespace's anchors. Mallory's
    /// `/carol` v1000, signed by her own root and named by a link carrying
    /// her fingerprint, leaves Carol's held v3 in force — inline, fetched
    /// directly, fetched through a validating forwarder, as an envelope, or
    /// handed over with its fingerprint.
    #[test]
    fn a_link_never_replaces_a_held_namespace() {
        let (carol_keys, carol) = root_of("/carol");
        let (mallory_keys, mallory) = root_of("/carol");
        let keyring = Keyring::new();
        let v3 = signed_version(&carol_keys, &carol, 3);
        adopt_with_tofu(
            &keyring,
            &v3,
            &n("/carol"),
            &anchor_fingerprint(&carol.anchor),
        )
        .unwrap();
        let held = keyring.held(&n("/carol")).unwrap();
        let forged = signed_version(&mallory_keys, &mallory, 1000);
        let fp = anchor_fingerprint(&mallory.anchor);
        let still_carol = |how: &str, refused: Option<&AdoptError>| {
            assert!(
                matches!(
                    refused,
                    Some(AdoptError::NotContinuous {
                        held: 3,
                        offered: 1000,
                        ..
                    })
                ),
                "{how}: {refused:?}"
            );
            assert_eq!(keyring.len(), 1, "{how}");
            assert!(
                Arc::ptr_eq(&keyring.held(&n("/carol")).unwrap(), &held),
                "{how}: Mallory's /carol replaced Carol's held one"
            );
        };

        let inline = AnchorLink {
            context_data: Some(decode(forged.raw())),
            ..link("/carol", fp, Some(1000))
        };
        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut FakeNet::new(Vec::new()),
            &inline,
        ));
        still_carol("inline", res.as_ref().err());

        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut serving_version("/carol", &forged),
            &link("/carol", fp, None),
        ));
        still_carol("fetched", res.as_ref().err());

        let v = forwarder();
        let mut through_forwarder = ForwardedNet {
            net: serving_version("/carol", &forged),
            forwarder: &v,
        };
        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            Some(&v),
            &mut through_forwarder,
            &link("/carol", fp, None),
        ));
        still_carol("fetched through a validating forwarder", res.as_ref().err());

        let envelope = TrustEnvelope::Anchor {
            namespace: Some("/carol".into()),
            fingerprint: Some(fp),
            version: Some(1000),
            context_data: Some(forged.raw().clone()),
            context_content: None,
        };
        let res = adopt_anchor_envelope(&keyring, &envelope);
        still_carol("envelope", res.as_ref().err());

        let res = adopt_with_tofu(&keyring, &forged, &n("/carol"), &fp);
        still_carol("handed over with its fingerprint", res.as_ref().err());
    }

    /// A link moves a held namespace on by the continuity rule: Carol's v4,
    /// signed by the root her held v3 names, is adopted (inline and
    /// fetched); the held version again changes nothing; an older one is a
    /// rollback.
    #[test]
    fn a_link_moves_a_held_namespace_on_only_by_continuity() {
        let (keys, carol) = root_of("/carol");
        let fp = anchor_fingerprint(&carol.anchor);
        let keyring = Keyring::new();
        adopt_with_tofu(
            &keyring,
            &signed_version(&keys, &carol, 3),
            &n("/carol"),
            &fp,
        )
        .unwrap();
        let v3 = keyring.held(&n("/carol")).unwrap();

        let again = AnchorLink {
            context_data: Some(signed_version(&keys, &carol, 3)),
            ..link("/carol", fp, None)
        };
        futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut FakeNet::new(Vec::new()),
            &again,
        ))
        .expect("the held version again");
        assert!(Arc::ptr_eq(&keyring.held(&n("/carol")).unwrap(), &v3));

        let older = AnchorLink {
            context_data: Some(signed_version(&keys, &carol, 2)),
            ..link("/carol", fp, None)
        };
        let res = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut FakeNet::new(Vec::new()),
            &older,
        ));
        assert!(
            matches!(
                res,
                Err(AdoptError::Rollback {
                    offered: 2,
                    held: 3
                })
            ),
            "{res:?}"
        );

        let v4 = AnchorLink {
            context_data: Some(signed_version(&keys, &carol, 4)),
            ..link("/carol", fp, None)
        };
        let adopted = futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut FakeNet::new(Vec::new()),
            &v4,
        ))
        .expect("v4 is signed by the held root");
        assert_eq!(adopted.context.version(), 4);
        assert_eq!(keyring.version_of(&n("/carol")), Some(4));

        let v5 = signed_version(&keys, &carol, 5);
        futures::executor::block_on(adopt_anchor_link(
            &keyring,
            None,
            &mut serving_version("/carol", &v5),
            &link("/carol", fp, Some(5)),
        ))
        .expect("fetched v5 is signed by the held root");
        assert_eq!(keyring.version_of(&n("/carol")), Some(5));
    }

    /// Invariant: malformed links are refused with a reason, never a panic.
    #[test]
    fn malformed_links_are_refused_without_panicking() {
        for uri in [
            "",
            "garbage",
            "ndn-trust://",
            "ndn-trust://anchor",
            "ndn-trust://anchor/",
            "ndn-trust://anchor/%%%",
            "ndn-trust://anchor/AAAA",
            "https://ndn.local/x",
            "ndn-trust://invite/AAAA",
        ] {
            assert!(AnchorLink::from_uri(uri).is_err(), "{uri:?}");
        }
        // A link without its namespace or expected fingerprint.
        for envelope in [
            TrustEnvelope::Anchor {
                namespace: None,
                fingerprint: Some([1; 32]),
                version: None,
                context_data: None,
                context_content: None,
            },
            TrustEnvelope::Anchor {
                namespace: Some("/home/bob".into()),
                fingerprint: None,
                version: None,
                context_data: None,
                context_content: None,
            },
            TrustEnvelope::Anchor {
                namespace: Some("/home/bob".into()),
                fingerprint: Some([1; 32]),
                version: None,
                context_data: Some(Bytes::from_static(b"not a Data")),
                context_content: None,
            },
            // Names this host's own management answers.
            TrustEnvelope::Anchor {
                namespace: Some("/localhost/nfd/status/shutdown".into()),
                fingerprint: Some([1; 32]),
                version: None,
                context_data: None,
                context_content: None,
            },
        ] {
            assert!(AnchorLink::from_uri(&envelope.to_uri()).is_err());
        }
    }
}

#[cfg(test)]
mod lineage_tests {
    use super::*;
    use ndn_security::{Ed25519Signer, KeyRole, Signer};

    /// Her kit is listed in version 3 and gone in 5; the root alone signs version 6, which lists a
    /// thief's. Where what tells of hers is too large, and what tells of his would fit, neither is
    /// kept: with his alone nothing would say that there was a kit before, and his would count.
    #[tokio::test]
    async fn a_later_kit_is_not_told_without_the_first() {
        let ns: Name = "/a".parse().unwrap();
        let key = |i: u8| -> Arc<dyn Signer> {
            let name = ns.clone().append("KEY").append([i]);
            Arc::new(Ed25519Signer::from_seed(&[i; 32], name))
        };
        let (root, hers, his) = (key(1), key(2), key(3));
        let version = async |v: u64, kit: Option<&Arc<dyn Signer>>, large: bool| {
            let mut ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(v);
            for i in 0..u8::from(large) * 40 {
                ctx = ctx.with_ca_endpoint(ns.clone().append([i; 50]));
            }
            if let Some(kit) = kit {
                ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.key_name().clone());
            }
            for key in [Some(&root), kit].into_iter().flatten() {
                let anchor = crate::recovery_anchor(Arc::clone(key)).await.unwrap();
                assert!(ctx.add_anchor(anchor));
            }
            ctx.sign_into_data(root.as_ref()).unwrap()
        };
        let line = [
            version(1, None, false).await,
            version(2, None, true).await,
            version(3, Some(&hers), true).await,
            version(4, Some(&hers), false).await,
            version(5, None, false).await,
            version(6, Some(&his), false).await,
            version(7, Some(&his), false).await,
        ];
        let numbers = |octets| {
            let kept = lineage_within(&line, 16, octets);
            let numbers = kept.iter().filter_map(crate::context_update::version_of);
            numbers.collect::<Vec<_>>()
        };
        let octets = |of: &[usize]| of.iter().map(|i| line[*i].raw().len()).sum::<usize>();
        let (first, later) = (octets(&[0, 1, 2]), octets(&[0, 4, 5]));
        assert!(later < first);
        assert_eq!(numbers(first - 1), [1]);
        assert_eq!(numbers(first), [1, 2, 3]);
        assert_eq!(numbers(first + later), [1, 2, 3, 5, 6]);

        let opened = |of: &[usize]| {
            let version = |i: &usize| (open_signed_context(&line[*i]).unwrap().0, &line[*i]);
            let versions: Vec<_> = of.iter().map(version).collect();
            crate::judge_in_order(None, versions.iter().map(|(v, d)| (v, *d)), None);
            versions.last().unwrap().0.kits()
        };
        let his = his.public_key().unwrap();
        assert!(!opened(&[0, 6]).counts(&his));
        assert!(!opened(&[0, 1, 2, 4, 5, 6]).counts(&his));
        assert!(
            opened(&[0, 4, 5, 6]).counts(&his),
            "why the first goes first"
        );
    }
}
