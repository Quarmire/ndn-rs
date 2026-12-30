//! The `ndn-trust://` onboarding/pairing envelope — one source of truth shared by
//! the issuer side (CLIs, dashboard) and the mobile consumers (via boltffi).
//!
//! Every onboarding flow is a *transfer of authority over a namespace, expressed
//! as named signed Data*. They differ only by **kind** (what is transferred) and
//! **direction** (in = you gain authority; out = you grant bounded authority):
//!
//! | kind | dir | flow |
//! |------|-----|------|
//! | [`anchor`](TrustKind::Anchor) | in | adopt a trust context |
//! | [`invite`](TrustKind::Invite) | in | get certified (NDNCERT token) |
//! | [`delegation`](TrustKind::Delegation) | in/out | be sponsored / sponsor a device |
//! | [`recovery`](TrustKind::Recovery) | in | restore from a recovery bundle |
//! | [`bag`](TrustKind::Bag) | in | migrate a SafeBag (custody layer) |
//! | [`capability`](TrustKind::Capability) | out | grant ephemeral scoped authority (pairing) |
//! | [`intro`](TrustKind::Intro) | in | join a folder by a one-use offer (data layer) |
//!
//! This crate is the *authority layer*: it never names a host, link, session, or
//! address. It only carries names (as strings; an introduction's, as wire
//! relative to its namespace), anchor fingerprints, and signed-Data wire blobs.
//!
//! An [`Anchor`](TrustEnvelope::Anchor) is either *inline* (the context's
//! **signed** NDN Data, `context_data`) or *by reference* (namespace + the
//! 32-byte SHA-256 fingerprint of the root anchor's public key, the expected
//! fingerprint), or both. A self-certifying namespace (`/user/<0xA1:
//! SHA-256 of an Ed25519 key>`) needs its namespace alone: its name is the
//! fingerprint of its genesis root. `ndn_cert::adopt_anchor_link` fetches a
//! by-reference context by name and, like the inline path, verifies its
//! signature under an anchor with the expected fingerprint (or a
//! self-certifying namespace's genesis against its name) before anything is
//! trusted. The older unsigned
//! inline form (`context_content`, the bare `SignedTrustContext` Content —
//! also what `ndn-ctx:1:` carries) still decodes, but nothing adopts it unless
//! the caller explicitly opts in to unverified legacy adoption.
//!
//! ## Carriage
//!
//! ```text
//! ndn-trust://<kind>/<base64url(TLV)>        QR / NFC / clipboard / deep-link / file
//! https://<domain>/t/<kind>#<base64url(TLV)> universal-link mirror (payload in the fragment)
//! ndn-ctx:1:<ver>:<b64url>                    legacy inline-anchor form, parse-only
//! ```
//!
//! A file carries the text form (one URI). The `<kind>` in a URI must name the
//! kind of the TLV it carries; the TLV is authoritative. [`qr`] holds the QR
//! parameters every producer renders with, and [`TrustEnvelope::qr_uri`] the
//! URI to show as a QR code.
//!
//! ## Decoding rules
//!
//! The decoder is strict where a lenient reading could hide a forged or
//! damaged envelope: no bytes after the envelope, one-byte FormatVersion /
//! Kind / Direction, no repeated field (ScopePattern excepted), and the NDN
//! evolvability rule for anything it does not recognize in its place
//! (an unknown child, or a field another kind uses): ignored when its type
//! is non-critical (even and above 31), refused when it is critical.
//!
//! It is bounded as strictly: an envelope over [`ENVELOPE_MAX`], a name over
//! [`NAME_WIRE_MAX`] (the namespace, a relative name's rest, and the name a
//! relative name stands for), more than [`HINT_RELAYS_MAX`] relays, more than
//! [`SCOPE_PATTERNS_MAX`] scope patterns and a link hint over
//! [`LINK_HINT_MAX`] are refused ([`EnvelopeError::TooLarge`],
//! [`EnvelopeError::TooMany`]) before the work that scales with them, so a
//! small link cannot make a device allocate more than a constant.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use bytes::Bytes;
use ndn_foundation_types::{Name, NameComponent};
use ndn_tlv::{TlvReader, TlvWriter, varu64_size};
use thiserror::Error;

pub mod qr;
pub mod words;

// ── TLV codes (fresh range, clear of SignedTrustContext's 0x0410–0x041F) ─────
const T_ENVELOPE: u64 = 0x0470;
const T_FORMAT_VERSION: u64 = 0x0471;
const T_KIND: u64 = 0x0472;
const T_BODY: u64 = 0x0473;
const T_DEVICE_NAME: u64 = 0x0474; // invite: the device name the inviter suggests (a hint)
const T_OFFER: u64 = 0x0475; // intro: the offer record's name
const T_RELAY_HINT: u64 = 0x0476; // intro: a relay that reaches the inviter (repeatable)
const T_SECRET: u64 = 0x0477; // intro: the offer's secret
const T_LINK_HINT: u64 = 0x0478; // intro: the inviter's link hint (opaque here: invite.md §6.1)

const T_U64_VERSION: u64 = 0x0481; // anchor: context version
const T_WIRE: u64 = 0x0482; // primary signed-Data blob (delegation / bundle / safebag); anchor: legacy unsigned context Content
const T_CA_PREFIX: u64 = 0x0483;
const T_ID_NAMESPACE: u64 = 0x0484;
const T_TOKEN: u64 = 0x0485;
const T_TTL_SECS: u64 = 0x0486;
const T_PRINCIPAL_PUBKEY: u64 = 0x0487;
const T_KEY_NAME: u64 = 0x0488;
const T_NAMESPACE: u64 = 0x0489;
const T_SCOPE_PATTERN: u64 = 0x048A; // repeatable
const T_NONCE: u64 = 0x048B;
const T_GRANT: u64 = 0x048C;
const T_DIRECTION: u64 = 0x048D;
const T_ANCHOR_FINGERPRINT: u64 = 0x048E; // anchor / invite: SHA-256 of the root anchor pubkey
const T_CONTEXT_DATA: u64 = 0x048F; // anchor: the signed trust-context Data (full wire)

// The compact introduction (trust-envelope.md §5.7): names as wire, not text. Even, so a
// reader that does not know them skips them.
const T_NAMESPACE_WIRE: u64 = 0x0490; // intro: the inviter's namespace, a Name's components
const T_OFFER_WIRE: u64 = 0x0492; // intro: the offer's name relative to the namespace
const T_RELAY_WIRE: u64 = 0x0494; // intro: a relay's name relative to the namespace (repeatable)
// A recovery kit file's public part, beside the sealed key (recovery-kit.md §4.2.1). Even: an
// older reader skips them and reads the kit as one without them.
const T_KIT_LINEAGE: u64 = 0x0496; // bag: one version of the kit's lineage, a signed context Data (repeatable)
const T_KIT_LINEAGE_AT: u64 = 0x0498; // bag: when the lineage was written (Unix seconds)
const T_KIT_ENDPOINT: u64 = 0x049A; // bag: one endpoint of the person's Hub, address octets then port (repeatable)

/// The most versions a kit file's lineage carries (as an introduction's
/// lineage, invite.md §16.1): a longer one is left out when the kit is
/// written, and refused when read.
pub const KIT_LINEAGE_MAX: usize = 16;

/// The most octets a kit file's lineage carries, all versions together: an
/// introduction's, and the kit's own version, the last one, on top.
pub const KIT_LINEAGE_OCTETS_MAX: usize = 64 * 1024;

/// The most Hub endpoints a kit file carries (a node's R42 endpoints).
pub const KIT_ENDPOINTS_MAX: usize = 8;

/// Length of an anchor fingerprint (SHA-256 of the anchor's public key).
pub const ANCHOR_FINGERPRINT_LEN: usize = 32;

/// The envelope format version this crate emits and accepts.
pub const FORMAT_VERSION: u8 = 1;

/// Length of the nonce a capability request carries: fresh random bytes per
/// request (trust-envelope.md §4.4). Producers draw it from the system RNG.
pub const CAPABILITY_NONCE_LEN: usize = 16;

/// Length of an introduction's secret: 128 bits from the system RNG
/// (invite.md §4.1).
pub const INTRO_SECRET_LEN: usize = 16;

/// How many octets of the anchor fingerprint an introduction's words form
/// carries (the first half: 128-bit second-preimage resistance).
pub const INTRO_WORDS_FINGERPRINT_LEN: usize = 16;

/// The most octets an envelope may have, as TLV: the decoder refuses a larger
/// one before it copies or reads it (a link's base64url text is judged before
/// it is decoded), so what a link can make a device allocate is bounded by a
/// constant. The largest kinds a device makes: an inline anchor (one signed
/// context Data: 2 KB measured for `/home/bob`, never more than an NDN packet,
/// [`NAME_WIRE_MAX`]), a SafeBag or kit bag (about 1 KB), and a recovery bundle
/// (public history: its format is not fixed by a spec in this repo, but 128
/// contexts of 2 KB, the longest version walk of recovery-kit.md, fit in it).
/// 256 KiB holds all of these with room to spare.
pub const ENVELOPE_MAX: usize = 256 * 1024;

/// The most octets of wire a name of an envelope may have: the NDN packet
/// limit (`MAX_NDN_PACKET_SIZE`, 8800), since a name that cannot be in one
/// packet cannot be a name of anything fetched. Judged for a namespace, for a
/// relative name's own components, and for the whole name a relative name
/// stands for (shared components and its own), before any text is built.
pub const NAME_WIRE_MAX: usize = 8800;

/// The most relays an introduction names: the bound `ndn-invite`'s hint
/// records hold to as well (the same value), far above what a code
/// carries (`IntroPolicy::code_relays`, 2 by default). Each relay stands for a
/// name as long as the namespace, so the count is what bounds what the
/// relays of one link make a device build.
pub const HINT_RELAYS_MAX: usize = 8;

/// The most scope patterns a capability names. A pairing grants a handful;
/// the decoder refuses a count no device writes.
pub const SCOPE_PATTERNS_MAX: usize = 64;

/// The most octets of link hint an introduction carries. The hint is opaque
/// here: this crate never reads it. The data layer's encoding is a 32-octet
/// key and at most `LINK_HINT_CANDIDATES_MAX` (8) candidates of 23 octets, about
/// 220 octets; the limit leaves room for fields a later hint adds.
pub const LINK_HINT_MAX: usize = 1024;

const SCHEME: &str = "ndn-trust://";
const MIRROR_SCHEME: &str = "https://";
const LEGACY_ANCHOR_TAG: &str = "ndn-ctx:1:";

/// What kind of authority transfer an envelope carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustKind {
    /// Adopt a trust context (a named anchor set).
    Anchor,
    /// An NDNCERT enrollment invitation (CA + namespace + token).
    Invite,
    /// A signed delegation (sponsor a device / be sponsored).
    Delegation,
    /// A recovery bundle (restore an identity on a fresh device).
    Recovery,
    /// A password-encrypted SafeBag (key migration — custody layer).
    Bag,
    /// An ephemeral, scoped, expiring capability (pairing).
    Capability,
    /// A one-use offer of a folder: join it (data layer).
    Intro,
}

impl TrustKind {
    fn code(self) -> u8 {
        match self {
            TrustKind::Anchor => 1,
            TrustKind::Invite => 2,
            TrustKind::Delegation => 3,
            TrustKind::Recovery => 4,
            TrustKind::Bag => 5,
            TrustKind::Capability => 6,
            TrustKind::Intro => 7,
        }
    }

    fn from_code(c: u8) -> Result<Self, EnvelopeError> {
        Ok(match c {
            1 => TrustKind::Anchor,
            2 => TrustKind::Invite,
            3 => TrustKind::Delegation,
            4 => TrustKind::Recovery,
            5 => TrustKind::Bag,
            6 => TrustKind::Capability,
            7 => TrustKind::Intro,
            other => return Err(EnvelopeError::UnknownKind(other)),
        })
    }

    /// The URI host token (`ndn-trust://<as_str>/…`).
    pub fn as_str(self) -> &'static str {
        match self {
            TrustKind::Anchor => "anchor",
            TrustKind::Invite => "invite",
            TrustKind::Delegation => "delegation",
            TrustKind::Recovery => "recovery",
            TrustKind::Bag => "bag",
            TrustKind::Capability => "capability",
            TrustKind::Intro => "intro",
        }
    }

    /// The body fields this kind defines (any order on the wire). Any other
    /// field is unrecognized here and falls under the evolvability rule.
    fn body_fields(self) -> &'static [u64] {
        match self {
            TrustKind::Anchor => &[
                T_NAMESPACE,
                T_ANCHOR_FINGERPRINT,
                T_U64_VERSION,
                T_CONTEXT_DATA,
                T_WIRE,
            ],
            TrustKind::Invite => &[
                T_CA_PREFIX,
                T_ID_NAMESPACE,
                T_TOKEN,
                T_TTL_SECS,
                T_ANCHOR_FINGERPRINT,
                T_DEVICE_NAME,
            ],
            TrustKind::Delegation => &[T_WIRE, T_PRINCIPAL_PUBKEY],
            TrustKind::Recovery => &[T_WIRE],
            TrustKind::Bag => &[
                T_KEY_NAME,
                T_WIRE,
                T_NAMESPACE,
                T_ANCHOR_FINGERPRINT,
                T_KIT_LINEAGE,
                T_KIT_LINEAGE_AT,
                T_KIT_ENDPOINT,
            ],
            TrustKind::Capability => &[
                T_DIRECTION,
                T_NAMESPACE,
                T_SCOPE_PATTERN,
                T_TTL_SECS,
                T_NONCE,
                T_GRANT,
            ],
            TrustKind::Intro => &[
                T_NAMESPACE,
                T_NAMESPACE_WIRE,
                T_ANCHOR_FINGERPRINT,
                T_OFFER,
                T_OFFER_WIRE,
                T_SECRET,
                T_LINK_HINT,
                T_RELAY_HINT,
                T_RELAY_WIRE,
            ],
        }
    }
}

/// Direction of a [`Capability`] payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapDirection {
    /// A peer asking this device to grant a capability.
    Request,
    /// A capability this device has granted to a bearer.
    Grant,
}

impl CapDirection {
    fn code(self) -> u8 {
        match self {
            CapDirection::Request => 0,
            CapDirection::Grant => 1,
        }
    }
    fn from_code(c: u8) -> Result<Self, EnvelopeError> {
        match c {
            0 => Ok(CapDirection::Request),
            1 => Ok(CapDirection::Grant),
            _ => Err(EnvelopeError::Malformed("capability direction")),
        }
    }
}

/// An ephemeral, scoped, expiring capability — the pairing payload. A `Request`
/// (peer → this device) carries the asked-for scope; a `Grant` (this device →
/// bearer) additionally carries the granting operator's certificate in
/// [`grant`](Self::grant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub direction: CapDirection,
    /// The namespace the capability is scoped to.
    pub namespace: String,
    /// Trust-schema patterns further narrowing the grant.
    pub scope_patterns: Vec<String>,
    /// Lifetime in seconds (a hard ceiling; never "forever").
    pub ttl_secs: u64,
    /// Anti-replay nonce chosen by the requester.
    pub nonce: Bytes,
    /// The granting operator's certificate, as signed NDN Data wire (present
    /// on a `Grant`). The bearer decodes it as a `Certificate` to learn and
    /// verify the operator's key.
    pub grant: Option<Bytes>,
}

/// A one-use offer of a space, as its code carries it (invite.md §6):
/// what the holder needs to join. The secret is the whole of what makes the
/// code worth stealing; [`Debug`] never shows it.
///
/// The names are strings in this API and wire in the link: the compact form
/// ([`TrustEnvelope::encode`]) writes the namespace once as a Name and the
/// offer and each relay as a name relative to it, so a self-certifying
/// component is 34 octets, not 96 characters of escapes. A name must be an
/// NDN URI in its canonical text ([`check`](Self::check)): `Name`'s
/// `to_string()` always is. A link made before this form (text tags) still
/// reads, to the strings it carried.
#[derive(Clone, PartialEq, Eq)]
pub struct Introduction {
    /// The inviter's namespace, as an NDN URI (e.g. `/home/alice`).
    pub namespace: Option<String>,
    /// SHA-256 of the inviter's root anchor public key: the anchor the
    /// answer's trust context must be signed by.
    pub fingerprint: [u8; ANCHOR_FINGERPRINT_LEN],
    /// The offer's name, as an NDN URI (`<device>/32=intro/32=offer/<id>`,
    /// invite.md §2.1).
    pub offer: String,
    /// The offer's secret.
    pub secret: [u8; INTRO_SECRET_LEN],
    /// The inviter's link hint — its device key and where to try dialling
    /// it directly — as invite.md §6.1 encodes it; this crate carries
    /// the octets and judges none of them. Reachability only, never trusted
    /// for anything else.
    pub link_hint: Option<Bytes>,
    /// Device names of relays that reach the inviter (the ones its trust
    /// context advertises): reachability hints, not trusted for anything
    /// else.
    pub relays: Vec<String>,
}

impl std::fmt::Debug for Introduction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Introduction")
            .field("namespace", &self.namespace)
            .field("fingerprint", &self.fingerprint)
            .field("offer", &self.offer)
            .field("secret", &"<secret>")
            .field("link_hint", &self.link_hint.as_ref().map(Bytes::len))
            .field("relays", &self.relays)
            .finish()
    }
}

/// What an introduction's words form carries ([`Introduction::to_words`]):
/// the offer's name, its secret and the first half of the anchor
/// fingerprint.
#[derive(Clone, PartialEq, Eq)]
pub struct IntroWords {
    /// The offer record's name, as an NDN URI.
    pub offer: String,
    /// The offer's secret.
    pub secret: [u8; INTRO_SECRET_LEN],
    /// The first [`INTRO_WORDS_FINGERPRINT_LEN`] octets of the anchor
    /// fingerprint.
    pub fingerprint: [u8; INTRO_WORDS_FINGERPRINT_LEN],
}

impl std::fmt::Debug for IntroWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntroWords")
            .field("offer", &self.offer)
            .field("secret", &"<secret>")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl Introduction {
    /// Whether every name of this introduction can be carried: the
    /// namespace, the offer and each relay must be NDN URIs in their canonical
    /// text (what `Name`'s `Display` writes), so the compact form
    /// ([`TrustEnvelope::encode`]), which writes them as wire, reads back as
    /// exactly these strings. Names made from a `Name`'s `to_string()` always
    /// pass. [`TrustEnvelope::encode`] and everything made of it panic on a
    /// name that fails: check what did not come from a `Name`. The error says
    /// which field.
    pub fn check(&self) -> Result<(), EnvelopeError> {
        let canonical = |s: &str| s.parse::<Name>().is_ok_and(|n| n.to_string() == s);
        if self.namespace.as_deref().is_some_and(|s| !canonical(s)) {
            return Err(EnvelopeError::Malformed(
                "introduction namespace is not a canonical NDN URI",
            ));
        }
        if !canonical(&self.offer) {
            return Err(EnvelopeError::Malformed(
                "introduction offer is not a canonical NDN URI",
            ));
        }
        if !self.relays.iter().all(|s| canonical(s)) {
            return Err(EnvelopeError::Malformed(
                "introduction relay is not a canonical NDN URI",
            ));
        }
        Ok(())
    }

    /// The words form: the offer's name, then [`words::WORD_COUNT`] words
    /// encoding the secret followed by the fingerprint's first half.
    pub fn to_words(&self) -> zeroize::Zeroizing<String> {
        let mut octets = zeroize::Zeroizing::new([0u8; 32]);
        octets[..INTRO_SECRET_LEN].copy_from_slice(&self.secret);
        octets[INTRO_SECRET_LEN..]
            .copy_from_slice(&self.fingerprint[..INTRO_WORDS_FINGERPRINT_LEN]);
        let words = words::encode(&octets);
        let mut text =
            zeroize::Zeroizing::new(String::with_capacity(self.offer.len() + 1 + words.len()));
        text.push_str(&self.offer);
        text.push(' ');
        text.push_str(&words);
        text
    }
}

impl IntroWords {
    /// Read the words form: an offer name (an NDN URI, starting with `/`),
    /// then the words.
    pub fn parse(text: &str) -> Result<Self, words::WordsError> {
        let text = text.trim();
        let (offer, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let octets = words::decode(rest)?;
        let mut secret = [0u8; INTRO_SECRET_LEN];
        secret.copy_from_slice(&octets[..INTRO_SECRET_LEN]);
        let mut fingerprint = [0u8; INTRO_WORDS_FINGERPRINT_LEN];
        fingerprint.copy_from_slice(&octets[INTRO_SECRET_LEN..]);
        Ok(Self {
            offer: offer.to_owned(),
            secret,
            fingerprint,
        })
    }
}

/// A decoded `ndn-trust://` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustEnvelope {
    /// Adopt a trust context. At least one of `context_data` /
    /// `context_content` (inline), `fingerprint` (by reference) or, for a
    /// self-certifying namespace (`/user/<0xA1: …>`, whose name is its
    /// genesis root's fingerprint), `namespace` alone is present; see the
    /// crate docs.
    Anchor {
        /// The context namespace, as an NDN URI (e.g. `/home/bob`).
        namespace: Option<String>,
        /// SHA-256 of the root anchor's public key — the expected
        /// fingerprint the adopted context's signer must have.
        fingerprint: Option<[u8; ANCHOR_FINGERPRINT_LEN]>,
        /// The context version (the RDR `v=` component). A context fetched by
        /// name must be at least this version.
        version: Option<u64>,
        /// The **signed** context: the full NDN Data wire of
        /// `SignedTrustContext::sign_into_data` (named
        /// `/<ns>/32=trust-context/v=<version>`, signed by a context anchor).
        context_data: Option<Bytes>,
        /// Legacy **unsigned** `SignedTrustContext::encode_content()`. Decoded
        /// for old payloads (and `ndn-ctx:1:`); never adopted by default.
        context_content: Option<Bytes>,
    },
    /// NDNCERT enrollment invitation.
    Invite {
        ca_prefix: String,
        identity_namespace: String,
        token: String,
        ttl_secs: Option<u64>,
        /// SHA-256 of the CA's root anchor public key: the expected fingerprint.
        anchor_fingerprint: Option<[u8; ANCHOR_FINGERPRINT_LEN]>,
        /// The device name the inviter suggests for the invitee's device: a
        /// hint for its default name, not a constraint (the token is scoped
        /// to the identity namespace, not to one device).
        device: Option<String>,
    },
    /// A signed delegation plus the principal's public key needed to verify it.
    Delegation {
        signed_delegation: Bytes,
        principal_pubkey: Bytes,
    },
    /// A recovery bundle (public history; carries no private keys).
    Recovery { bundle: Bytes },
    /// A password-encrypted SafeBag and the key name it carries. A recovery
    /// kit also names the namespace the key recovers and the namespace's
    /// expected fingerprint when the kit was made or last refreshed (the root
    /// that signed the context then), so a device that holds no context of
    /// the namespace can adopt the right one before recovering; and, outside
    /// the sealed key (rewritten without the passphrase), the namespace's
    /// shortest lineage up to the kit's version (`lineage`, oldest first,
    /// its last the kit's version), when it was written, and the person's
    /// Hub's endpoints. All optional on the wire: a plain key-migration bag
    /// carries none of them.
    Bag {
        key_name: String,
        safebag: Bytes,
        namespace: Option<String>,
        fingerprint: Option<[u8; ANCHOR_FINGERPRINT_LEN]>,
        /// At most [`KIT_LINEAGE_MAX`] signed context Data wires, at most
        /// [`KIT_LINEAGE_OCTETS_MAX`] octets together.
        lineage: Vec<Bytes>,
        /// When `lineage` was written (Unix seconds).
        lineage_at: Option<u64>,
        /// At most [`KIT_ENDPOINTS_MAX`]: hints, proving nothing.
        endpoints: Vec<std::net::SocketAddr>,
    },
    /// An ephemeral scoped capability (pairing).
    Capability(Capability),
    /// A one-use offer of a folder (data layer).
    Intro(Introduction),
}

impl TrustEnvelope {
    /// The kind discriminator for this envelope.
    pub fn kind(&self) -> TrustKind {
        match self {
            TrustEnvelope::Anchor { .. } => TrustKind::Anchor,
            TrustEnvelope::Invite { .. } => TrustKind::Invite,
            TrustEnvelope::Delegation { .. } => TrustKind::Delegation,
            TrustEnvelope::Recovery { .. } => TrustKind::Recovery,
            TrustEnvelope::Bag { .. } => TrustKind::Bag,
            TrustEnvelope::Capability(_) => TrustKind::Capability,
            TrustEnvelope::Intro(_) => TrustKind::Intro,
        }
    }

    /// Encode to the canonical TLV container (the bytes base64url'd into a
    /// URI).
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(T_ENVELOPE, |w| {
            w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
            w.write_tlv(T_KIND, &[self.kind().code()]);
            w.write_nested(T_BODY, |w| self.encode_body(w));
        });
        w.finish()
    }

    fn encode_body(&self, w: &mut TlvWriter) {
        match self {
            TrustEnvelope::Anchor {
                namespace,
                fingerprint,
                version,
                context_data,
                context_content,
            } => {
                if let Some(ns) = namespace {
                    w.write_tlv(T_NAMESPACE, ns.as_bytes());
                }
                if let Some(fp) = fingerprint {
                    w.write_tlv(T_ANCHOR_FINGERPRINT, fp);
                }
                if let Some(v) = version {
                    w.write_tlv(T_U64_VERSION, &v.to_be_bytes());
                }
                if let Some(d) = context_data {
                    w.write_tlv(T_CONTEXT_DATA, d);
                }
                if let Some(c) = context_content {
                    w.write_tlv(T_WIRE, c);
                }
            }
            TrustEnvelope::Invite {
                ca_prefix,
                identity_namespace,
                token,
                ttl_secs,
                anchor_fingerprint,
                device,
            } => {
                w.write_tlv(T_CA_PREFIX, ca_prefix.as_bytes());
                w.write_tlv(T_ID_NAMESPACE, identity_namespace.as_bytes());
                w.write_tlv(T_TOKEN, token.as_bytes());
                if let Some(ttl) = ttl_secs {
                    w.write_tlv(T_TTL_SECS, &ttl.to_be_bytes());
                }
                if let Some(fp) = anchor_fingerprint {
                    w.write_tlv(T_ANCHOR_FINGERPRINT, fp);
                }
                if let Some(device) = device {
                    w.write_tlv(T_DEVICE_NAME, device.as_bytes());
                }
            }
            TrustEnvelope::Delegation {
                signed_delegation,
                principal_pubkey,
            } => {
                w.write_tlv(T_WIRE, signed_delegation);
                w.write_tlv(T_PRINCIPAL_PUBKEY, principal_pubkey);
            }
            TrustEnvelope::Recovery { bundle } => {
                w.write_tlv(T_WIRE, bundle);
            }
            TrustEnvelope::Bag {
                key_name,
                safebag,
                namespace,
                fingerprint,
                lineage,
                lineage_at,
                endpoints,
            } => {
                w.write_tlv(T_KEY_NAME, key_name.as_bytes());
                w.write_tlv(T_WIRE, safebag);
                if let Some(ns) = namespace {
                    w.write_tlv(T_NAMESPACE, ns.as_bytes());
                }
                if let Some(fp) = fingerprint {
                    w.write_tlv(T_ANCHOR_FINGERPRINT, fp);
                }
                for version in lineage {
                    w.write_tlv(T_KIT_LINEAGE, version);
                }
                if let Some(at) = lineage_at {
                    w.write_tlv(T_KIT_LINEAGE_AT, &at.to_be_bytes());
                }
                for endpoint in endpoints {
                    w.write_tlv(T_KIT_ENDPOINT, &endpoint_octets(*endpoint));
                }
            }
            TrustEnvelope::Capability(c) => {
                w.write_tlv(T_DIRECTION, &[c.direction.code()]);
                w.write_tlv(T_NAMESPACE, c.namespace.as_bytes());
                for p in &c.scope_patterns {
                    w.write_tlv(T_SCOPE_PATTERN, p.as_bytes());
                }
                w.write_tlv(T_TTL_SECS, &c.ttl_secs.to_be_bytes());
                if !c.nonce.is_empty() {
                    w.write_tlv(T_NONCE, &c.nonce);
                }
                if let Some(g) = &c.grant {
                    w.write_tlv(T_GRANT, g);
                }
            }
            TrustEnvelope::Intro(i) => {
                let namespace = i.namespace.as_deref().map(|s| uri_name(s, "namespace"));
                if let Some(ns) = &namespace {
                    w.write_nested(T_NAMESPACE_WIRE, |w| write_components(w, ns.components()));
                }
                w.write_tlv(T_ANCHOR_FINGERPRINT, &i.fingerprint);
                write_relative(
                    w,
                    T_OFFER_WIRE,
                    &uri_name(&i.offer, "offer"),
                    namespace.as_ref(),
                );
                w.write_tlv(T_SECRET, &i.secret);
                if let Some(hint) = &i.link_hint {
                    w.write_tlv(T_LINK_HINT, hint);
                }
                for r in &i.relays {
                    write_relative(w, T_RELAY_WIRE, &uri_name(r, "relay"), namespace.as_ref());
                }
            }
        }
    }

    /// Decode the TLV container (trust-envelope.md §6). An envelope over
    /// [`ENVELOPE_MAX`] is refused before it is copied or read.
    pub fn decode(wire: &[u8]) -> Result<Self, EnvelopeError> {
        check_envelope_len(wire.len())?;
        let mut outer = TlvReader::new(Bytes::copy_from_slice(wire));
        let (typ, body) = outer.read_tlv().map_err(|_| EnvelopeError::Truncated)?;
        if typ != T_ENVELOPE {
            return Err(EnvelopeError::BadTag(typ));
        }
        if !outer.is_empty() {
            return Err(EnvelopeError::Malformed("bytes after the envelope"));
        }

        let mut fmt: Option<u8> = None;
        let mut kind: Option<u8> = None;
        let mut body_bytes: Option<Bytes> = None;
        // Reported after the format version, so a newer format is refused as
        // such rather than by one of its new children.
        let mut unknown_critical: Option<u64> = None;
        let mut inner = TlvReader::new(body);
        while !inner.is_empty() {
            let (t, v) = inner.read_tlv().map_err(|_| EnvelopeError::Truncated)?;
            match t {
                T_FORMAT_VERSION => set_once(&mut fmt, one_byte(&v, "format version length")?)?,
                T_KIND => set_once(&mut kind, one_byte(&v, "kind length")?)?,
                T_BODY => set_once(&mut body_bytes, v)?,
                t if is_critical(t) => {
                    unknown_critical.get_or_insert(t);
                }
                _ => {} // non-critical: ignored (evolvability)
            }
        }

        let fmt = fmt.ok_or(EnvelopeError::MissingField("format version"))?;
        if fmt != FORMAT_VERSION {
            return Err(EnvelopeError::UnsupportedVersion(fmt));
        }
        if let Some(t) = unknown_critical {
            return Err(EnvelopeError::UnknownCritical(t));
        }
        let kind = TrustKind::from_code(kind.ok_or(EnvelopeError::MissingField("kind"))?)?;
        let body = body_bytes.ok_or(EnvelopeError::MissingField("body"))?;
        Self::decode_body(kind, body)
    }

    fn decode_body(kind: TrustKind, body: Bytes) -> Result<Self, EnvelopeError> {
        let mut version: Option<u64> = None;
        let mut wire: Option<Bytes> = None;
        let mut ca_prefix: Option<String> = None;
        let mut id_namespace: Option<String> = None;
        let mut token: Option<String> = None;
        let mut ttl_secs: Option<u64> = None;
        let mut principal_pubkey: Option<Bytes> = None;
        let mut key_name: Option<String> = None;
        let mut namespace: Option<String> = None;
        let mut scope_patterns: Vec<String> = Vec::new();
        let mut nonce: Option<Bytes> = None;
        let mut grant: Option<Bytes> = None;
        let mut direction: Option<u8> = None;
        let mut fingerprint: Option<[u8; ANCHOR_FINGERPRINT_LEN]> = None;
        let mut context_data: Option<Bytes> = None;
        let mut device: Option<String> = None;
        let mut offer: Option<String> = None;
        let mut secret: Option<[u8; INTRO_SECRET_LEN]> = None;
        let mut link_hint: Option<Bytes> = None;
        let mut offer_wire: Option<Bytes> = None;
        // Relays in the order they came, each as text (old links) or as a
        // relative name (the compact form).
        let mut relay_items: Vec<Result<String, Bytes>> = Vec::new();
        let mut lineage: Vec<Bytes> = Vec::new();
        let mut lineage_octets = 0usize;
        let mut lineage_at: Option<u64> = None;
        let mut endpoints: Vec<std::net::SocketAddr> = Vec::new();

        let fields = kind.body_fields();
        let mut r = TlvReader::new(body);
        while !r.is_empty() {
            let (t, v) = r.read_tlv().map_err(|_| EnvelopeError::Truncated)?;
            if !fields.contains(&t) {
                // Unknown here (a future field, or one another kind uses):
                // skipped unread if non-critical, refused if critical.
                if is_critical(t) {
                    return Err(EnvelopeError::UnknownCritical(t));
                }
                continue;
            }
            match t {
                T_U64_VERSION => set_once(&mut version, read_u64(&v)?)?,
                T_WIRE => set_once(&mut wire, v)?,
                T_CONTEXT_DATA => set_once(&mut context_data, v)?,
                T_CA_PREFIX => set_once(&mut ca_prefix, read_str(&v)?)?,
                T_ID_NAMESPACE => set_once(&mut id_namespace, read_str(&v)?)?,
                T_TOKEN => set_once(&mut token, read_str(&v)?)?,
                T_TTL_SECS => set_once(&mut ttl_secs, read_u64(&v)?)?,
                T_PRINCIPAL_PUBKEY => set_once(&mut principal_pubkey, v)?,
                T_KEY_NAME => set_once(&mut key_name, read_str(&v)?)?,
                T_NAMESPACE => set_once(&mut namespace, read_str(&v)?)?,
                T_SCOPE_PATTERN => {
                    if scope_patterns.len() == SCOPE_PATTERNS_MAX {
                        return Err(EnvelopeError::TooMany {
                            what: "scope patterns",
                            limit: SCOPE_PATTERNS_MAX,
                        });
                    }
                    scope_patterns.push(read_str(&v)?)
                }
                T_NONCE => set_once(&mut nonce, v)?,
                T_GRANT => set_once(&mut grant, v)?,
                T_DIRECTION => {
                    set_once(&mut direction, one_byte(&v, "capability direction length")?)?
                }
                T_ANCHOR_FINGERPRINT => set_once(
                    &mut fingerprint,
                    v.as_ref()
                        .try_into()
                        .map_err(|_| EnvelopeError::Malformed("anchor fingerprint length"))?,
                )?,
                T_DEVICE_NAME => set_once(&mut device, read_str(&v)?)?,
                T_OFFER => set_once(&mut offer, read_str(&v)?)?,
                T_OFFER_WIRE => set_once(&mut offer_wire, v)?,
                T_SECRET => set_once(
                    &mut secret,
                    v.as_ref()
                        .try_into()
                        .map_err(|_| EnvelopeError::Malformed("introduction secret length"))?,
                )?,
                T_LINK_HINT => {
                    if v.len() > LINK_HINT_MAX {
                        return Err(EnvelopeError::TooLarge {
                            what: "link hint",
                            len: v.len(),
                            limit: LINK_HINT_MAX,
                        });
                    }
                    set_once(&mut link_hint, v)?
                }
                T_RELAY_HINT | T_RELAY_WIRE => {
                    // Before the item is kept: what the relays copy of the
                    // namespace is bounded by how many there are.
                    if relay_items.len() == HINT_RELAYS_MAX {
                        return Err(EnvelopeError::TooMany {
                            what: "relays",
                            limit: HINT_RELAYS_MAX,
                        });
                    }
                    relay_items.push(if t == T_RELAY_HINT {
                        Ok(read_str(&v)?)
                    } else {
                        Err(v)
                    });
                }
                T_NAMESPACE_WIRE => {
                    check_name_len("introduction namespace", v.len())?;
                    set_once(&mut namespace, read_wire_name(v)?.to_string())?
                }
                T_KIT_LINEAGE => {
                    // Before the version is kept: what a kit makes a
                    // device hold is bounded by count and octets.
                    if lineage.len() == KIT_LINEAGE_MAX {
                        return Err(EnvelopeError::TooMany {
                            what: "kit lineage versions",
                            limit: KIT_LINEAGE_MAX,
                        });
                    }
                    lineage_octets += v.len();
                    if lineage_octets > KIT_LINEAGE_OCTETS_MAX {
                        return Err(EnvelopeError::TooLarge {
                            what: "kit lineage",
                            len: lineage_octets,
                            limit: KIT_LINEAGE_OCTETS_MAX,
                        });
                    }
                    lineage.push(v);
                }
                T_KIT_LINEAGE_AT => set_once(&mut lineage_at, read_u64(&v)?)?,
                T_KIT_ENDPOINT => {
                    if endpoints.len() == KIT_ENDPOINTS_MAX {
                        return Err(EnvelopeError::TooMany {
                            what: "kit endpoints",
                            limit: KIT_ENDPOINTS_MAX,
                        });
                    }
                    endpoints.push(read_endpoint(&v)?);
                }
                _ => unreachable!("every type in body_fields() has an arm"),
            }
        }

        let need = EnvelopeError::MissingField;
        Ok(match kind {
            TrustKind::Anchor => {
                // A namespace alone is a self-certifying one's link: the
                // name is its genesis root's fingerprint (`ndn_cert` judges
                // which namespaces that holds for).
                if wire.is_none()
                    && context_data.is_none()
                    && fingerprint.is_none()
                    && namespace.is_none()
                {
                    return Err(need("anchor content, fingerprint or namespace"));
                }
                TrustEnvelope::Anchor {
                    namespace,
                    fingerprint,
                    version,
                    context_data,
                    context_content: wire,
                }
            }
            TrustKind::Invite => TrustEnvelope::Invite {
                ca_prefix: ca_prefix.ok_or(need("ca prefix"))?,
                identity_namespace: id_namespace.ok_or(need("identity namespace"))?,
                token: token.ok_or(need("token"))?,
                ttl_secs,
                anchor_fingerprint: fingerprint,
                device,
            },
            TrustKind::Delegation => TrustEnvelope::Delegation {
                signed_delegation: wire.ok_or(need("delegation wire"))?,
                principal_pubkey: principal_pubkey.ok_or(need("principal pubkey"))?,
            },
            TrustKind::Recovery => TrustEnvelope::Recovery {
                bundle: wire.ok_or(need("recovery bundle"))?,
            },
            TrustKind::Bag => TrustEnvelope::Bag {
                key_name: key_name.ok_or(need("key name"))?,
                safebag: wire.ok_or(need("safebag"))?,
                namespace,
                fingerprint,
                lineage,
                lineage_at,
                endpoints,
            },
            TrustKind::Capability => TrustEnvelope::Capability(Capability {
                direction: CapDirection::from_code(direction.ok_or(need("direction"))?)?,
                namespace: namespace.ok_or(need("capability namespace"))?,
                scope_patterns,
                ttl_secs: ttl_secs.ok_or(need("capability ttl"))?,
                nonce: nonce.unwrap_or_default(),
                grant,
            }),
            TrustKind::Intro => {
                // Relative names resolve against the namespace, whichever form
                // carried it.
                let needs_base = offer_wire.is_some() || relay_items.iter().any(Result::is_err);
                let base = match (&namespace, needs_base) {
                    (Some(ns), true) => {
                        let base = ns.parse::<Name>().map_err(|_| {
                            EnvelopeError::Malformed("introduction namespace is not an NDN URI")
                        })?;
                        // Judged before any relative name copies it.
                        check_name_len("introduction namespace", wire_len(base.components()))?;
                        Some(base)
                    }
                    _ => None,
                };
                let offer = match (offer, offer_wire) {
                    (Some(_), Some(_)) => return Err(EnvelopeError::Malformed("repeated field")),
                    (Some(text), None) => text,
                    (None, Some(wire)) => resolve_relative("offer", &wire, base.as_ref())?,
                    (None, None) => return Err(need("offer")),
                };
                let relays = relay_items
                    .into_iter()
                    .map(|r| match r {
                        Ok(text) => Ok(text),
                        Err(wire) => resolve_relative("relay", &wire, base.as_ref()),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                TrustEnvelope::Intro(Introduction {
                    namespace,
                    fingerprint: fingerprint.ok_or(need("anchor fingerprint"))?,
                    offer,
                    secret: secret.ok_or(need("secret"))?,
                    link_hint,
                    relays,
                })
            }
        })
    }

    /// The canonical scannable URI: `ndn-trust://<kind>/<base64url(TLV)>`.
    pub fn to_uri(&self) -> String {
        format!(
            "{SCHEME}{}/{}",
            self.kind().as_str(),
            B64.encode(self.encode())
        )
    }

    /// The universal-link mirror: `https://<domain>/t/<kind>#<base64url(TLV)>`.
    /// The payload rides in the fragment, so it never reaches the web server.
    pub fn to_https_url(&self, domain: &str) -> String {
        format!(
            "{MIRROR_SCHEME}{domain}/t/{}#{}",
            self.kind().as_str(),
            B64.encode(self.encode())
        )
    }

    /// The URI to show as one QR code ([`qr::encode`]): [`to_uri`](Self::to_uri)
    /// when it fits [`qr::MAX_TEXT_LEN`]; for an inline anchor that does not,
    /// the same anchor by reference (namespace, expected fingerprint and
    /// version, no context: the adopting device fetches the context by name);
    /// for an introduction that does not, the same with as many of its
    /// relay hints, in order, as fit (at most [`HINT_RELAYS_MAX`], what a
    /// decoder takes; its link hint stays whole: its maker,
    /// which knows the encoding, offers a smaller one). `None` when none
    /// fits, for an introduction whose names fail
    /// [`Introduction::check`] (they cannot be written), and for one whose
    /// link hint is over [`LINK_HINT_MAX`] (a decoder refuses it).
    pub fn qr_uri(&self) -> Option<String> {
        if let TrustEnvelope::Intro(i) = self {
            if i.check().is_err()
                || i.link_hint
                    .as_ref()
                    .is_some_and(|h| h.len() > LINK_HINT_MAX)
            {
                return None;
            }
            if i.relays.len() > HINT_RELAYS_MAX {
                return TrustEnvelope::Intro(Introduction {
                    relays: i.relays[..HINT_RELAYS_MAX].to_vec(),
                    ..i.clone()
                })
                .qr_uri();
            }
        }
        let uri = self.to_uri();
        if uri.len() <= qr::MAX_TEXT_LEN {
            return Some(uri);
        }
        match self {
            TrustEnvelope::Anchor {
                namespace: Some(namespace),
                fingerprint: Some(fingerprint),
                version,
                ..
            } => {
                let by_reference = TrustEnvelope::Anchor {
                    namespace: Some(namespace.clone()),
                    fingerprint: Some(*fingerprint),
                    version: *version,
                    context_data: None,
                    context_content: None,
                }
                .to_uri();
                (by_reference.len() <= qr::MAX_TEXT_LEN).then_some(by_reference)
            }
            TrustEnvelope::Intro(intro) => (0..intro.relays.len()).rev().find_map(|keep| {
                let fewer = TrustEnvelope::Intro(Introduction {
                    relays: intro.relays[..keep].to_vec(),
                    ..intro.clone()
                })
                .to_uri();
                (fewer.len() <= qr::MAX_TEXT_LEN).then_some(fewer)
            }),
            _ => None,
        }
    }

    /// Parse any supported carriage: the `ndn-trust://<kind>/` scheme, the
    /// `https://<domain>/t/<kind>#` universal-link mirror, or the legacy
    /// `ndn-ctx:1:` inline-anchor form (parse-only; nothing emits it any
    /// more). The `<kind>` must be the kind of the TLV the URI carries.
    pub fn from_uri(s: &str) -> Result<Self, EnvelopeError> {
        let s = s.trim();

        if let Some(rest) = s.strip_prefix(LEGACY_ANCHOR_TAG) {
            let (ver, b64) = rest.split_once(':').ok_or(EnvelopeError::MalformedUri)?;
            // Decimal digits only (`u64::from_str` alone would take a `+`).
            if ver.is_empty() || !ver.bytes().all(|b| b.is_ascii_digit()) {
                return Err(EnvelopeError::MalformedUri);
            }
            let version = ver.parse().map_err(|_| EnvelopeError::MalformedUri)?;
            let content = decode_b64(b64)?;
            return Ok(TrustEnvelope::Anchor {
                namespace: None,
                fingerprint: None,
                version: Some(version),
                context_data: None,
                context_content: Some(Bytes::from(content)),
            });
        }

        let (token, b64) = if let Some(rest) = s.strip_prefix(SCHEME) {
            // <kind>/<b64>
            rest.split_once('/').ok_or(EnvelopeError::MalformedUri)?
        } else if let Some(rest) = s.strip_prefix(MIRROR_SCHEME) {
            // <domain>/t/<kind>#<b64>: an https URL with another path is not a
            // trust link at all.
            let (url, fragment) = match rest.split_once('#') {
                Some((url, fragment)) => (url, Some(fragment)),
                None => (rest, None),
            };
            let (domain, path) = url.split_once('/').unwrap_or((url, ""));
            let Some(token) = path.strip_prefix("t/").filter(|t| !t.contains(['/', '?'])) else {
                return Err(EnvelopeError::UnknownScheme);
            };
            if domain.is_empty() || domain.contains('?') {
                return Err(EnvelopeError::MalformedUri);
            }
            (token, fragment.ok_or(EnvelopeError::MalformedUri)?)
        } else {
            return Err(EnvelopeError::UnknownScheme);
        };

        let wire = decode_b64(b64)?;
        let envelope = Self::decode(&wire)?;
        if token != envelope.kind().as_str() {
            return Err(EnvelopeError::KindMismatch {
                uri: token.to_owned(),
                envelope: envelope.kind().as_str(),
            });
        }
        Ok(envelope)
    }
}

/// The NDN evolvability rule (Packet Format v0.3, TLV-TYPE): an unrecognized
/// type is critical when it is 31 or below, or odd.
fn is_critical(t: u64) -> bool {
    t <= 31 || t % 2 == 1
}

/// Store a field read once; a second occurrence is refused.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), EnvelopeError> {
    if slot.is_some() {
        return Err(EnvelopeError::Malformed("repeated field"));
    }
    *slot = Some(value);
    Ok(())
}

/// The name a URI names, for an introduction's field `what`.
///
/// # Panics
///
/// When `uri` is not a name: [`Introduction::check`] says so first.
fn uri_name(uri: &str, what: &str) -> Name {
    uri.parse().unwrap_or_else(|e| {
        panic!(
            "the introduction's {what} `{uri}` is not an NDN URI ({e}): \
             Introduction::check refuses it before it is encoded"
        )
    })
}

/// `components` as a Name's value: each one's type, length and value.
fn write_components(w: &mut TlvWriter, components: &[NameComponent]) {
    for c in components {
        w.write_tlv(c.typ, &c.value);
    }
}

/// `name` as a relative name under `tag`: one octet, how many of its leading
/// components `base` has the same (at most 255), then the others as a Name's
/// value. A self-certifying component is 34 octets here, not 96 characters of
/// escapes, and is not written again when `base` has it.
fn write_relative(w: &mut TlvWriter, tag: u64, name: &Name, base: Option<&Name>) {
    let shared = base.map_or(0, |b| {
        b.components()
            .iter()
            .zip(name.components())
            .take_while(|(a, b)| a == b)
            .count()
            .min(usize::from(u8::MAX))
    });
    w.write_nested(tag, |w| {
        w.write_raw(&[shared as u8]);
        write_components(w, &name.components()[shared..]);
    });
}

/// The Name a `NamespaceWire` value is: components, no outer Name TLV.
fn read_wire_name(value: Bytes) -> Result<Name, EnvelopeError> {
    Name::decode(value).map_err(|_| EnvelopeError::Malformed("introduction name is not a Name"))
}

/// How many octets `components` take as a Name's value: each one's type,
/// length and value.
fn wire_len<'a>(components: impl IntoIterator<Item = &'a NameComponent>) -> usize {
    components
        .into_iter()
        .map(|c| varu64_size(c.typ) + varu64_size(c.value.len() as u64) + c.value.len())
        .sum()
}

/// A name's wire form must fit a packet ([`NAME_WIRE_MAX`]); `what` is the
/// field, for the refusal.
fn check_name_len(what: &'static str, len: usize) -> Result<(), EnvelopeError> {
    if len > NAME_WIRE_MAX {
        return Err(EnvelopeError::TooLarge {
            what,
            len,
            limit: NAME_WIRE_MAX,
        });
    }
    Ok(())
}

/// The URI of the name a relative name stands for: its shared leading
/// components of `base` (the namespace), then its own. `what` is the field
/// (`"offer"`, `"relay"`), for a refusal. The sizes are judged before any text
/// is built: the value's own rest first, then the whole name, so a relative
/// name that shares a long namespace costs what the name it stands for may,
/// never more.
fn resolve_relative(
    what: &'static str,
    value: &Bytes,
    base: Option<&Name>,
) -> Result<String, EnvelopeError> {
    let (&shared, rest) = value.split_first().ok_or(EnvelopeError::Malformed(
        "relative name has no shared count",
    ))?;
    let shared = usize::from(shared);
    let prefix = match base {
        Some(base) if shared <= base.len() => &base.components()[..shared],
        None if shared == 0 => &[],
        _ => {
            return Err(EnvelopeError::Malformed(
                "relative name shares more than its namespace",
            ));
        }
    };
    check_name_len(what, rest.len())?;
    let tail = read_wire_name(value.slice(1..))?;
    check_name_len(what, wire_len(prefix) + rest.len())?;
    Ok(Name::from_components(prefix.iter().chain(tail.components()).cloned()).to_string())
}

/// An envelope of `len` octets must not be over [`ENVELOPE_MAX`].
fn check_envelope_len(len: usize) -> Result<(), EnvelopeError> {
    if len > ENVELOPE_MAX {
        return Err(EnvelopeError::TooLarge {
            what: "envelope",
            len,
            limit: ENVELOPE_MAX,
        });
    }
    Ok(())
}

/// The octets of a link's base64url payload. Its text is judged before it is
/// decoded: the longest text of an envelope of [`ENVELOPE_MAX`] octets, so a
/// link too long to hold one costs nothing and what decodes fits the limit.
fn decode_b64(text: &str) -> Result<Vec<u8>, EnvelopeError> {
    let text = text.trim();
    let limit = (ENVELOPE_MAX * 4).div_ceil(3);
    if text.len() > limit {
        return Err(EnvelopeError::TooLarge {
            what: "link text",
            len: text.len(),
            limit,
        });
    }
    B64.decode(text).map_err(|_| EnvelopeError::BadBase64)
}

/// A one-byte field value; any other length is refused.
fn one_byte(v: &[u8], what: &'static str) -> Result<u8, EnvelopeError> {
    match v {
        [b] => Ok(*b),
        _ => Err(EnvelopeError::Malformed(what)),
    }
}

fn read_str(b: &[u8]) -> Result<String, EnvelopeError> {
    String::from_utf8(b.to_vec()).map_err(|_| EnvelopeError::Malformed("non-utf8 string field"))
}

/// An endpoint as a kit carries it: the address's octets (4 or 16), then
/// the port (2, big-endian), as a `NodeEndpoint` is.
fn endpoint_octets(e: std::net::SocketAddr) -> Vec<u8> {
    let mut out = match e.ip() {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    out.extend_from_slice(&e.port().to_be_bytes());
    out
}

fn read_endpoint(b: &[u8]) -> Result<std::net::SocketAddr, EnvelopeError> {
    let ip: std::net::IpAddr = match b.len() {
        6 => <[u8; 4]>::try_from(&b[..4]).expect("4 octets").into(),
        18 => <[u8; 16]>::try_from(&b[..16]).expect("16 octets").into(),
        _ => return Err(EnvelopeError::Malformed("kit endpoint length")),
    };
    let port = u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]]);
    Ok(std::net::SocketAddr::new(ip, port))
}

fn read_u64(b: &[u8]) -> Result<u64, EnvelopeError> {
    if b.is_empty() || b.len() > 8 {
        return Err(EnvelopeError::Malformed("u64 field length"));
    }
    let mut buf = [0u8; 8];
    buf[8 - b.len()..].copy_from_slice(b);
    Ok(u64::from_be_bytes(buf))
}

/// Errors decoding a trust envelope.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("not a recognized trust-envelope URI scheme")]
    UnknownScheme,
    #[error("malformed trust-envelope URI")]
    MalformedUri,
    #[error("invalid base64url payload")]
    BadBase64,
    #[error("truncated TLV")]
    Truncated,
    #[error("unexpected outer TLV tag {0:#x}")]
    BadTag(u64),
    #[error("unsupported envelope format version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown kind code {0}")]
    UnknownKind(u8),
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("malformed field: {0}")]
    Malformed(&'static str),
    #[error("unrecognized critical TLV type {0:#x}")]
    UnknownCritical(u64),
    #[error("the link says it is a {uri:?} link, but it carries a {envelope} envelope")]
    KindMismatch { uri: String, envelope: &'static str },
    #[error(
        "the {what} is {len} octets, over the limit of {limit}: a trust link this large is not one \
         a device made; ask the sender for a new link or code"
    )]
    TooLarge {
        what: &'static str,
        len: usize,
        limit: usize,
    },
    #[error(
        "the link carries more than {limit} {what}: a trust link with so many is not one a \
         device made; ask the sender for a new link or code"
    )]
    TooMany { what: &'static str, limit: usize },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(e: &TrustEnvelope) {
        let bytes = e.encode();
        assert_eq!(&TrustEnvelope::decode(&bytes).unwrap(), e, "TLV round-trip");
        let uri = e.to_uri();
        assert!(uri.starts_with(SCHEME));
        assert_eq!(&TrustEnvelope::from_uri(&uri).unwrap(), e, "URI round-trip");
    }

    #[test]
    fn anchor_round_trips_and_matches_kind() {
        let e = TrustEnvelope::Anchor {
            namespace: None,
            fingerprint: None,
            version: Some(7),
            context_data: None,
            context_content: Some(Bytes::from_static(b"\x07\x14ctx-wire-bytes")),
        };
        assert_eq!(e.kind(), TrustKind::Anchor);
        round_trip(&e);
        // By reference (namespace + expected fingerprint), and both forms at once.
        round_trip(&TrustEnvelope::Anchor {
            namespace: Some("/home/bob".into()),
            fingerprint: Some([0xAB; ANCHOR_FINGERPRINT_LEN]),
            version: None,
            context_data: None,
            context_content: None,
        });
        round_trip(&TrustEnvelope::Anchor {
            namespace: Some("/home/bob".into()),
            fingerprint: Some([0xAB; ANCHOR_FINGERPRINT_LEN]),
            version: Some(1),
            context_data: None,
            context_content: Some(Bytes::from_static(b"ctx")),
        });
    }

    #[test]
    fn signed_context_data_round_trips_alone() {
        // The signed form carries the Data wire in its own TLV and needs no
        // legacy content alongside it.
        let e = TrustEnvelope::Anchor {
            namespace: Some("/home/bob".into()),
            fingerprint: Some([0xCD; ANCHOR_FINGERPRINT_LEN]),
            version: Some(1),
            context_data: Some(Bytes::from_static(b"\x06\x03abc")),
            context_content: None,
        };
        round_trip(&e);
        let TrustEnvelope::Anchor {
            context_data,
            context_content,
            ..
        } = TrustEnvelope::decode(&e.encode()).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(context_data.as_deref(), Some(&b"\x06\x03abc"[..]));
        assert_eq!(
            context_content, None,
            "signed Data is not decoded as legacy content"
        );
    }

    /// An anchor names something to adopt: inline content, a fingerprint, or
    /// a namespace alone (a self-certifying one's link; `ndn_cert` refuses
    /// a namespace alone of any other kind).
    #[test]
    fn anchor_needs_content_fingerprint_or_namespace() {
        let nothing = TrustEnvelope::Anchor {
            namespace: None,
            fingerprint: None,
            version: Some(1),
            context_data: None,
            context_content: None,
        };
        assert_eq!(
            TrustEnvelope::decode(&nothing.encode()),
            Err(EnvelopeError::MissingField(
                "anchor content, fingerprint or namespace"
            ))
        );
        let named = TrustEnvelope::Anchor {
            namespace: Some("/home/bob".into()),
            fingerprint: None,
            version: Some(1),
            context_data: None,
            context_content: None,
        };
        assert_eq!(TrustEnvelope::decode(&named.encode()), Ok(named));
    }

    #[test]
    fn short_fingerprint_is_malformed() {
        let mut w = TlvWriter::new();
        w.write_nested(T_ENVELOPE, |w| {
            w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
            w.write_tlv(T_KIND, &[TrustKind::Anchor.code()]);
            w.write_nested(T_BODY, |w| w.write_tlv(T_ANCHOR_FINGERPRINT, &[1, 2, 3]));
        });
        assert_eq!(
            TrustEnvelope::decode(&w.finish()),
            Err(EnvelopeError::Malformed("anchor fingerprint length"))
        );
    }

    #[test]
    fn invite_round_trips_with_and_without_optionals() {
        round_trip(&TrustEnvelope::Invite {
            ca_prefix: "/ndn".into(),
            identity_namespace: "/ndn/mobile".into(),
            token: "a1b2c3d4e5f6".into(),
            ttl_secs: Some(3600),
            anchor_fingerprint: Some([0x11; ANCHOR_FINGERPRINT_LEN]),
            device: Some("living-room-tv".into()),
        });
        round_trip(&TrustEnvelope::Invite {
            ca_prefix: "/ndn".into(),
            identity_namespace: "/ndn/mobile".into(),
            token: "tok".into(),
            ttl_secs: None,
            anchor_fingerprint: None,
            device: None,
        });
    }

    /// The device-name hint is non-critical: a reader that does not know it
    /// skips it and still reads the invite.
    #[test]
    fn the_device_hint_is_non_critical() {
        assert!(!is_critical(T_DEVICE_NAME));
    }

    #[test]
    fn delegation_recovery_bag_round_trip() {
        round_trip(&TrustEnvelope::Delegation {
            signed_delegation: Bytes::from_static(b"signed-delegation-wire"),
            principal_pubkey: Bytes::from_static(&[1, 2, 3, 4]),
        });
        round_trip(&TrustEnvelope::Recovery {
            bundle: Bytes::from_static(b"recovery-bundle-history"),
        });
        round_trip(&TrustEnvelope::Bag {
            key_name: "/ndn/mobile/alice/KEY/18b5e7d515966f90".into(),
            safebag: Bytes::from_static(b"\x80\x10encrypted-safebag"),
            namespace: None,
            fingerprint: None,
            lineage: Vec::new(),
            lineage_at: None,
            endpoints: Vec::new(),
        });
        round_trip(&TrustEnvelope::Bag {
            key_name: "/home/bob/KEY/r0011223344556677".into(),
            safebag: Bytes::from_static(b"\x80\x10encrypted-safebag"),
            namespace: Some("/home/bob".into()),
            fingerprint: Some([7; ANCHOR_FINGERPRINT_LEN]),
            lineage: vec![
                Bytes::from_static(b"version-1-data"),
                Bytes::from_static(b"version-9-data"),
            ],
            lineage_at: Some(1_765_000_000),
            endpoints: vec![
                "192.0.2.10:6363".parse().unwrap(),
                "[2001:db8::10]:6363".parse().unwrap(),
            ],
        });
    }

    /// A kit file's lineage and endpoints are bounded when read: one version
    /// or endpoint over the count, or lineage octets over the bound, is
    /// refused before it is kept.
    #[test]
    fn a_kit_bags_lineage_and_endpoints_are_bounded() {
        let bag = |lineage: Vec<Bytes>, endpoints: Vec<std::net::SocketAddr>| {
            TrustEnvelope::Bag {
                key_name: "/home/bob/KEY/r0011223344556677".into(),
                safebag: Bytes::from_static(b"\x80\x10encrypted-safebag"),
                namespace: Some("/home/bob".into()),
                fingerprint: None,
                lineage,
                lineage_at: None,
                endpoints,
            }
            .encode()
        };
        let versions = |n: usize, len: usize| vec![Bytes::from(vec![7u8; len]); n];
        let eps = |n: u8| {
            (1..=n)
                .map(|i| std::net::SocketAddr::from(([10, 0, 0, i], 6363)))
                .collect::<Vec<_>>()
        };
        assert!(TrustEnvelope::decode(&bag(versions(KIT_LINEAGE_MAX, 100), eps(8))).is_ok());
        assert!(matches!(
            TrustEnvelope::decode(&bag(versions(KIT_LINEAGE_MAX + 1, 100), Vec::new())),
            Err(EnvelopeError::TooMany { .. })
        ));
        assert!(matches!(
            TrustEnvelope::decode(&bag(
                versions(4, KIT_LINEAGE_OCTETS_MAX / 4 + 1),
                Vec::new()
            )),
            Err(EnvelopeError::TooLarge { .. })
        ));
        assert!(matches!(
            TrustEnvelope::decode(&bag(Vec::new(), eps(9))),
            Err(EnvelopeError::TooMany { .. })
        ));
    }

    #[test]
    fn capability_request_and_grant_round_trip() {
        round_trip(&TrustEnvelope::Capability(Capability {
            direction: CapDirection::Request,
            namespace: "/work/acme/dashboard".into(),
            scope_patterns: vec!["/work/acme/<**rest>".into()],
            ttl_secs: 300,
            nonce: Bytes::from_static(&[9, 9, 9, 9]),
            grant: None,
        }));
        round_trip(&TrustEnvelope::Capability(Capability {
            direction: CapDirection::Grant,
            namespace: "/work/acme/dashboard".into(),
            scope_patterns: vec![],
            ttl_secs: 300,
            nonce: Bytes::new(),
            grant: Some(Bytes::from_static(b"operator-certificate-data-wire")),
        }));
    }

    #[test]
    fn legacy_ndn_ctx_parses_as_anchor() {
        // ndn-ctx:1:<ver>:<b64url(content)>
        let content = b"\x07\x10legacy-context!!";
        let b64 = B64.encode(content);
        let s = format!("ndn-ctx:1:42:{b64}");
        let e = TrustEnvelope::from_uri(&s).unwrap();
        assert_eq!(
            e,
            TrustEnvelope::Anchor {
                namespace: None,
                fingerprint: None,
                version: Some(42),
                context_data: None,
                context_content: Some(Bytes::from_static(content)),
            }
        );
    }

    #[test]
    fn https_mirror_uses_the_fragment() {
        let e = TrustEnvelope::Invite {
            ca_prefix: "/ndn".into(),
            identity_namespace: "/ndn/mobile".into(),
            token: "tok123".into(),
            ttl_secs: Some(900),
            anchor_fingerprint: None,
            device: None,
        };
        let b64 = B64.encode(e.encode());
        let mirror = e.to_https_url("join.example");
        assert_eq!(mirror, format!("https://join.example/t/invite#{b64}"));
        assert_eq!(TrustEnvelope::from_uri(&mirror).unwrap(), e);
    }

    #[test]
    fn unknown_scheme_and_bad_payload_are_errors() {
        assert_eq!(
            TrustEnvelope::from_uri("https://example.com/login"),
            Err(EnvelopeError::UnknownScheme)
        );
        assert_eq!(
            TrustEnvelope::from_uri("ndn-trust://invite/!!!not-base64!!!"),
            Err(EnvelopeError::BadBase64)
        );
    }

    /// An envelope from hand-written children.
    fn raw(children: impl FnOnce(&mut TlvWriter)) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(T_ENVELOPE, children);
        w.finish()
    }

    /// A fingerprint-only anchor whose body also carries `extra`.
    fn anchor_with(extra: impl FnOnce(&mut TlvWriter)) -> Bytes {
        raw(|w| {
            w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
            w.write_tlv(T_KIND, &[TrustKind::Anchor.code()]);
            w.write_nested(T_BODY, |w| {
                w.write_tlv(T_ANCHOR_FINGERPRINT, &[1; ANCHOR_FINGERPRINT_LEN]);
                extra(w);
            });
        })
    }

    fn recovery_uri(token: &str) -> String {
        let wire = TrustEnvelope::Recovery {
            bundle: Bytes::from_static(b"\xb0\x0b"),
        }
        .encode();
        format!("ndn-trust://{token}/{}", B64.encode(wire))
    }

    #[test]
    fn bytes_after_the_envelope_are_refused() {
        let mut wire = anchor_with(|_| {}).to_vec();
        assert!(TrustEnvelope::decode(&wire).is_ok());
        wire.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(
            TrustEnvelope::decode(&wire),
            Err(EnvelopeError::Malformed("bytes after the envelope"))
        );
    }

    /// Unknown types follow the NDN critical rule, in the envelope and in the
    /// body, and a field of another kind counts as unknown.
    #[test]
    fn unknown_types_follow_the_critical_rule() {
        assert!(TrustEnvelope::decode(&anchor_with(|w| w.write_tlv(0x0490, b"x"))).is_ok());
        assert_eq!(
            TrustEnvelope::decode(&anchor_with(|w| w.write_tlv(0x0491, b"x"))),
            Err(EnvelopeError::UnknownCritical(0x0491))
        );
        // Token (0x0485, odd) belongs to invites: critical inside an anchor.
        assert_eq!(
            TrustEnvelope::decode(&anchor_with(|w| w.write_tlv(T_TOKEN, b"t"))),
            Err(EnvelopeError::UnknownCritical(T_TOKEN))
        );
        // Envelope children.
        let child = |t: u64| {
            raw(|w| {
                w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
                w.write_tlv(T_KIND, &[TrustKind::Recovery.code()]);
                w.write_tlv(t, b"x");
                w.write_nested(T_BODY, |w| w.write_tlv(T_WIRE, b"b"));
            })
        };
        assert!(TrustEnvelope::decode(&child(0x0476)).is_ok());
        assert_eq!(
            TrustEnvelope::decode(&child(0x0477)),
            Err(EnvelopeError::UnknownCritical(0x0477))
        );
        assert_eq!(
            TrustEnvelope::decode(&child(0x07)),
            Err(EnvelopeError::UnknownCritical(0x07))
        );
        // A non-critical field of another kind is skipped unread: a 31-byte
        // AnchorFingerprint (0x048E) inside a delegation.
        let delegation = raw(|w| {
            w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
            w.write_tlv(T_KIND, &[TrustKind::Delegation.code()]);
            w.write_nested(T_BODY, |w| {
                w.write_tlv(T_WIRE, b"d");
                w.write_tlv(T_PRINCIPAL_PUBKEY, b"k");
                w.write_tlv(T_ANCHOR_FINGERPRINT, &[0; 31]);
            });
        });
        assert!(TrustEnvelope::decode(&delegation).is_ok());
    }

    /// A newer format is refused as such, whatever its new children.
    #[test]
    fn newer_format_is_refused_before_its_children() {
        let wire = raw(|w| {
            w.write_tlv(T_FORMAT_VERSION, &[2]);
            w.write_tlv(T_KIND, &[TrustKind::Anchor.code()]);
            w.write_tlv(0x0479, b"new");
        });
        assert_eq!(
            TrustEnvelope::decode(&wire),
            Err(EnvelopeError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn one_byte_fields_must_be_one_byte() {
        for (value, error) in [
            (&[1u8, 0][..], "format version length"),
            (&[][..], "format version length"),
        ] {
            let wire = raw(|w| {
                w.write_tlv(T_FORMAT_VERSION, value);
                w.write_tlv(T_KIND, &[TrustKind::Recovery.code()]);
                w.write_nested(T_BODY, |w| w.write_tlv(T_WIRE, b"b"));
            });
            assert_eq!(
                TrustEnvelope::decode(&wire),
                Err(EnvelopeError::Malformed(error))
            );
        }
        let wire = raw(|w| {
            w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
            w.write_tlv(T_KIND, &[TrustKind::Recovery.code(), 0]);
            w.write_nested(T_BODY, |w| w.write_tlv(T_WIRE, b"b"));
        });
        assert_eq!(
            TrustEnvelope::decode(&wire),
            Err(EnvelopeError::Malformed("kind length"))
        );
        let capability = |direction: &[u8]| {
            raw(|w| {
                w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
                w.write_tlv(T_KIND, &[TrustKind::Capability.code()]);
                w.write_nested(T_BODY, |w| {
                    w.write_tlv(T_DIRECTION, direction);
                    w.write_tlv(T_NAMESPACE, b"/work");
                    w.write_tlv(T_TTL_SECS, &300u64.to_be_bytes());
                });
            })
        };
        assert!(TrustEnvelope::decode(&capability(&[1])).is_ok());
        assert_eq!(
            TrustEnvelope::decode(&capability(&[1, 5])),
            Err(EnvelopeError::Malformed("capability direction length"))
        );
    }

    #[test]
    fn repeated_fields_are_refused_except_scope_patterns() {
        let twice = anchor_with(|w| {
            w.write_tlv(T_NAMESPACE, b"/a");
            w.write_tlv(T_NAMESPACE, b"/b");
        });
        assert_eq!(
            TrustEnvelope::decode(&twice),
            Err(EnvelopeError::Malformed("repeated field"))
        );
        let kind_twice = raw(|w| {
            w.write_tlv(T_FORMAT_VERSION, &[FORMAT_VERSION]);
            w.write_tlv(T_KIND, &[TrustKind::Recovery.code()]);
            w.write_tlv(T_KIND, &[TrustKind::Recovery.code()]);
            w.write_nested(T_BODY, |w| w.write_tlv(T_WIRE, b"b"));
        });
        assert_eq!(
            TrustEnvelope::decode(&kind_twice),
            Err(EnvelopeError::Malformed("repeated field"))
        );
        let c = Capability {
            direction: CapDirection::Request,
            namespace: "/work/acme".into(),
            scope_patterns: vec!["/work/acme/a".into(), "/work/acme/b".into()],
            ttl_secs: 60,
            nonce: Bytes::from_static(&[3; CAPABILITY_NONCE_LEN]),
            grant: None,
        };
        round_trip(&TrustEnvelope::Capability(c));
    }

    #[test]
    fn uri_kind_must_match_the_envelope() {
        assert!(TrustEnvelope::from_uri(&recovery_uri("recovery")).is_ok());
        for token in ["anchor", "", "Recovery"] {
            assert_eq!(
                TrustEnvelope::from_uri(&recovery_uri(token)),
                Err(EnvelopeError::KindMismatch {
                    uri: token.into(),
                    envelope: "recovery",
                }),
                "{token:?}"
            );
        }
        let payload = recovery_uri("recovery")
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();
        assert!(matches!(
            TrustEnvelope::from_uri(&format!("https://x.example/t/bag#{payload}")),
            Err(EnvelopeError::KindMismatch { .. })
        ));
    }

    /// The mirror is `https://<domain>/t/<kind>#<payload>`, nothing looser.
    #[test]
    fn mirror_is_https_with_the_t_kind_path() {
        let payload = recovery_uri("recovery")
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();
        let ok = |s: String| assert!(TrustEnvelope::from_uri(&s).is_ok(), "{s}");
        ok(format!("https://join.example/t/recovery#{payload}"));
        ok(format!("https://join.example:8443/t/recovery#{payload}"));
        let err =
            |s: String, e: EnvelopeError| assert_eq!(TrustEnvelope::from_uri(&s), Err(e), "{s}");
        err(
            format!("http://x/t/recovery#{payload}"),
            EnvelopeError::UnknownScheme,
        );
        err(
            format!("https://x/recovery#{payload}"),
            EnvelopeError::UnknownScheme,
        );
        err(
            format!("https://x/a/t/recovery#{payload}"),
            EnvelopeError::UnknownScheme,
        );
        err(
            format!("https://x/t/recovery/y#{payload}"),
            EnvelopeError::UnknownScheme,
        );
        err(
            format!("https://x/t/recovery?q=1#{payload}"),
            EnvelopeError::UnknownScheme,
        );
        err(
            format!("https://x/y#/t/recovery{payload}"),
            EnvelopeError::UnknownScheme,
        );
        err("https://x/t/recovery".into(), EnvelopeError::MalformedUri);
        err(
            format!("https:///t/recovery#{payload}"),
            EnvelopeError::MalformedUri,
        );
    }

    #[test]
    fn legacy_version_is_decimal_digits_only() {
        assert!(TrustEnvelope::from_uri("ndn-ctx:1:42:Y3R4").is_ok());
        for bad in [
            "ndn-ctx:1:+42:Y3R4",
            "ndn-ctx:1::Y3R4",
            "ndn-ctx:1:-1:Y3R4",
            "ndn-ctx:1: 42:Y3R4",
        ] {
            assert_eq!(
                TrustEnvelope::from_uri(bad),
                Err(EnvelopeError::MalformedUri),
                "{bad}"
            );
        }
    }

    fn intro(relays: usize) -> Introduction {
        Introduction {
            namespace: Some("/home/alice".into()),
            fingerprint: [0xA5; ANCHOR_FINGERPRINT_LEN],
            offer: "/home/alice/laptop/keyword=log/home/alice/keyword=data/notes/seq=12".into(),
            secret: [0x3C; INTRO_SECRET_LEN],
            link_hint: None,
            relays: (0..relays)
                .map(|i| format!("/community/node/relay-{i:04}"))
                .collect(),
        }
    }

    /// An introduction round-trips as a link; its words carry the offer, the
    /// whole secret and the fingerprint's first half; its Debug hides the
    /// secret.
    #[test]
    fn an_introduction_round_trips_as_a_link_and_as_words() {
        let i = intro(2);
        round_trip(&TrustEnvelope::Intro(i.clone()));
        round_trip(&TrustEnvelope::Intro(Introduction {
            namespace: None,
            relays: Vec::new(),
            ..i.clone()
        }));
        // A link hint rides as the octets it was given, whatever they are.
        round_trip(&TrustEnvelope::Intro(Introduction {
            link_hint: Some(Bytes::from_static(&[0x01, 0x02, 0xFF])),
            ..i.clone()
        }));
        let words = IntroWords::parse(&i.to_words()).unwrap();
        assert_eq!(words.offer, i.offer);
        assert_eq!(words.secret, i.secret);
        assert_eq!(
            words.fingerprint[..],
            i.fingerprint[..INTRO_WORDS_FINGERPRINT_LEN]
        );
        assert!(!format!("{:?}", TrustEnvelope::Intro(i.clone())).contains("60, 60"));
        assert!(!format!("{words:?}").contains("60, 60"));
    }

    /// An introduction without its secret or offer, or with a secret of
    /// another length, is refused.
    #[test]
    fn an_introduction_missing_a_field_is_refused() {
        let full = TrustEnvelope::Intro(intro(0)).encode();
        let mut r = TlvReader::new(full);
        let (_, envelope) = r.read_tlv().unwrap();
        let mut parts = TlvReader::new(envelope);
        let mut body = None;
        while !parts.is_empty() {
            let (t, v) = parts.read_tlv().unwrap();
            if t == T_BODY {
                body = Some(v);
            }
        }
        let body = body.unwrap();
        for (drop, why) in [(T_SECRET, "secret"), (T_OFFER_WIRE, "offer")] {
            let mut w = TlvWriter::new();
            let mut fields = TlvReader::new(body.clone());
            while !fields.is_empty() {
                let (t, v) = fields.read_tlv().unwrap();
                if t != drop {
                    w.write_tlv(t, &v);
                }
            }
            let without = w.finish();
            assert_eq!(
                TrustEnvelope::decode_body(TrustKind::Intro, without),
                Err(EnvelopeError::MissingField(why))
            );
        }
        let mut w = TlvWriter::new();
        w.write_tlv(T_ANCHOR_FINGERPRINT, &[0xA5; ANCHOR_FINGERPRINT_LEN]);
        w.write_tlv(T_OFFER, b"/a/32=log/a/32=data/f/seq=1");
        w.write_tlv(T_SECRET, &[1; INTRO_SECRET_LEN - 1]);
        assert_eq!(
            TrustEnvelope::decode_body(TrustKind::Intro, w.finish()),
            Err(EnvelopeError::Malformed("introduction secret length"))
        );
    }

    /// An introduction too long for one QR keeps the relay hints that fit,
    /// in order; its secret, offer and fingerprint are never dropped.
    #[test]
    fn an_introduction_too_long_for_one_qr_drops_relay_hints_only() {
        let many = TrustEnvelope::Intro(intro(200));
        assert!(many.to_uri().len() > qr::MAX_TEXT_LEN);
        let shown = many.qr_uri().unwrap();
        assert!(shown.len() <= qr::MAX_TEXT_LEN);
        let TrustEnvelope::Intro(kept) = TrustEnvelope::from_uri(&shown).unwrap() else {
            panic!("an introduction");
        };
        assert!(!kept.relays.is_empty() && kept.relays.len() < 200);
        assert_eq!(kept.relays[..], intro(200).relays[..kept.relays.len()]);
        assert_eq!(
            Introduction {
                relays: Vec::new(),
                ..kept
            },
            intro(0)
        );
    }

    /// A link hint stays while relay hints go: the relays are dropped first,
    /// all of them, before the hint is judged too big.
    #[test]
    fn an_introduction_too_long_for_one_qr_keeps_its_link_hint_and_drops_relays_first() {
        let hint = Bytes::from(vec![0x5A; 200]);
        let with = |relays| Introduction {
            link_hint: Some(hint.clone()),
            ..intro(relays)
        };
        let many = TrustEnvelope::Intro(with(200));
        assert!(many.to_uri().len() > qr::MAX_TEXT_LEN);
        let TrustEnvelope::Intro(kept) = TrustEnvelope::from_uri(&many.qr_uri().unwrap()).unwrap()
        else {
            panic!("an introduction");
        };
        assert_eq!(kept.link_hint, Some(hint));
        assert!(kept.relays.len() < 200);
        // A hint no QR can hold beside the secret is not trimmed here: the
        // data layer, which knows its encoding, offers a smaller one.
        let huge = TrustEnvelope::Intro(Introduction {
            link_hint: Some(Bytes::from(vec![0x5A; 4000])),
            ..intro(0)
        });
        assert_eq!(huge.qr_uri(), None);
    }

    /// What `qr_uri` shows, a decoder takes: at most `HINT_RELAYS_MAX`
    /// relays, and no link hint over `LINK_HINT_MAX` (none is shown).
    #[test]
    fn what_qr_uri_shows_decodes() {
        let many = TrustEnvelope::Intro(intro(HINT_RELAYS_MAX + 12));
        assert!(many.to_uri().len() <= qr::MAX_TEXT_LEN, "it would fit a QR");
        assert!(matches!(
            TrustEnvelope::from_uri(&many.to_uri()),
            Err(EnvelopeError::TooMany { .. })
        ));
        let TrustEnvelope::Intro(kept) = TrustEnvelope::from_uri(&many.qr_uri().unwrap()).unwrap()
        else {
            panic!("an introduction");
        };
        assert_eq!(kept.relays[..], intro(HINT_RELAYS_MAX).relays[..]);

        let big_hint = TrustEnvelope::Intro(Introduction {
            link_hint: Some(Bytes::from(vec![0x5A; LINK_HINT_MAX + 1])),
            ..intro(0)
        });
        assert!(
            big_hint.to_uri().len() <= qr::MAX_TEXT_LEN,
            "it would fit a QR"
        );
        assert_eq!(big_hint.qr_uri(), None, "but no decoder takes it");
    }

    /// A reader that knows no link hint (an even type) skips it; the type is
    /// not read by another kind.
    #[test]
    fn a_link_hint_is_ignored_by_kinds_that_do_not_read_it() {
        let mut w = TlvWriter::new();
        w.write_tlv(T_LINK_HINT, b"x");
        w.write_tlv(T_NAMESPACE, b"/user/abc");
        let body = w.finish();
        assert!(matches!(
            TrustEnvelope::decode_body(TrustKind::Anchor, body),
            Ok(TrustEnvelope::Anchor { .. })
        ));
    }
}

#[cfg(test)]
mod compact_tests;
