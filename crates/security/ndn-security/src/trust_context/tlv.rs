//! TLV constants for the [`SignedTrustContext`](super::SignedTrustContext) wire object.
//!
//! Provisional block `0x0410–0x041F` in the app-defined range (`>= 0x0400`),
//! above `ndn-packet`'s `REFLEXIVE_NAME = 0x0402` with `0x0403–0x040F` as
//! headroom (of which [`CUT_TIP`] 0x0404, [`CUT_TIP_DIGEST`] 0x0406 and
//! [`CUT_LOST_AT`] 0x040A are sub-TLVs of a [`REVOCATION_CUT`], and
//! [`ENC_GRANT`] 0x0408, [`ENC_WRAP`] 0x0409, [`ENC_DELIVERY`] 0x040C
//! and [`ENC_OLDER`] 0x040D
//! carry the person encryption key's grants and delivery keys, and
//! [`STOOD_BEFORE`] 0x040E names the list of what stood before), continued
//! in `0x0420–0x042F` once every even number of the
//! first block was taken ([`ADVERTISED_RELAY`] and its sub-TLVs). Not LP
//! (`0x500`), not management (`0xD0`), not NDNCERT (`0x81–0xAF`). Flagged
//! for a future NDN TLV-registry submission.
//!
//! # Criticality parity
//!
//! ndn-cxx's evolvability rule (`tlv.hpp::isCriticalType`) is
//! `type <= 31 || (type & 0x01)` — for our range, **odd = critical**
//! (must-understand) and **even = non-critical** (an old node may skip it).
//! Numbers are assigned so a node on an older build degrades correctly when it
//! meets a newer context:
//!
//! - Must-understand → **odd**: [`ANCHOR_SET`], [`TRUST_SCHEMA_BLOB`],
//!   [`SCHEMA_FORMAT`], [`SCHEMA_BODY`]. Without the anchors or schema a
//!   context is meaningless, so a node that can't parse them must reject it.
//! - Additive → **even**: [`CA_ENDPOINT`], [`ENROLLMENT_HINT`],
//!   [`REVOCATION`], [`KEY_ROLE`], [`LINK_POLICY`], [`ADVERTISED_RELAY`],
//!   [`REVOCATION_CUT`] (with [`CUT_KEY_DIGEST`], [`CUT_MANIFEST`], [`CUT_LOST_AT`] and [`CUT_TIP`]),
//!   [`DATA_REQUIRES_CUT`], [`STOOD_BEFORE`]. An old node skips an unknown one and still
//!   validates with the anchors + schema it does understand (an old node
//!   that skips a [`REVOCATION_CUT`] keeps the all-or-nothing Revocation:
//!   it refuses more, never less; one that reads cuts but skips their key
//!   digest or manifest reads them by name only, as cuts were first
//!   defined, until it is updated).
//!
//! The cut-manifest content TLVs ([`MANIFEST_NODE`] … [`MANIFEST_BOUND`],
//! `0x0436–0x043E`) live in their own self-certifying Data packets, not in
//! the context ([`cut_manifest`](crate::cut_manifest)).
//!
//! (The design note's draft had the parity inverted for the must-understand
//! fields; renumbered here per the note's own "verify criticality parity"
//! directive.)

/// Outer container; the `Content` of the context Data. Even — it *is* the
/// content body, so its own criticality is moot.
pub const TRUST_CONTEXT: u64 = 0x0410;

/// One-or-more anchor certificates (each a `Data`, `0x06`). Critical.
pub const ANCHOR_SET: u64 = 0x0411;

/// Trust schema, carrying [`SCHEMA_FORMAT`] + [`SCHEMA_BODY`]. Critical.
/// Repeatable: the runtime schema is the OR of every blob (at most one LVS
/// binary plus native-text rules for what LVS cannot express). An older node
/// that keeps only one blob authorizes less, never more.
pub const TRUST_SCHEMA_BLOB: u64 = 0x0413;

/// CA enrollment endpoint, a `Name` (`0x07`), repeatable. Non-critical
/// connectivity/future-join hint.
pub const CA_ENDPOINT: u64 = 0x0414;

/// `{1 = native-text, 2 = lvs-binary}` schema encoding, exactly one octet.
/// Critical. Another code makes its blob not understood: it authorizes
/// nothing and is re-emitted verbatim ([`SchemaFormat::Unknown`](super::SchemaFormat::Unknown));
/// a context with no understood blob is refused.
pub const SCHEMA_FORMAT: u64 = 0x0415;

/// Schema bytes interpreted per [`SCHEMA_FORMAT`]. Critical.
pub const SCHEMA_BODY: u64 = 0x0417;

/// Enrollment challenge hint. Non-critical.
pub const ENROLLMENT_HINT: u64 = 0x0416;

/// Revoked cert name / key digest, repeatable. Non-critical.
pub const REVOCATION: u64 = 0x0418;

/// Provenance hint: the SHA-256 implicit digest (32 bytes) of the source trust
/// **bundle** this context was projected/compiled from, so a wire object is
/// traceable back to the authoritative Block root of authority. Non-critical
/// (even): a hint, not a rule — an old node skips it and still validates with
/// the anchors + schema it understands. Filed as NDF feature request F9.
pub const SOURCE_BUNDLE_HASH: u64 = 0x041A;

/// Empty flag: the schema is **authoritative** — no hierarchy floor
/// (`keyLocator.isPrefixOf(name)`) on top of it, and every certificate hop of
/// a chain walk is checked against it (as LVS validation does). Set by
/// contexts whose schema binds every signer to the names it may sign,
/// certificates included (the generated namespace schema), and
/// deliberately grants cross-identity signing (admins approving enrollments,
/// members writing `/<ns>/shared`). Non-critical (even): an old node skips it
/// and keeps the floor.
pub const SCHEMA_AUTHORITATIVE: u64 = 0x041C;

/// What a key the context names is for, repeatable: one role code byte
/// followed by the key's `Name` (`0x07`) — see
/// [`KeyRole`](super::KeyRole). Recovery anchors are anchors kept offline to
/// sign the next version when the root device is lost; root-device keys are
/// the CA and admin keys that live on the root device beside the root (what a
/// recovery after a compromise revokes). Non-critical (even): an old node
/// skips it and treats every anchor alike, which is what a recovery anchor is.
/// Unknown role codes are kept and re-emitted.
pub const KEY_ROLE: u64 = 0x041E;

/// Which devices of the namespace may link to its devices, which may be
/// relays, whether relays admit enrollment links, whether direct paths are
/// allowed and between which roles — see [`LinkPolicy`](super::LinkPolicy):
/// UTF-8 `<roles>;<relay roles>;<enrollment|no-enrollment>[;<direct|no-direct>
/// [;<direct pairs>]]`, comma-separated role names, an empty role list
/// meaning every device role (a missing third field means `enrollment`, a
/// missing fourth means direct paths on, a missing fifth the default role
/// pairs). Non-critical (even): an old node skips it and links by the
/// default (any enrolled device; relays are `node` devices).
pub const LINK_POLICY: u64 = 0x0412;

/// A relay the namespace advertises, repeatable — see
/// [`AdvertisedRelay`](super::AdvertisedRelay). Non-critical (even): an old
/// node skips it, and a device that does not use namespace relays ignores
/// it. Its value is the sub-TLVs below plus the relay's device `Name`
/// (`0x07`); a malformed entry is skipped, not the context.
pub const ADVERTISED_RELAY: u64 = 0x0420;

/// In [`ADVERTISED_RELAY`]: the relay's expected fingerprint, 32 octets
/// (SHA-256 of its public key as its certificate carries it). Optional
/// for a device of the namespace, required otherwise.
pub const RELAY_KEY: u64 = 0x0422;

/// In [`ADVERTISED_RELAY`]: one endpoint, UTF-8 `host:port`, repeatable, in
/// the order a device tries them (at least one).
pub const RELAY_ENDPOINT: u64 = 0x0424;

/// In [`ADVERTISED_RELAY`]: preference, a NonNegativeInteger (lower is
/// preferred).
pub const RELAY_PREFERENCE: u64 = 0x0426;

/// Where a revoked key's authority over Data stopped
/// ([`RevocationCut`](super::RevocationCut)), repeatable, at most one per
/// key: the revoked key's `Name` (`0x07`), then at most one
/// [`CUT_KEY_DIGEST`], at most one [`CUT_MANIFEST`], at most one [`CUT_LOST_AT`], then [`CUT_RANGE`],
/// [`CUT_EXACT`] and [`CUT_TIP`] entries. Written right after the [`REVOCATION`] entries.
/// Non-critical (even): an old node skips it and refuses everything the
/// revoked key signed. A malformed one rejects the context.
pub const REVOCATION_CUT: u64 = 0x0428;

/// In [`REVOCATION_CUT`]: a prefix `Name` (`0x07`) and one or more
/// [`CUT_RUN`]s — Data named the prefix plus one SequenceNum component in a
/// run is accepted.
pub const CUT_RANGE: u64 = 0x042A;

/// In [`CUT_RANGE`]: two SequenceNumNameComponents (`0x3A`), the first and
/// last sequence number of an inclusive run, first <= last.
pub const CUT_RUN: u64 = 0x042C;

/// In [`REVOCATION_CUT`]: one full `Name` (`0x07`) ending in an
/// ImplicitSha256DigestComponent — exactly that Data is accepted
/// (re-admission).
pub const CUT_EXACT: u64 = 0x042E;

/// In [`REVOCATION_CUT`], at most one: exactly 32 octets, the SHA-256 of
/// the revoked key's public key as its certificate carries it
/// ([`public_key_digest`](super::public_key_digest)). The cut excuses only
/// Data verified under that public key. Non-critical (even): a node that
/// skips it reads the cut without the binding, as cuts were before it.
pub const CUT_KEY_DIGEST: u64 = 0x0430;

/// In [`REVOCATION_CUT`], at most one: the full `Name` (`0x07`, ending in
/// a 32-octet ImplicitSha256DigestComponent) of the root packet of the
/// cut's manifest ([`cut_manifest`](crate::cut_manifest)), which lists the
/// implicit digest of every entry the ranges accept: an in-range packet is
/// accepted only when the manifest lists its bytes. Non-critical (even): a
/// node that skips it reads the ranges by name only, as cuts were before it.
pub const CUT_MANIFEST: u64 = 0x0432;

/// In [`REVOCATION_CUT`], at most one per prefix, after every [`CUT_EXACT`],
/// in ascending canonical order of prefixes: the tip of one log the cut
/// accepts up to — a prefix `Name` (`0x07`, a log `<D>/32=log/<S>`), one
/// SequenceNumNameComponent (`0x3A`, shortest form) and a
/// [`CUT_TIP_DIGEST`]. Data named the prefix plus a sequence number below
/// the tip's is accepted by name; the tip's own sequence number only with
/// the signed-region digest the tip carries; above it, not by the tip. A
/// cut may name one tip per log instead of a manifest of every entry.
/// Non-critical (even), numbered below the trust-context block: an old
/// node skips it and reads a cut that accepts nothing it names, so it
/// refuses more, never less.
pub const CUT_TIP: u64 = 0x0404;

/// In [`CUT_TIP`]: exactly 32 octets, the SHA-256 of the signed region
/// (Name through SignatureInfo, without the SignatureValue) of the tip's
/// entry, so another signature value over the same signed region (a
/// relay's high-S ECDSA copy) is the same object
/// ([`signed_region_digest`](super::signed_region_digest)).
pub const CUT_TIP_DIGEST: u64 = 0x0406;

/// In [`REVOCATION_CUT`], at most one: a NonNegativeInteger, the time (ms
/// since the Unix epoch) the revoked key was lost: as the owner said
/// (`revoke --lost <when>`, the loss time the cut was checked against),
/// else when the root began to revoke it. Every version that newly revokes
/// a device key says it. Acceptance rests on the cut's key, ranges, tips
/// and exact entries alone; the data layer counts from this time what the
/// key wrote that is suspect. Covered by the
/// context's signature like every field. Non-critical (even), numbered
/// below the trust-context block: an old node skips it.
pub const CUT_LOST_AT: u64 = 0x040A;

/// The Content of a grant Data `<ns>/32=enc/32=grant/<kid>/<r>`: the `Name`
/// of the person encryption key granted followed by one [`ENC_WRAP`]
/// ([`EncGrant`](crate::EncGrant)). Outside the context; even.
pub const ENC_GRANT: u64 = 0x0408;

/// In [`ENC_GRANT`]: exactly 92 octets, `ephemeral(32) ‖ nonce(12) ‖
/// tag(16) ‖ ct(32)`, the key's secret wrapped to a delivery or escrow key
/// with the grant Data's Name TLV as AAD. Critical (odd).
pub const ENC_WRAP: u64 = 0x0409;

/// The Content of the packet that gives a device the person's earlier
/// encryption keys: `ephemeral(32) ‖ nonce(12) ‖ tag(16) ‖ ct`, sealed to
/// its delivery key with the Data's Name TLV as AAD; the plaintext is, for
/// each key, the 8 octets of its `<id>` and its 32-octet secret
/// ([`EncKeys::older`](crate::EncKeys::older)). Outside the context; odd.
pub const ENC_OLDER: u64 = 0x040D;

/// In an NDNCERT NEW body: the joiner's delivery-key Data (wire), signed by
/// its device key. Even: a CA without it skips it.
pub const ENC_DELIVERY: u64 = 0x040C;

/// A device role whose keys' Data needs a cut once their certificate
/// lapsed, repeatable: the UTF-8 role name (the name component right after
/// the namespace in a device identity `/<ns>/<role>/<device>`). Data signed
/// by such a key is accepted by the durable rule only while a certificate
/// of the key that verifies it is valid by the reader's clock, or once the
/// key is revoked with a cut, which then decides alone. Written right
/// after the [`REVOCATION_CUT`] entries, sorted, without duplicates.
/// Non-critical (even): an old node skips it and accepts such Data as it
/// did before. An empty or non-UTF-8 one rejects the context.
pub const DATA_REQUIRES_CUT: u64 = 0x0434;

/// The list of what revoked keys signed before they were lost
/// ([`stood`](crate::stood)), at most one: the full `Name` (`0x07`, ending in
/// a 32-octet ImplicitSha256DigestComponent) of its index packet, under
/// `<ns>/32=trust-context/32=stood`. Written right after the
/// [`DATA_REQUIRES_CUT`] entries. Non-critical (even): an old node skips it
/// and refuses what the list would admit. One that names anything else
/// admits nothing.
pub const STOOD_BEFORE: u64 = 0x040E;

/// In a list's index ([`stood`](crate::stood)): one key.
pub const STOOD_KEY: u64 = 0x0879;
/// The Content of a leaf of a key's tree: digests.
pub const STOOD_LEAF: u64 = 0x087A;
/// The Content of an interior packet of a key's tree: its children. Last in
/// an index packet, with 36 octets: the index's next packet.
pub const STOOD_CHILDREN: u64 = 0x087B;

/// The Content of a cut-manifest packet ([`cut_manifest`](crate::cut_manifest)):
/// either [`MANIFEST_RANGE`]s (a leaf) or [`MANIFEST_CHILD`]ren (an
/// interior node), never both.
pub const MANIFEST_NODE: u64 = 0x0436;

/// In a leaf [`MANIFEST_NODE`]: a CutRange prefix `Name` (`0x07`) and one
/// or more [`MANIFEST_ENTRY`]s, ascending by sequence number.
pub const MANIFEST_RANGE: u64 = 0x0438;

/// In [`MANIFEST_RANGE`]: a SequenceNumNameComponent (`0x3A`) and the
/// ImplicitSha256DigestComponent (`0x01`, 32 octets) of the Data named the
/// range's prefix plus that sequence number.
pub const MANIFEST_ENTRY: u64 = 0x043A;

/// In an interior [`MANIFEST_NODE`]: two [`MANIFEST_BOUND`]s (the first
/// and last entry the child covers) and the child packet's full `Name`.
pub const MANIFEST_CHILD: u64 = 0x043C;

/// In [`MANIFEST_CHILD`]: a prefix `Name` (`0x07`) and a
/// SequenceNumNameComponent (`0x3A`).
pub const MANIFEST_BOUND: u64 = 0x043E;

/// A delegated admin certificate (a `Data`, `0x06`), repeatable up to
/// [`MAX_DELEGATED_ADMINS`](super::MAX_DELEGATED_ADMINS), sorted canonically
/// by certificate name. A key listed here (and not revoked) may sign
/// revocation-only updates to this context when the root is offline, and may
/// not modify anchors, delegated admins, schemas, relays, policies, or key
/// roles. Non-critical (even, `0x04F4`): an older node skips it and fails
/// closed (accepting updates only from [`ANCHOR_SET`]).
pub const DELEGATED_ADMIN: u64 = 0x04F4;

/// Minimum number of distinct non-revoked anchors from the held version that
/// must sign any anchor-level update (M-of-N organizational quorum, per A7).
/// NonNegativeInteger in `1..=MAX_COSIGNATURES`; omitted on wire when `1` so
/// single-root personal contexts are byte-identical. Non-critical (even).
pub const ANCHOR_QUORUM: u64 = 0x04F6;

/// An anchor co-signature ([`CoSignature`](super::CoSignature)), repeatable up
/// to [`MAX_COSIGNATURES`](super::MAX_COSIGNATURES). Each carries a signer
/// `Name` (`0x07`), [`COSIG_TYPE`] (`0x04FA`), and [`COSIG_VALUE`] (`0x04FC`)
/// over [`SignedTrustContext::cosign_payload`](super::SignedTrustContext::cosign_payload).
/// Non-critical (even).
pub const COSIGNATURE: u64 = 0x04F8;

/// In [`COSIGNATURE`]: NDN `SignatureType` code as a NonNegativeInteger.
pub const COSIG_TYPE: u64 = 0x04FA;

/// In [`COSIGNATURE`]: raw signature bytes (at most 512 octets).
pub const COSIG_VALUE: u64 = 0x04FC;

/// A non-transitive, namespace-scoped peer anchor endorsement
/// ([`PeerEndorsement`](super::PeerEndorsement)), repeatable up to
/// [`MAX_PEER_ENDORSEMENTS`](super::MAX_PEER_ENDORSEMENTS), sorted canonically
/// by target namespace. Lets a local trust anchor (e.g. `/edu/memphis`) vouch
/// for one specific peer anchor's fingerprint (e.g. `/edu/ucla`) without any
/// global root, revocable locally in `v=N+1`. Non-critical (even, `0x04E0`).
pub const PEER_ENDORSEMENT: u64 = 0x04E0;

/// In [`PEER_ENDORSEMENT`]: 32-byte SHA-256 root anchor fingerprint of the
/// endorsed peer namespace.
pub const ENDORSEMENT_FP: u64 = 0x04E2;

/// In [`PEER_ENDORSEMENT`]: optional NonNegativeInteger Unix timestamp
/// (seconds) after which the endorsement no longer applies.
pub const ENDORSEMENT_EXPIRES: u64 = 0x04E4;

/// `SchemaFormat` value: native ndn-rs text grammar (local authoring).
pub const SCHEMA_FORMAT_NATIVE: u8 = 1;
/// `SchemaFormat` value: LightVerSec binary.
pub const SCHEMA_FORMAT_LVS: u8 = 2;
