//! Packet signing, verification, and trust management for NDN.
//!
//! Signers produce signatures; verifiers check them; the [`Validator`]
//! chains verification with a [`TrustSchema`] to decide whether data is
//! trustworthy. Only validated data is wrapped in [`SafeData`], so the
//! compiler enforces that unverified packets are never forwarded.
//!
//! Key types: [`Signer`] / [`Verifier`] (traits), [`Validator`],
//! [`TrustSchema`], [`SafeData`], [`CertCache`], [`FilePib`], and
//! [`SecurityManager`] as the high-level facade.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(missing_docs)]

/// **Retired stopgap (T9):** BN-254 `rabe` (~100-bit effective security, no per-user revocation).
/// Superseded for group confidentiality by 128-bit X25519 NAC (`ndn-access` / `ndn-agent::group`).
/// Retained behind the opt-in `abe` feature solely for archived `ndf-rs/refounding/old` references;
/// do not use in new code.
#[cfg(feature = "abe")]
#[cfg_attr(docsrs, doc(cfg(feature = "abe")))]
pub mod abe;
pub mod active_signer;
pub mod capability;
pub mod cert_cache;
pub mod cert_fetcher;
pub mod cert_name;
pub mod cert_set;
pub mod confidentiality;
#[cfg(feature = "custodian")]
#[cfg_attr(docsrs, doc(cfg(feature = "custodian")))]
pub mod custodian;
pub mod cut_manifest;
pub mod did;
#[cfg(test)]
mod durable_api_tests;
pub mod error;
#[cfg(feature = "ndnsec-compat")]
#[cfg_attr(docsrs, doc(cfg(feature = "ndnsec-compat")))]
pub mod file_tpm;
mod hmac_sha256;
pub mod iso8601;
pub mod keeper;
pub mod keychain;
pub mod keyring;
pub mod lvs;
pub mod lvs_compile;
pub mod manager;
pub mod person_enc;
#[cfg(test)]
mod person_enc_tests;
pub mod pib;
pub mod profile;
pub mod replay_guard;
pub mod safe_data;
pub mod safebag;
pub mod secure_fs;
pub mod self_certifying;
pub mod sign_ext;
pub mod signer;
pub mod signing_info;
pub mod spki;
#[cfg(feature = "ndnsec-compat")]
#[cfg_attr(docsrs, doc(cfg(feature = "ndnsec-compat")))]
pub mod sqlite_pib;
pub mod stood;
#[cfg(test)]
mod stood_tests;
pub mod suspect;
pub mod suspect_codec;
#[cfg(test)]
mod suspect_tests;
/// For tests: a clock to set. Feature `test-kit`.
#[cfg(feature = "test-kit")]
#[cfg_attr(docsrs, doc(cfg(feature = "test-kit")))]
pub mod test_kit;
pub mod trust_context;
pub mod trust_schema;
pub mod unverified;
pub mod validator;
pub mod verifier;
#[cfg(feature = "yubikey-piv")]
#[cfg_attr(docsrs, doc(cfg(feature = "yubikey-piv")))]
pub mod yubikey;

pub use active_signer::ActiveSigner;
pub use capability::{Capability, CapabilityError};
pub use cert_cache::{CertCache, Certificate};
pub use cert_fetcher::{
    CertFetcher, DirectFetchFn, FetchFn, FetchMiss, check_fetchable, is_full_name,
};
pub use cert_set::CertSet;
pub use confidentiality::{
    ContentKey, EpochPolicy, PAIR_ID_LEN, PairKeys, RecipientKey, RotatingKey, Sealed,
    pair_keys_to, unwrap_ck, wrap_ck, wrap_ck_to, wrap_ck_to_pair,
};
pub use cut_manifest::{BuiltManifest, CutManifestError, CutManifests, ManifestLookup};
pub use error::TrustError;
pub use keeper::{KeeperEntry, KeeperError, KeyStore, KeyStoreRefusal, SecretKeeper};
pub use keychain::{KeyAlgorithm, KeyChain};
pub use keyring::{AdoptRefusal, Keyring, LineWatch, ScopedContext};
pub use lvs::{LvsError, LvsModel, LvsUserFn, UserFnRegistry};
pub use lvs_compile::{
    LvsCompileError, compile as compile_lvs, compile_to_binary as compile_lvs_to_binary,
};
pub use manager::{
    KeyUnavailable, SecurityManager, SigningIdentity, UnavailableKey, encode_cert_data,
    encode_cert_data_with_description,
};
pub use person_enc::{
    AGREE_LABEL, AgreeKey, ESCROW_LABEL, EncGrant, EncHistory, EncKeys, EncListing, KeyId,
    OLDER_KEYS_MAX, PersonEncKey, READER_TAG_LEN, RecoverySeedRef, WRAPPED_LEN, enc_key_name,
    escrow_key_name, is_enc_key_name, is_escrow_key_name, reader_tag_for, resolve, wrap_key_packet,
    x25519_point_ok,
};
pub use pib::{FilePib, KeyCustody, PibError};
pub use profile::SecurityProfile;
pub use replay_guard::{KeyFingerprint, ReplayCheck, ReplayGuard};
pub use safe_data::SafeData;
pub use sign_ext::SignWith;
pub use signer::{
    Blake3KeyedSigner, Blake3Signer, EcdsaP256Signer, Ed25519Signer, HmacSha256Signer,
    SIGNATURE_TYPE_DIGEST_BLAKE3_KEYED, SIGNATURE_TYPE_DIGEST_BLAKE3_PLAIN, Signer,
};
pub use signing_info::{SignatureInfoOverrides, SignerSelection, SigningInfo};
pub use spki::{X25519_SPKI_LEN, X25519_SPKI_PREFIX, is_x25519_spki, unwrap_x25519, wrap_x25519};
pub use suspect::{
    Candidate, FirstVerified, MarkEntry, MemorySuspectStore, RecordBound, Recorded, Stored,
    SuspectMarks, SuspectStore,
};
pub use trust_context::{
    AdvertisedRelay, ContextExplanation, CutRange, CutTip, EnrollmentHint, FOLLOWED_GROUPS_MAX,
    CoSignature, FOLLOWED_OCTETS_MAX, KeyRole, Kits, LinkPolicy, MAX_COSIGNATURES,
    MAX_DELEGATED_ADMINS, MAX_PEER_ENDORSEMENTS, OpenContextError, PeerEndorsement,
    RevocationCut, SchemaBlob, SchemaFormat, SignedTrustContext, SignedTrustContextError,
    SigningPair, anchor_fingerprint, context_namespace_of, dryrun_orphans, public_key_digest,
    signed_region_digest, sync_group,
};
pub use trust_schema::{
    NamePattern, PatternComponent, PatternParseError, SchemaGate, SchemaMatch, SchemaRule,
    TrustSchema,
};
pub use unverified::{Unverified, VerifyError};
pub use validator::{
    AdmittedContext, Authentication, ContextExpectation, ExpectationOutcome,
    InterestValidationOutcome, ValidationResult, Validator, chain_clear,
};
pub use verifier::{
    Blake3DigestVerifier, Blake3KeyedVerifier, Ed25519PublicKey, Ed25519Verifier, Verifier,
    VerifyOutcome, ed25519_verify_batch, verify_by_sig_type, verify_digest,
    verify_public_key_signature,
};
#[cfg(feature = "yubikey-piv")]
pub use yubikey::{
    YubikeyPinPolicy, YubikeyPiv, YubikeySlot, YubikeySlotState, YubikeyTouchPolicy,
};

pub use did::{
    DereferencedResource, DidController, DidDocument, DidDocumentMetadata, DidError,
    DidResolutionResult, DidResolver, DidUrl, IdentityProof, KeyDidResolver, NdnDidResolver,
    RecoveryCommitment, Service, ServiceEndpoint, UniversalResolver, VerificationMethod,
    VerificationRef, cert_to_did_document, deref_did_url, did_to_name, name_to_did,
};
