//! NDNCERT v0.3 — automated NDN certificate issuance protocol.
//!
//! Transport-agnostic: protocol messages encode as NDN TLV in
//! `ApplicationParameters` / `Content`. Producer/Consumer wiring lives in
//! `ndn-identity`.
//!
//! Endpoints: `/<ca>/CA/{INFO, PROBE, NEW, CHALLENGE/<req-id>, REVOKE}`, plus
//! `/<ca>/CA/{APPROVAL, PENDING}` for enrollment by an admin's approval
//! ([`approval`]).

pub mod approval;
pub mod asked_again;
pub mod attestation;
pub mod ca;
pub mod ca_policy;
pub mod challenge;
pub mod client;
pub mod context_store;
pub mod context_update;
pub mod cut_file;
pub mod devices;
pub mod ecdh;
pub mod ending;
pub mod enroll_target;
pub mod error;
pub mod invite;
pub mod invites;
pub mod issued;
pub mod issuers;
pub mod namespace;
pub mod node_endpoints;
pub mod node_identity;
pub mod offline_mark;
pub mod onboarding;
pub mod policy;
pub mod protocol;
pub mod recovery;
pub mod renewal;
pub mod report;
pub mod revocation;
pub mod roles;
pub mod root_device;
pub mod root_store;
pub mod store;
pub mod tlv;

pub use approval::{
    ApprovalEnrollError, ApprovalPoll, ApprovalRecord, ApprovalRefusal, ApprovalService,
    ApprovalState, ApprovalStore, Approver, ApproverError, Decision, HeldStatus, OutgoingRequest,
    OutgoingState, PendingRequest, RefusalKind, RequestStatus, RequestStore, fetch_pending,
    normalize_code, poll_approval, push_decision, request_status, verification_code,
};
pub use attestation::{
    ATTESTATION_DESCRIPTION_KEY, AttestationSet, ChallengeAttestation, Combinator,
};
pub use ca::{CaConfig, CaRevocation, CaState, IssuedObserver};
pub use ca_policy::{
    ChallengeOrder, ChallengeSlot, EncKeyInit, NamespacePolicies, PolicyError, PolicyInput,
    SchemaPlanError, SchemaUpdatePlan, challenge_order, plan_schema_update, same_link_policy,
};
pub use challenge::device_approval::DeviceApprovalChallenge;
pub use challenge::email::{EmailChallenge, EmailSender};
pub use challenge::nop::NopChallenge;
pub use challenge::pin::PinChallenge;
pub use challenge::possession::PossessionChallenge;
pub use challenge::token::{TokenChallenge, TokenCheck, TokenStore, WithdrawError};
#[cfg(feature = "yubikey-challenge")]
pub use challenge::yubikey::YubikeyHotpChallenge;
pub use challenge::{ChallengeHandler, ChallengeOutcome, ChallengeState};
pub use client::{CaExchange, ChallengeExchange, ChallengeRound, EnrollmentSession};
pub use context_store::{
    CONTEXTS_DIR, ContextStoreError, RemoveError, StoredCutManifestPacket,
    adopt_envelope_into_store, adopt_stored_context, context_file_path, context_version_path,
    context_versions_dir, cut_manifests_dir, first_kits_after_a_gap, judge_in_order, judge_kits,
    kit_alone_mark_path, load_persisted_contexts, offline_mark_path, persist_adoption,
    persist_context, persist_cut_manifest_packet, persist_kit_alone_mark, persist_lists_given_up,
    persist_offline_mark, persist_recovery_adoption, persist_unfinished_list,
    read_cut_manifest_packets, read_kit_alone_marks, read_lists_given_up, read_offline_marks,
    read_stored_context, read_stored_contexts, read_stored_versions, read_unfinished_list,
    recovery_adoption_kept, remove_kit_alone_mark, remove_offline_mark, remove_recovery_adoption,
    remove_stored_context, remove_unfinished_list, replace_stored_context, start_history,
    unfinished_list_path, unfinished_removals,
};
pub use context_update::{
    BumpError, CatchUpStop, ContextBump, ContextRefresh, ContextStep, ContextUpdate, EncRotation,
    KeysToEnd, MAX_CATCH_UP_MISSES, MAX_CATCH_UP_TIME, MAX_CATCH_UP_VERSIONS, OfferedLine,
    RefreshError, RefusedVersion, SchemaBump, SchemaChange, StoodList, Unfetched, UpdateRefusal,
    VersionSource, Walk, adopt_by_name, adopt_scoped, asks_between, bump_context_data_requires_cut,
    bump_context_delegated_admins, bump_context_delegated_admins_revoking,
    bump_context_endorsements, bump_context_ending,
    bump_context_naming_keys, bump_context_readmitting, bump_context_revoking, bump_context_schema,
    check_cut, check_cuts,
    check_recoveries, confirm_lineage, device_log_of,
    follow_versions, judge_line, key_name_of, keys_under_kits_names, last_of_these_roots,
    link_narrowing, open_context_by_hand, open_context_update, orphan_cuts, read_line,
    read_versions, readmissions_to_add, refresh_context, refresh_context_within, relay_narrowing,
    revocations_to_add, schema_change, split_full_name, tell_refused, with_loss_times,
};
pub use cut_file::{CutFile, CutFileError};
pub use devices::{DeviceEntry, DeviceState, DeviceStates, RevokedBy};
pub use ecdh::{EcdhKeypair, SessionKey};
pub use ending::{Ending, EndingKey, ending_keys, lapsed_for_roles};
pub use enroll_target::{EnrollTarget, EnrollTargetError};
pub use error::CertError;
pub use invite::{
    EnrollLink, INVITE_ENROLL_MAX_EXCHANGES, InviteEnrollError, InviteEnrollFailure,
    InviteEnrollment, InviteLink, IssuedCertificate, IssuedCheckError, check_chain,
    enroll_with_invite, ensure_invite_context, new_device_key_name,
};
pub use invites::{
    CaInviteListing, CaInvites, CreatedInvite, HostInvites, InviteEntry, InviteEvent,
    InviteEventKind, InviteInfo, InviteIssuer, InviteObserver, InvitePairing, InviteRecord,
    InviteRequest, InviteState, MadePairCode, PairCodeRequest, PairJoinRequest, TokenDenial,
};
pub use issued::{CaIssued, CaIssuedListing, HostCas, HostIssued, IssuedEntry};
pub use namespace::{
    DELEGATED_CA_VALIDITY_MS, ENC_CERT_VALIDITY_MS, EncMaterial, ExistingGenesisKey,
    GENESIS_ROOT_CERT_VERSION, GENESIS_ROOT_VALID_FROM_NS, GENESIS_ROOT_VALID_UNTIL_NS,
    GenesisCheck, GenesisKey, NamespaceInit, NamespaceInitError, PersistedNamespace, ValidityMode,
    ca_dir, ca_dir_of, ca_key_name, certify_delegated_ca, certify_enc_key, delegated_ca_key_name,
    device_key_name, enc_material, init_namespace, init_namespace_in_pib,
    init_namespace_in_pib_with, init_self_certifying, init_self_certifying_in_pib,
    init_self_certifying_in_pib_with, install_delegated_ca_in_pib, root_key_name, sign_genesis,
};
pub use node_identity::{NodeIdentity, NodeIdentitySource, choose_node_identity};
pub use offline_mark::{KitAloneMark, OfflineMark};
pub use onboarding::{
    AdoptError, AdvertConfig, AnchorAdvert, AnchorLink, CONTEXT_EXPECTATION_TTL, FetchContextError,
    LinkAdoption, adopt_anchor_envelope, adopt_anchor_link, adopt_introduced,
    adopt_unsigned_legacy_with_tofu, adopt_with_tofu, anchor_fingerprint, context_pointer,
    fetch_context, fetch_context_pointer, fetch_versioned_context, lineage_reaches,
    open_signed_context, rdr_metadata_name, rdr_prefix, recovery_prefixes, shortest_lineage,
};
pub use policy::{
    AcceptAllIssuance, AllIssuance, ApprovalPolicy, DelegationPolicy, HierarchicalPolicy,
    IssuanceContext, IssuanceDecision, IssuancePolicy, NamespacePolicy, PolicyDecision,
    RequireAttestationKind, RoleLayoutPolicy, RolePolicy, RoleTerms, SingleKeyIdentity,
};
pub use protocol::{
    CaProfile, CertRequest, ChallengeRequest, ChallengeResponse, ChallengeStatus, ErrorCode,
    NewResponse, ProbeResponse, RevokeRequest, RevokeResponse, RevokeStatus,
};
pub use recovery::{
    AskedCuts, BeforeLoss, BeforeRecovery, CutKeyCertificates, CutsAsked, DroppedCut, Earlier,
    EscrowListing, FileKit, KIT_FILE_OCTETS_MAX, KitFormat, KitPublic, KitRefreshed, KitText,
    LeftOut, LostKeys, RECOVERY_VERSION_MAX, RecoveredNamespace, RecoveryError, RecoveryPlan,
    RecoverySeed, RecoveryVersion, YubikeyKit, add_recovery_anchor, add_recovery_anchors,
    kit_anchor, kit_lineage, kit_public, kit_written_date, one_key_digest, own_device_keys,
    recertify_cut_keys, recertify_cut_keys_in_pib, recover_namespace_in_pib, recovered_from,
    recovery_anchor, recovery_key_name, recovery_version, refresh_file_kit, reissue_version,
    remove_recovery_anchor, revoked_cuts, revokes_a_key, seal_file_kit,
};
pub use renewal::{
    RENEWAL_CHALLENGE, RenewalError, certified_again, issuing_ca_prefix, renew_certificate,
    renewal_proof_message,
};
pub use revocation::{GivenCut, RevocationError, RevocationPlan, keys_to_revoke, plan_revocation};
pub use roles::{NamespaceSchema, Role, RoleError, namespace_schema};
pub use root_device::{
    NamedOtherwise, RootDevice, RootDeviceError, held_context, keys_named_otherwise, kit_namespace,
    root_device, root_device_covering, root_device_digests,
};
pub use root_store::{
    NewRootStore, RootSecret, RootStore, RootStoreError, RootStoreKind, RootUnlockKind, SlotGuard,
    read_root_secret, read_root_secret_private, read_secret, root_store_dir,
};
pub use store::{CaSnapshot, CaStore, FileCaStore};
