//! The person's devices list: every key of their namespace with its state
//! ([`list`]), for the person's own verbs only (never served over the
//! network, refused to attached and sandboxed apps by the host).
//!
//! The states are [`ndn_cert::devices::states`], one derivation for every
//! surface, judged against the newest trust-context version this device
//! keeps; an unreadable newest version refuses the list
//! (`devices-context-unreadable`), never an older version's states, and so
//! does a stored version newer than the held one that the held one does
//! not prove (signed by one of its anchors, as an update is adopted).
//! A key whose issuer chain the version revokes is revoked, on every
//! device, as its Data is refused.
//!
//! Who lists what:
//! - the device running the namespace's CA holds every issued certificate,
//!   so it lists every key ([`Scope::Full`]);
//! - any other device holds only its own certificates and the signed
//!   versions: it lists its own keys and every key the newest version
//!   revokes, by name ([`Scope::ThisDeviceOnly`], naming the CA whose device
//!   has the full list). It never shows a guessed list.

use std::sync::Arc;

use ndn_cert::devices::{self, DeviceEntry, DeviceState, RevokedHere, name_text};
use ndn_cert::roles::parse_device_key;
use ndn_cert::{CaIssued, RolePolicy, key_name_of};
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, SignedTrustContext};

use crate::{KeyVault, Participant, StoredContext, TrustRefusal, code};

/// Which keys a listing holds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "scope", rename_all = "kebab-case")]
pub enum Scope {
    /// Every key the namespace's CA certified: listed on the CA's device.
    Full,
    /// This device's own keys and the keys the newest version revokes; the
    /// full list is on the device of the CA `ca`.
    ThisDeviceOnly {
        #[serde(with = "name_text")]
        ca: Name,
    },
}

/// The devices of a namespace as this device can list them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceListing {
    #[serde(with = "name_text")]
    pub namespace: Name,
    pub scope: Scope,
    /// The keys of the namespace this device holds (more than one while a
    /// replaced key is not yet ended).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub this_device: Vec<KeyName>,
    /// In the devices list's order ([`ndn_cert::devices::sort`]).
    pub entries: Vec<DeviceEntry>,
    /// When to list again ([`ndn_cert::DeviceStates::next_change`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_change: Option<u64>,
}

/// A key name, as its URI text in JSON.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct KeyName(#[serde(with = "name_text")] pub Name);

/// The devices of `namespace` at `now` (ms since the Unix epoch): every key
/// `ca` (the namespace's CA, when this device runs it) certified, else this
/// device's own keys (from `vault`) and the keys the newest version
/// revokes. A key of this device in its renewal window carries the code of
/// its last failed renewal since its newest certificate was issued.
///
/// Refused: `devices-context-unreadable` (the newest version this device
/// keeps cannot be read, names the file; or it is newer than the held one
/// and not proven by it, `why` `not-proven`), `context-not-held`,
/// `keys-unreadable`.
pub async fn list(
    p: &Participant,
    namespace: &Name,
    ca: Option<&CaIssued>,
    vault: &dyn KeyVault,
    now: u64,
) -> Result<DeviceListing, TrustRefusal> {
    let ctx = newest_context(p, namespace).await?;
    let own = own_certificates(vault, namespace)?;
    let mut this_device: Vec<Name> = own.iter().map(Certificate::key_name).collect();
    this_device.sort();
    this_device.dedup();
    let (scope, mut states) = match ca.filter(|ca| ca.namespace() == namespace) {
        Some(ca) => (Scope::Full, ca.states_with(&ctx, &own, now)),
        None => {
            // The CA's renewal terms are the CA's data; this device knows
            // only the defaults (every role but guest renews).
            let roles = RolePolicy::new(namespace.clone());
            // This device holds not the CA's record, only its issuers.
            let issuer_cert = crate::enroll::issuer_lookup(p, vault);
            let revoked_here = |cert: &Certificate| {
                crate::enroll::revoked_on_chain(&ctx, cert, &issuer_cert)
                    .map(|_| RevokedHere::IssuerChain)
            };
            let mut states = devices::states(&ctx, &own, &revoked_here, &roles, now);
            let under_ca = namespace.clone().append("CA");
            for revoked in ctx.revocations() {
                let Some(key) = key_name_of(revoked) else {
                    continue;
                };
                if !key.has_prefix(namespace)
                    || key.has_prefix(&under_ca)
                    || ctx.anchors().iter().any(|a| a.key().has_prefix(&key))
                    || states.entries.iter().any(|e| e.key == key)
                {
                    continue;
                }
                states
                    .entries
                    .push(DeviceEntry::revoked_by_context(&ctx, key));
            }
            devices::sort(&mut states.entries);
            let ca = ctx.ca_endpoints().first().cloned().unwrap_or(under_ca);
            (Scope::ThisDeviceOnly { ca }, states)
        }
    };
    for entry in &mut states.entries {
        if let (DeviceState::Renewing { last_failure, .. }, Some(certified)) =
            (&mut entry.state, &entry.certified)
            && this_device.contains(&entry.key)
        {
            *last_failure = p.renewal_failure(&entry.key, &certified.certificate);
        }
    }
    Ok(DeviceListing {
        namespace: namespace.clone(),
        scope,
        this_device: this_device.into_iter().map(KeyName).collect(),
        entries: states.entries,
        next_change: states.next_change,
    })
}

/// The newest version of `namespace` this device keeps or holds; refused
/// when the newest stored one cannot be read, or is newer than the held one
/// and not proven by it.
async fn newest_context(
    p: &Participant,
    namespace: &Name,
) -> Result<Arc<SignedTrustContext>, TrustRefusal> {
    let unreadable = |file: String, error: String| {
        TrustRefusal::new(
            code::DEVICES_CONTEXT_UNREADABLE,
            format!(
                "the newest trust-context version of {namespace} this device keeps cannot be \
                 read ({file}: {error}); its devices are not listed from an older version: \
                 repair or restore that file, or fetch the namespace's context again"
            ),
        )
        .with("namespace", namespace)
        .with("file", &file)
        .with("error", &error)
    };
    let not_held = || {
        TrustRefusal::new(
            code::CONTEXT_NOT_HELD,
            format!(
                "this device holds no trust context of {namespace}, so it knows none of its \
                 devices: adopt the namespace first"
            ),
        )
        .with("namespace", namespace)
    };
    let stored = match p.store().newest_stored(namespace) {
        Err(error) => return Err(unreadable(p.store().location(), error)),
        Ok(None) => None,
        Ok(Some(StoredContext {
            location,
            read: Err(error),
        })) => return Err(unreadable(location, error)),
        Ok(Some(StoredContext {
            location,
            read: Ok((ctx, data)),
        })) => Some((location, ctx, data)),
    };
    let held = p.held_context(namespace).ok_or_else(not_held)?;
    match stored {
        Some((location, stored, data)) if stored.version() > held.version() => {
            // Its own anchors vouch for any file; only the held version's
            // anchors make it the namespace's next version. It was taken here,
            // by the rule or by hand.
            match ndn_cert::open_context_by_hand(&held, &data).await {
                Ok((ctx, ..)) => Ok(Arc::new(ctx)),
                Err(refusal) => {
                    let error = refusal.to_string();
                    Err(TrustRefusal::new(
                        code::DEVICES_CONTEXT_UNREADABLE,
                        format!(
                            "the newest trust-context version of {namespace} this device keeps \
                             (version {}, {location}) is newer than the held version {} and \
                             not proven by it ({error}); its devices are not listed from \
                             either: fetch the namespace's context again, or remove that file",
                            stored.version(),
                            held.version()
                        ),
                    )
                    .with("namespace", namespace)
                    .with("file", &location)
                    .with("error", &error)
                    .with("why", "not-proven"))
                }
            }
        }
        _ => Ok(held),
    }
}

/// The newest certificate `vault` keeps for each of this device's keys of
/// `namespace`. One that does not decode is skipped (logged): it certifies
/// nothing.
fn own_certificates(
    vault: &dyn KeyVault,
    namespace: &Name,
) -> Result<Vec<Certificate>, TrustRefusal> {
    let unreadable = |error: String| {
        TrustRefusal::new(
            code::KEYS_UNREADABLE,
            format!(
                "this device's keys in {} cannot be read ({error}): check that storage",
                vault.location()
            ),
        )
        .with("error", &error)
        .with("location", vault.location())
    };
    let mut own = Vec::new();
    for key in vault.keys().map_err(unreadable)? {
        if parse_device_key(namespace, &key).is_none() {
            continue;
        }
        let Some(wire) = vault.issued_certificate(&key).map_err(unreadable)? else {
            continue;
        };
        match Data::decode(wire)
            .map_err(|e| e.to_string())
            .and_then(|data| Certificate::decode(&data).map_err(|e| e.to_string()))
        {
            Ok(cert) => own.push(cert),
            Err(error) => tracing::warn!(
                target: "security",
                key = %key,
                keys = %vault.location(),
                error = %error,
                "the stored certificate of this key does not decode; it is not listed"
            ),
        }
    }
    Ok(own)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use bytes::Bytes;
    use ndn_cert::ca::{CaConfig, serialize_cert};
    use ndn_cert::challenge::ChallengeHandler;
    use ndn_cert::devices::RevokedBy;
    use ndn_cert::report::NextStep;
    use ndn_cert::store::{CaStore, FileCaStore};
    use ndn_cert::{CaState, HierarchicalPolicy, NopChallenge, RequestStore};
    use ndn_engine::{EngineBuilder, EngineConfig, ShutdownHandle};
    use ndn_security::{Keyring, SecurityManager, Signer};

    use super::*;
    use crate::{Activation, ParticipantParts, PibContextStore, RenewalState};
    use ndn_security::KeyUnavailable;

    const DAY_MS: u64 = 86_400_000;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn ns() -> Name {
        n("/home/bob")
    }

    fn ca_key() -> Name {
        n("/home/bob/CA/KEY/ca")
    }

    /// The root and CA keys of `/home/bob`, issuing real certificates.
    struct Issuer(Arc<SecurityManager>);

    impl Issuer {
        async fn new() -> Self {
            let root = n("/home/bob/KEY/root");
            let mgr = SecurityManager::new();
            mgr.generate_ed25519_from_seed(root.clone(), &[1; 32])
                .unwrap();
            let pk = mgr.get_signer_sync(&root).unwrap().public_key().unwrap();
            mgr.issue_self_signed(&root, pk, u64::MAX).unwrap();
            mgr.generate_ed25519_from_seed(ca_key(), &[2; 32]).unwrap();
            let pk = mgr
                .get_signer_sync(&ca_key())
                .unwrap()
                .public_key()
                .unwrap();
            mgr.certify(&ca_key(), pk, &root, 400 * DAY_MS)
                .await
                .unwrap();
            Self(Arc::new(mgr))
        }

        /// A certificate of `key` (its seed `seed`) the CA issues now, for
        /// `days`.
        async fn issue(&self, key: &str, seed: u8, days: u64) -> Certificate {
            let key = n(key);
            self.0
                .generate_ed25519_from_seed(key.clone(), &[seed; 32])
                .unwrap();
            let pk = self.0.get_signer_sync(&key).unwrap().public_key().unwrap();
            self.0
                .certify(&key, pk, &ca_key(), days * DAY_MS)
                .await
                .unwrap()
        }
    }

    /// The CA of `/home/bob`, its store recording `issued` and `revoked`,
    /// listed as the CA of `listed_as`.
    fn ca(
        dir: &std::path::Path,
        issuer: &Issuer,
        issued: &[&Certificate],
        revoked: &[&Certificate],
        listed_as: Name,
    ) -> CaIssued {
        let store = FileCaStore::open(dir).unwrap();
        for cert in issued {
            store
                .record_issued(&cert.name.to_string(), &serialize_cert(cert))
                .unwrap();
        }
        for cert in revoked {
            store.record_revoked(&cert.name.to_string()).unwrap();
        }
        let challenges: Vec<Box<dyn ChallengeHandler>> = vec![Box::new(NopChallenge::new())];
        let config = CaConfig::new(
            ns(),
            "namespace CA".into(),
            std::time::Duration::from_secs(86_400),
            std::time::Duration::from_secs(86_400),
            challenges,
            Box::new(HierarchicalPolicy),
        )
        .with_signing_key(ca_key());
        let store: Arc<dyn CaStore> = Arc::new(store);
        let state = CaState::with_store(config, Arc::clone(&issuer.0), store).unwrap();
        CaIssued::new(
            Arc::new(state),
            listed_as.clone(),
            listed_as.clone(),
            RolePolicy::new(listed_as),
        )
    }

    /// A device's keys and their newest certificates, in memory.
    #[derive(Default)]
    pub(crate) struct Vault(HashMap<Name, Bytes>);

    impl Vault {
        fn holding(certs: &[&Certificate]) -> Self {
            Self(
                certs
                    .iter()
                    .map(|c| (c.key_name(), Bytes::from(serialize_cert(c))))
                    .collect(),
            )
        }
    }

    impl KeyVault for Vault {
        fn location(&self) -> String {
            "memory".into()
        }
        fn default_identity(&self) -> Result<Option<Name>, String> {
            Ok(None)
        }
        fn request_store(&self) -> Result<RequestStore, String> {
            Err("no requests here".into())
        }
        fn generate(&self, _: &Name) -> Result<Arc<dyn Signer>, String> {
            Err("no keys made here".into())
        }
        fn keep_pending(&self, _: &Name) -> Result<(), String> {
            Ok(())
        }
        fn signer(&self, _: &Name) -> Result<Arc<dyn Signer>, KeyUnavailable> {
            Err(KeyUnavailable::Unreadable("no signers here".into()))
        }
        fn discard(&self, _: &Name) -> Result<(), String> {
            Ok(())
        }
        fn store_certificate(&self, _: &Name, _: &Data) -> Result<(), String> {
            Err("read-only".into())
        }
        fn make_default(&self, _: &Name) -> Result<(), String> {
            Ok(())
        }
        fn keep_issuers(&self, _: &[Data]) -> Result<(), String> {
            Ok(())
        }
        fn issuers(&self) -> Vec<Bytes> {
            Vec::new()
        }
        fn keys(&self) -> Result<Vec<Name>, String> {
            Ok(self.0.keys().cloned().collect())
        }
        fn certificate(&self, key: &Name) -> Option<Certificate> {
            Certificate::decode(&Data::decode(self.0.get(key)?.clone()).ok()?).ok()
        }
        fn issued_certificate(&self, key: &Name) -> Result<Option<Bytes>, String> {
            Ok(self.0.get(key).cloned())
        }
        fn activate(&self, _: &Name, _: &Name, _: Arc<dyn Signer>, _: bool) -> Activation {
            Activation {
                signing_now: false,
                node_identity: false,
                at_next_start: Vec::new(),
            }
        }
    }

    /// A device whose contexts are kept in `pib` and which holds `held`.
    pub(crate) async fn device(
        pib: &std::path::Path,
        held: SignedTrustContext,
    ) -> (Participant, ShutdownHandle) {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .build()
            .await
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(held)).unwrap();
        let p = Participant::new(ParticipantParts {
            engine,
            keyring,
            store: Arc::new(PibContextStore::new(pib)),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        (p, shutdown)
    }

    fn ms(ns: u64) -> u64 {
        ns / 1_000_000
    }

    fn keys(listing: &DeviceListing) -> Vec<String> {
        listing.entries.iter().map(|e| e.key.to_string()).collect()
    }

    #[tokio::test]
    async fn the_ca_device_lists_every_device() {
        let issuer = Issuer::new().await;
        let phone = issuer.issue("/home/bob/member/phone/KEY/p", 3, 90).await;
        let tv = issuer.issue("/home/bob/guest/tv/KEY/t", 4, 90).await;
        let tablet = issuer.issue("/home/bob/member/tablet/KEY/s", 5, 90).await;
        // The CA's own device key: kept by this device, not in the CA's record.
        let desk = issuer.issue("/home/bob/admin/desk/KEY/d", 6, 90).await;
        let (store, pib) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ca = ca(store.path(), &issuer, &[&phone, &tv, &tablet], &[&tv], ns());
        let held = SignedTrustContext::hierarchical(ns()).with_version(1);
        let (p, shutdown) = device(pib.path(), held).await;
        let now = ms(phone.valid_from) + DAY_MS;

        let listed = list(&p, &ns(), Some(&ca), &Vault::holding(&[&desk]), now)
            .await
            .unwrap();
        assert_eq!(listed.scope, Scope::Full);
        assert_eq!(listed.this_device, [KeyName(desk.key_name())]);
        assert_eq!(
            keys(&listed),
            [
                "/home/bob/admin/desk/KEY/d",
                "/home/bob/member/phone/KEY/p",
                "/home/bob/member/tablet/KEY/s",
                "/home/bob/guest/tv/KEY/t",
            ]
        );
        assert!(matches!(listed.entries[0].state, DeviceState::Valid { .. }));
        assert_eq!(
            listed.entries[3].state,
            DeviceState::CaRevoked {
                held_before: ms(tv.valid_from)
            }
        );
        // Each state is the CA listing's.
        let issued = ca.listing(p.keyring(), now).unwrap();
        for entry in &issued.certificates {
            let mine = listed
                .entries
                .iter()
                .find(|e| e.key.to_string() == entry.key)
                .unwrap();
            assert_eq!(mine.state, entry.state, "{}", entry.key);
        }
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn a_member_device_lists_itself_and_revoked_keys_only() {
        let issuer = Issuer::new().await;
        let phone = issuer.issue("/home/bob/member/phone/KEY/p", 3, 90).await;
        let pib = tempfile::tempdir().unwrap();
        let held = SignedTrustContext::hierarchical(ns())
            .with_version(4)
            .with_revocation(n("/home/bob/member/tv/KEY/t"))
            .with_revocation(n("/home/bob/guest/ann/KEY/a/NDNCERT/v=1"))
            // Never a key outside the namespace or the CA's.
            .with_revocation(n("/home/bob/CA/KEY/old"));
        let (p, shutdown) = device(pib.path(), held).await;
        let now = ms(phone.valid_from) + DAY_MS;
        // Another namespace's CA lists nothing of this one.
        let other_store = tempfile::tempdir().unwrap();
        let other = ca(other_store.path(), &issuer, &[&phone], &[], n("/work/acme"));

        for ca in [None, Some(&other)] {
            let listed = list(&p, &ns(), ca, &Vault::holding(&[&phone]), now)
                .await
                .unwrap();
            assert_eq!(
                listed.scope,
                Scope::ThisDeviceOnly {
                    ca: n("/home/bob/CA")
                }
            );
            assert_eq!(listed.this_device, [KeyName(phone.key_name())]);
            assert_eq!(
                keys(&listed),
                [
                    "/home/bob/member/phone/KEY/p",
                    "/home/bob/guest/ann/KEY/a",
                    "/home/bob/member/tv/KEY/t",
                ]
            );
            assert!(matches!(listed.entries[0].state, DeviceState::Valid { .. }));
            for revoked in &listed.entries[1..] {
                assert_eq!(
                    revoked.state,
                    DeviceState::Revoked {
                        by: RevokedBy::Version {
                            version: 4,
                            lost_at: None,
                        }
                    }
                );
                assert_eq!(revoked.certified, None, "known by name only");
            }
        }
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn an_unreadable_newest_version_refuses_and_names_the_file() {
        let issuer = Issuer::new().await;
        let phone = issuer.issue("/home/bob/member/phone/KEY/p", 3, 90).await;
        let pib = tempfile::tempdir().unwrap();
        // An older version is held; the newest kept is damaged.
        let (p, shutdown) = device(
            pib.path(),
            SignedTrustContext::hierarchical(ns()).with_version(1),
        )
        .await;
        let file = ndn_cert::context_file_path(pib.path(), &ns());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"not a trust context").unwrap();

        let refused = list(
            &p,
            &ns(),
            None,
            &Vault::holding(&[&phone]),
            ms(phone.valid_from),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, code::DEVICES_CONTEXT_UNREADABLE.code);
        assert_eq!(refused.next, NextStep::FixLocal);
        assert_eq!(
            refused.param("file"),
            Some(file.display().to_string().as_str())
        );
        assert!(refused.reason.contains(&file.display().to_string()));
        shutdown.shutdown().await;
    }

    /// When the held version revokes the CA key that issued this device's
    /// certificate, validators refuse its Data: its own listing says so,
    /// as the CA's listing of the same key does.
    #[tokio::test]
    async fn a_member_key_whose_issuer_is_revoked_lists_as_revoked() {
        let issuer = Issuer::new().await;
        let phone = issuer.issue("/home/bob/member/phone/KEY/p", 3, 90).await;
        let pib = tempfile::tempdir().unwrap();
        let held = SignedTrustContext::hierarchical(ns())
            .with_version(5)
            .with_revocation(ca_key());
        let (p, shutdown) = device(pib.path(), held).await;
        let now = ms(phone.valid_from) + DAY_MS;
        let listed = list(&p, &ns(), None, &Vault::holding(&[&phone]), now)
            .await
            .unwrap();
        assert_eq!(keys(&listed), ["/home/bob/member/phone/KEY/p"]);
        assert_eq!(
            listed.entries[0].state,
            DeviceState::Revoked {
                by: RevokedBy::Version {
                    version: 5,
                    lost_at: None,
                }
            }
        );
        shutdown.shutdown().await;
    }

    /// Version `version` of `/home/bob`, its anchor `anchor`'s key, revoking
    /// `revoked`, signed by `by`: the context and its Data.
    async fn signed_version(
        anchor: &Arc<dyn Signer>,
        by: &Arc<dyn Signer>,
        version: u64,
        revoked: &[Name],
    ) -> (SignedTrustContext, Data) {
        let mut ctx = SignedTrustContext::hierarchical(ns()).with_version(version);
        for r in revoked {
            ctx = ctx.with_revocation(r.clone());
        }
        assert!(ctx.add_anchor(ndn_cert::recovery_anchor(Arc::clone(anchor)).await.unwrap()));
        let data = ctx.sign_into_data_async(by.as_ref()).await.unwrap();
        let (ctx, _) = ndn_cert::open_signed_context(&data).unwrap();
        (ctx, data)
    }

    /// A stored version newer than the held one is listed from only when
    /// the held version vouches for it (signed by one of its anchors); one
    /// signed by any other key, here dropping a revocation, is refused.
    #[tokio::test]
    async fn a_newer_stored_version_is_used_only_when_the_held_one_proves_it() {
        let issuer = Issuer::new().await;
        let phone = issuer.issue("/home/bob/member/phone/KEY/p", 3, 90).await;
        let tv = n("/home/bob/member/tv/KEY/t");
        let root: Arc<dyn Signer> = Arc::new(ndn_security::Ed25519Signer::from_seed(
            &[7; 32],
            n("/home/bob/KEY/root"),
        ));
        let other: Arc<dyn Signer> = Arc::new(ndn_security::Ed25519Signer::from_seed(
            &[8; 32],
            n("/home/bob/KEY/other"),
        ));
        let now = ms(phone.valid_from) + DAY_MS;
        let vault = Vault::holding(&[&phone]);

        // Signed by a key the held version does not name: refused.
        let pib = tempfile::tempdir().unwrap();
        let (forged, data) = signed_version(&other, &other, 2, &[]).await;
        ndn_cert::persist_context(pib.path(), &forged, &data).unwrap();
        let (held, _) = signed_version(&root, &root, 1, std::slice::from_ref(&tv)).await;
        let (p, shutdown) = device(pib.path(), held).await;
        let refused = list(&p, &ns(), None, &vault, now).await.unwrap_err();
        assert_eq!(refused.code, code::DEVICES_CONTEXT_UNREADABLE.code);
        assert_eq!(refused.param("why"), Some("not-proven"));
        shutdown.shutdown().await;

        // Signed by the held version's anchor: listed from.
        let pib = tempfile::tempdir().unwrap();
        let (next, data) = signed_version(&root, &root, 2, std::slice::from_ref(&tv)).await;
        ndn_cert::persist_context(pib.path(), &next, &data).unwrap();
        let (held, _) = signed_version(&root, &root, 1, std::slice::from_ref(&tv)).await;
        let (p, shutdown) = device(pib.path(), held).await;
        let listed = list(&p, &ns(), None, &vault, now).await.unwrap();
        let tv_entry = listed.entries.iter().find(|e| e.key == tv).unwrap();
        assert_eq!(
            tv_entry.state,
            DeviceState::Revoked {
                by: RevokedBy::Version {
                    version: 2,
                    lost_at: None,
                }
            }
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn this_devices_renewal_failure_shows_as_renewing_with_its_code() {
        let issuer = Issuer::new().await;
        let phone = issuer.issue("/home/bob/member/phone/KEY/p", 3, 90).await;
        let pib = tempfile::tempdir().unwrap();
        let (p, shutdown) = device(
            pib.path(),
            SignedTrustContext::hierarchical(ns()).with_version(1),
        )
        .await;
        let vault = Vault::holding(&[&phone]);
        // In the last third of its 90 days.
        let now = ms(phone.valid_from) + 80 * DAY_MS;
        let renewing = async |p: &Participant| {
            list(p, &ns(), None, &vault, now).await.unwrap().entries[0]
                .state
                .clone()
        };
        assert_eq!(
            renewing(&p).await,
            DeviceState::Renewing {
                until: ms(phone.valid_until),
                last_failure: None
            }
        );
        // A failure of an older certificate of the key does not count.
        crate::events::renewal_failed(
            &p,
            &phone.key_name(),
            &n("/home/bob/member/phone/KEY/p/NDNCERT/v=0"),
            RenewalState::Failed,
            Some("renewal-failed"),
        );
        assert!(matches!(
            renewing(&p).await,
            DeviceState::Renewing {
                last_failure: None,
                ..
            }
        ));
        crate::events::renewal_failed(
            &p,
            &phone.key_name(),
            &phone.name,
            RenewalState::Refused,
            Some("renewal-refused"),
        );
        assert_eq!(
            renewing(&p).await,
            DeviceState::Renewing {
                until: ms(phone.valid_until),
                last_failure: Some("renewal-refused".into())
            }
        );
        shutdown.shutdown().await;
    }
}
