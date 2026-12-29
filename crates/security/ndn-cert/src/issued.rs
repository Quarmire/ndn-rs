//! The keys the CAs of a host certified, as `ca/issued-list` answers them:
//! the members of each namespace as its CA knows them.
//!
//! A listing is read from the running CA ([`CaState::issued_certificates`]),
//! which loads its durable record (`issued/` and `revoked/` of its store,
//! [`crate::store::FileCaStore`]) when it starts and records every issuance
//! and revocation before it takes effect. The CA's own certificate and those
//! of earlier CAs of its identity are not listed.
//!
//! An entry is one key (renewals add certificates to it), in the state the
//! devices list derives ([`crate::devices::states`]) against the trust
//! context the host holds for exactly the namespace, and in its order. With
//! no such context the listing is refused (`context-not-held`): never
//! judged against an empty context or a parent namespace's.

use std::sync::Arc;

use ndn_packet::Name;
use ndn_security::{Certificate, Keyring, SignedTrustContext};

use crate::ca::CaState;
use crate::devices::{DeviceState, DeviceStates, RevokedHere, revoked_here};
use crate::invites::HostInvites;
use crate::policy::RolePolicy;
use crate::report::{TrustRefusal, code};

/// One key a CA certified.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IssuedEntry {
    /// The name of its newest certificate (latest NotAfter).
    pub certificate: String,
    /// The key (`<identity>/KEY/<id>`).
    pub key: String,
    /// The key's identity: the key name without `KEY/<id>`.
    pub identity: String,
    /// The role of the identity (`admin`, `member`, `node`, `guest`), when
    /// it follows the namespace's role layout `/<ns>/<role>/<device>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The device name of the identity, under the same layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Start of the newest certificate's validity, ISO 8601 basic, UTC
    /// (`20261017T120000Z`).
    pub valid_from: String,
    /// End of the newest certificate's validity, ISO 8601 basic, UTC.
    pub valid_until: String,
    /// The key's state, with the signed instant it was decided against.
    pub state: DeviceState,
}

/// The keys one CA certified, as `ca/issued-list` answers them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaIssuedListing {
    /// The CA's prefix.
    pub ca: String,
    /// The namespace it certifies in.
    pub namespace: String,
    /// In the devices list's order ([`crate::devices::sort`]).
    pub certificates: Vec<IssuedEntry>,
}

/// One CA a host runs, as its issued certificates are listed.
#[derive(Clone)]
pub struct CaIssued {
    state: Arc<CaState>,
    ca_prefix: Name,
    namespace: Name,
    /// Which roles the CA renews.
    roles: Arc<RolePolicy>,
}

impl CaIssued {
    /// The running CA `state`, whose prefix is `ca_prefix`, which certifies
    /// in `namespace` (its prefix for a CA without one) and renews the roles
    /// `roles` says.
    pub fn new(state: Arc<CaState>, ca_prefix: Name, namespace: Name, roles: RolePolicy) -> Self {
        Self {
            state,
            ca_prefix,
            namespace,
            roles: Arc::new(roles),
        }
    }

    /// Whether `name` names this CA: its namespace or its prefix.
    pub fn is_named(&self, name: &Name) -> bool {
        &self.namespace == name || &self.ca_prefix == name
    }

    /// The namespace it certifies in.
    pub fn namespace(&self) -> &Name {
        &self.namespace
    }

    /// The certificates the CA issued.
    pub fn certificates(&self) -> Vec<Certificate> {
        self.state
            .issued_certificates()
            .into_iter()
            .map(|(cert, _)| cert)
            .collect()
    }

    /// The state of every key the CA certified, against `ctx` (the trust
    /// context of its namespace) at `now` (ms since the Unix epoch), with
    /// the certificates `also` (this device's own, which the CA's record
    /// may not hold) besides those it issued.
    pub fn states_with(
        &self,
        ctx: &SignedTrustContext,
        also: &[Certificate],
        now: u64,
    ) -> DeviceStates {
        let mut certs = self.certificates();
        for cert in also {
            if !certs.iter().any(|c| c.name == cert.name) {
                certs.push(cert.clone());
            }
        }
        let here = self.revoked_here(ctx);
        crate::devices::states(ctx, &certs, &here, &self.roles, now)
    }

    /// What revokes a certificate besides `ctx`'s entries for it or its
    /// key ([`revoked_here`]): `ctx` revoking a key on its issuer chain,
    /// else the CA's record revoking it or any certificate of its key.
    pub fn revoked_here<'a>(
        &'a self,
        ctx: &'a SignedTrustContext,
    ) -> impl Fn(&Certificate) -> Option<RevokedHere> + 'a {
        move |cert: &Certificate| {
            revoked_here(
                ctx,
                &self.state.issuer_chain(cert),
                self.state.is_revoked(&cert.name.to_string()),
            )
        }
    }

    /// [`states_with`](Self::states_with) the CA's certificates alone.
    pub fn states(&self, ctx: &SignedTrustContext, now: u64) -> DeviceStates {
        self.states_with(ctx, &[], now)
    }

    /// Every key the CA certified at `now` (ms since the Unix epoch), its
    /// state judged against the trust context `keyring` holds for exactly
    /// the namespace. Refused (`context-not-held`) when it holds none.
    pub fn listing(&self, keyring: &Keyring, now: u64) -> Result<CaIssuedListing, TrustRefusal> {
        let ns = &self.namespace;
        let ctx = keyring.held(ns).ok_or_else(|| {
            TrustRefusal::new(
                code::CONTEXT_NOT_HELD,
                format!(
                    "this node holds no trust context of {ns}, so the keys its CA issued are \
                     not listed (without the context's revocations a revoked key would read \
                     as valid): adopt {ns} again, or repair or restore its stored context \
                     and restart if it could not be read at start"
                ),
            )
            .with("namespace", ns)
        })?;
        let issued = self.certificates();
        let certificates = self
            .states(&ctx, now)
            .entries
            .into_iter()
            .filter_map(|entry| {
                let newest = &entry.certified.as_ref()?.certificate;
                let cert = issued.iter().find(|c| &*c.name == newest)?;
                Some(IssuedEntry {
                    certificate: newest.to_string(),
                    identity: identity_of(&entry.key).to_string(),
                    key: entry.key.to_string(),
                    role: entry.role,
                    device: entry.device,
                    valid_from: iso(cert.valid_from),
                    valid_until: iso(cert.valid_until),
                    state: entry.state,
                })
            })
            .collect();
        Ok(CaIssuedListing {
            ca: self.ca_prefix.to_string(),
            namespace: self.namespace.to_string(),
            certificates,
        })
    }
}

/// The certificates every CA of a host issued: what `ca/issued-list` acts
/// on. A request names its CA by namespace or prefix; naming none lists
/// every CA's.
#[derive(Clone)]
pub struct HostIssued {
    cas: Vec<CaIssued>,
    /// The trust contexts the host holds, which revocation is judged against.
    keyring: Arc<Keyring>,
}

impl HostIssued {
    pub fn new(cas: Vec<CaIssued>, keyring: Arc<Keyring>) -> Self {
        Self { cas, keyring }
    }

    /// The certificates of the CA `ca` names, or of every CA of the host
    /// when none is named.
    pub fn list(&self, ca: Option<&Name>) -> Result<Vec<CaIssuedListing>, TrustRefusal> {
        if self.cas.is_empty() {
            return Err(TrustRefusal::new(
                code::ISSUED_NO_CA,
                "this node runs no CA, so it issued no certificates",
            ));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let Some(name) = ca else {
            return self
                .cas
                .iter()
                .map(|c| c.listing(&self.keyring, now))
                .collect();
        };
        match self.cas.iter().find(|c| c.is_named(name)) {
            Some(c) => Ok(vec![c.listing(&self.keyring, now)?]),
            None => {
                let held = self
                    .cas
                    .iter()
                    .map(|c| c.namespace.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(TrustRefusal::new(
                    code::ISSUED_CA_UNKNOWN,
                    format!("this node runs no CA of {name}; it runs the CAs of {held}"),
                )
                .with("requested", name)
                .with("namespaces", held))
            }
        }
    }
}

/// The CAs a host runs, as its management acts on them: their invites
/// (`ca/invite-*`) and the certificates they issued (`ca/issued-list`).
#[derive(Clone)]
pub struct HostCas {
    invites: HostInvites,
    issued: HostIssued,
}

impl HostCas {
    pub fn new(invites: HostInvites, issued: HostIssued) -> Self {
        Self { invites, issued }
    }

    pub fn invites(&self) -> &HostInvites {
        &self.invites
    }

    pub fn issued(&self) -> &HostIssued {
        &self.issued
    }
}

/// The identity of `key`: `<identity>/KEY/<id>` without `KEY/<id>`; a name
/// of another shape is its own identity.
fn identity_of(key: &Name) -> Name {
    if ndn_security::cert_name::is_key_name(key) {
        Name::from_components(key.components()[..key.len() - 2].iter().cloned())
    } else {
        key.clone()
    }
}

/// `ns` since the Unix epoch, as ISO 8601 basic, UTC.
fn iso(ns: u64) -> String {
    crate::approval::iso_secs(ns / 1_000_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{CaConfig, serialize_cert};
    use crate::challenge::ChallengeHandler;
    use crate::devices::{DeviceState, RevokedBy};
    use crate::policy::RolePolicy;
    use crate::store::{CaStore, FileCaStore};
    use crate::{HierarchicalPolicy, NopChallenge};
    use ndn_security::SecurityManager;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn ca_key() -> Name {
        n("/home/bob/CA/KEY/ca")
    }

    /// A namespace CA of `/home/bob` (root `/home/bob/KEY/root`), backed by
    /// a store in `dir` that records `phone`, `tv` and `tablet` as issued
    /// and `tv` as revoked.
    async fn ca_with_store(dir: &std::path::Path) -> (Arc<CaState>, Vec<Certificate>) {
        let root = n("/home/bob/KEY/root");
        let mgr = SecurityManager::new();
        let public_key = |mgr: &SecurityManager, key: &Name| {
            mgr.get_signer_sync(key).unwrap().public_key().unwrap()
        };
        mgr.generate_ed25519_from_seed(root.clone(), &[1; 32])
            .unwrap();
        mgr.issue_self_signed(&root, public_key(&mgr, &root), u64::MAX)
            .unwrap();
        mgr.generate_ed25519_from_seed(ca_key(), &[2; 32]).unwrap();
        mgr.certify(&ca_key(), public_key(&mgr, &ca_key()), &root, 86_400_000)
            .await
            .unwrap();

        let store = FileCaStore::open(dir).unwrap();
        let mut issued = Vec::new();
        for (seed, key) in [
            (3, "/home/bob/member/phone/KEY/p"),
            (4, "/home/bob/guest/tv/KEY/t"),
            (5, "/home/bob/member/tablet/KEY/s"),
        ] {
            let key = n(key);
            mgr.generate_ed25519_from_seed(key.clone(), &[seed; 32])
                .unwrap();
            let cert = mgr
                .certify(&key, public_key(&mgr, &key), &ca_key(), 86_400_000)
                .await
                .unwrap();
            store
                .record_issued(&cert.name.to_string(), &serialize_cert(&cert))
                .unwrap();
            issued.push(cert);
        }
        store.record_revoked(&issued[1].name.to_string()).unwrap();

        let challenges: Vec<Box<dyn ChallengeHandler>> = vec![Box::new(NopChallenge::new())];
        let config = CaConfig::new(
            n("/home/bob"),
            "namespace CA".into(),
            std::time::Duration::from_secs(86_400),
            std::time::Duration::from_secs(86_400),
            challenges,
            Box::new(HierarchicalPolicy),
        )
        .with_signing_key(ca_key());
        let store: Arc<dyn CaStore> = Arc::new(store);
        let state = CaState::with_store(config, Arc::new(mgr), store).unwrap();
        (Arc::new(state), issued)
    }

    fn host(state: Arc<CaState>, keyring: Arc<Keyring>) -> HostIssued {
        HostIssued::new(
            vec![CaIssued::new(
                state,
                n("/home/bob"),
                n("/home/bob"),
                RolePolicy::new(n("/home/bob")),
            )],
            keyring,
        )
    }

    /// A keyring holding a context of `/home/bob` revoking nothing.
    fn holding() -> Arc<Keyring> {
        let keyring = Keyring::new();
        keyring
            .adopt(Arc::new(
                SignedTrustContext::hierarchical(n("/home/bob")).with_version(1),
            ))
            .unwrap();
        Arc::new(keyring)
    }

    /// Every key the store records a certificate of is listed with its
    /// identity, role, device and validity, in the states' order; the one
    /// the store records as revoked is revoked by the CA; the CA's own
    /// certificate is not listed.
    #[tokio::test]
    async fn lists_what_the_store_records() {
        let dir = tempfile::tempdir().unwrap();
        let (state, issued) = ca_with_store(dir.path()).await;
        let listed = host(state, holding()).list(None).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].ca, "/home/bob");
        assert_eq!(listed[0].namespace, "/home/bob");
        let certs = &listed[0].certificates;
        let identities: Vec<&str> = certs.iter().map(|c| c.identity.as_str()).collect();
        assert_eq!(
            identities,
            [
                "/home/bob/member/phone",
                "/home/bob/member/tablet",
                "/home/bob/guest/tv"
            ]
        );
        let tv = &certs[2];
        assert_eq!(tv.certificate, issued[1].name.to_string());
        assert_eq!(tv.key, "/home/bob/guest/tv/KEY/t");
        assert_eq!(tv.role.as_deref(), Some("guest"));
        assert_eq!(tv.device.as_deref(), Some("tv"));
        assert_eq!(
            tv.state,
            DeviceState::CaRevoked {
                held_before: issued[1].valid_from / 1_000_000
            },
            "the store records it revoked"
        );
        assert!(tv.valid_from.ends_with('Z') && tv.valid_from < tv.valid_until);
        assert!(matches!(certs[0].state, DeviceState::Valid { .. }));
        assert!(matches!(certs[1].state, DeviceState::Valid { .. }));
        assert!(
            certs.iter().all(|c| !c.key.starts_with("/home/bob/CA/")),
            "the CA's own certificate is not listed"
        );
        let json = serde_json::to_string(&listed).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<CaIssuedListing>>(&json).unwrap(),
            listed
        );
    }

    /// The held trust context revokes a key (that key only), or the CA's
    /// key on every chain (each key).
    #[tokio::test]
    async fn the_held_context_revokes_a_key_or_its_chain() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = ca_with_store(dir.path()).await;
        let keyring = Arc::new(Keyring::new());
        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_version(2)
            .with_revocation(n("/home/bob/member/tablet/KEY/s"));
        keyring.adopt(Arc::new(ctx)).unwrap();
        let hosted = host(Arc::clone(&state), Arc::clone(&keyring));
        let states: Vec<(String, DeviceState)> = hosted.list(None).unwrap()[0]
            .certificates
            .iter()
            .map(|c| (c.device.clone().unwrap(), c.state.clone()))
            .collect();
        assert!(matches!(&states[0], (d, DeviceState::Valid { .. }) if d == "phone"));
        assert!(matches!(&states[1], (d, DeviceState::CaRevoked { .. }) if d == "tv"));
        assert_eq!(
            states[2],
            (
                "tablet".to_owned(),
                DeviceState::Revoked {
                    by: RevokedBy::Version {
                        version: 2,
                        lost_at: None,
                    }
                }
            )
        );

        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_version(3)
            .with_revocation(ca_key());
        keyring.adopt_update(Arc::new(ctx)).unwrap();
        assert!(
            hosted.list(None).unwrap()[0]
                .certificates
                .iter()
                .all(|c| matches!(c.state, DeviceState::Revoked { .. })),
            "a revoked issuer revokes every certificate it signed"
        );
    }

    /// Each key's state is the devices list's, at the instant asked: the
    /// same keys lapse once their NotAfter passed (no role is in
    /// `DataRequiresCut` here), the revoked one stays revoked.
    #[tokio::test]
    async fn issued_listing_reports_state() {
        let dir = tempfile::tempdir().unwrap();
        let (state, issued) = ca_with_store(dir.path()).await;
        let keyring = holding();
        let ca = CaIssued::new(
            state,
            n("/home/bob"),
            n("/home/bob"),
            RolePolicy::new(n("/home/bob")),
        );
        let now = issued[0].valid_from / 1_000_000;
        // Past every certificate's NotAfter (they were issued a few ms apart).
        let until = issued.iter().map(|c| c.valid_until).max().unwrap() / 1_000_000;
        let listed = ca.listing(&keyring, now).unwrap();
        let held = SignedTrustContext::hierarchical(n("/home/bob"));
        let want = ca.states(&held, now);
        assert_eq!(
            listed
                .certificates
                .iter()
                .map(|c| (c.key.clone(), c.state.clone()))
                .collect::<Vec<_>>(),
            want.entries
                .iter()
                .map(|e| (e.key.to_string(), e.state.clone()))
                .collect::<Vec<_>>(),
            "the listing is the states, in their order"
        );
        assert_eq!(
            listed.certificates[0].state,
            DeviceState::Valid {
                until: issued[0].valid_until / 1_000_000
            }
        );
        let later = ca.listing(&keyring, until + 1).unwrap();
        let lapsed: Vec<(&str, &DeviceState)> = later
            .certificates
            .iter()
            .map(|c| (c.device.as_deref().unwrap(), &c.state))
            .collect();
        // Revoked at the CA only comes before lapsed.
        assert!(
            matches!(lapsed[0], ("tv", DeviceState::CaRevoked { .. })),
            "{lapsed:?}"
        );
        for (device, state) in &lapsed[1..] {
            assert!(
                matches!(state, DeviceState::Lapsed { .. }),
                "{device}: {state:?}"
            );
        }
    }

    /// `ca/issued-list` JSON carries each key's tagged state with its
    /// signed instant, and no `revoked` bool.
    #[tokio::test]
    async fn issued_list_json_has_state_and_no_revoked_bool() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = ca_with_store(dir.path()).await;
        let listed = host(state, holding()).list(None).unwrap();
        let json = serde_json::to_value(&listed).unwrap();
        let entries = json[0]["certificates"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        for entry in entries {
            assert!(entry.get("revoked").is_none(), "{entry}");
            let state = &entry["state"];
            match state["state"].as_str().unwrap() {
                "valid" | "renewing" => assert!(state["until"].is_u64(), "{state}"),
                "ca-revoked" => assert!(state["held_before"].is_u64(), "{state}"),
                other => panic!("unexpected state {other}"),
            }
        }
    }

    /// Following a version that revokes one key with a cut and one without:
    /// both are revoked here (never renewed, device name free), the
    /// certificate of the key revoked with a cut stays served (readers
    /// verify the packets the cut accepts with it), the other is withdrawn.
    #[tokio::test]
    async fn a_key_revoked_with_a_cut_keeps_its_certificate_served() {
        let dir = tempfile::tempdir().unwrap();
        let (state, issued) = ca_with_store(dir.path()).await;
        let (phone, tablet) = (&issued[0], &issued[2]);
        let mut cut = ndn_security::RevocationCut::new(phone.key_name());
        cut.add_seq(&n("/home/bob/member/phone/32=log/notes"), 1);
        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_version(2)
            .with_revocation(phone.key_name())
            .with_revocation_cut(cut)
            .with_revocation(tablet.key_name());
        state.follow_context(&ctx).unwrap();

        let (phone_name, tablet_name) = (phone.name.to_string(), tablet.name.to_string());
        assert!(state.is_revoked(&phone_name) && state.is_revoked(&tablet_name));
        assert!(state.get_served_cert(&phone_name).is_some());
        assert!(state.served_cert_under(&phone.key_name()).is_some());
        assert!(state.get_served_cert(&tablet_name).is_none());
        assert!(state.served_cert_under(&tablet.key_name()).is_none());
    }

    /// A key the namespace's trust context revokes gets no certificate, also
    /// when an earlier CA certified it: a recovery makes a new one, which has
    /// issued nothing yet. Nobody is asked to approve it.
    #[tokio::test]
    async fn a_revoked_key_of_an_earlier_ca_is_not_certified() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = ca_with_store(dir.path()).await;
        let old = n("/home/bob/member/laptop/KEY/l");
        let asks = |key: Name| async move {
            let signer = ndn_security::Ed25519Signer::from_seed(&[9; 32], key.clone());
            let mut session = crate::EnrollmentSession::new(key, Arc::new(signer), 86_400);
            session.new_request_body().await.unwrap()
        };
        let body = asks(old.clone()).await;
        state.handle_new(&body).await.unwrap();
        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_version(2)
            .with_revocation(old.clone())
            .with_revocation_cut(ndn_security::RevocationCut::new(old));
        state.follow_context(&ctx).unwrap();
        let refused = state.handle_new(&body).await.unwrap_err();
        assert!(refused.to_string().contains("make a new key"), "{refused}");
        let new = asks(n("/home/bob/member/laptop/KEY/m")).await;
        state.handle_new(&new).await.unwrap();
    }

    /// A signer names its key as a KeyLocator may: the key, a certificate of
    /// it, or a certificate without its version. Revoked under one, it is
    /// revoked under each.
    #[tokio::test]
    async fn a_revoked_key_is_revoked_however_a_signer_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let (state, issued) = ca_with_store(dir.path()).await;
        let (phone, tv) = (&issued[0], &issued[1]);
        let unversioned = |cert: &Certificate| {
            let comps = cert.name.components();
            let name = Name::from_components(comps[..comps.len() - 1].iter().cloned());
            assert!(ndn_security::cert_name::is_unversioned_cert_name(&name));
            name.to_string()
        };
        assert!(state.is_revoked(&tv.key_name().to_string()));
        assert!(state.is_revoked(&tv.name.to_string()));
        assert!(state.is_revoked(&unversioned(tv)));
        assert!(!state.is_revoked(&unversioned(phone)));
    }

    /// Without a held context of exactly the CA's namespace the states
    /// cannot be judged (a key a version revokes would read as valid):
    /// refused, never judged against an empty context or a parent's.
    #[tokio::test]
    async fn no_held_context_of_the_namespace_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = ca_with_store(dir.path()).await;
        let keyring = Arc::new(Keyring::new());
        let hosted = host(Arc::clone(&state), Arc::clone(&keyring));
        let refused = hosted.list(None).unwrap_err();
        assert_eq!(refused.code, code::CONTEXT_NOT_HELD.code);
        assert_eq!(refused.params.get("namespace").unwrap(), "/home/bob");
        // A held parent context is not the namespace's.
        keyring
            .adopt(Arc::new(
                SignedTrustContext::hierarchical(n("/home")).with_version(1),
            ))
            .unwrap();
        let refused = hosted.list(Some(&n("/home/bob"))).unwrap_err();
        assert_eq!(refused.code, code::CONTEXT_NOT_HELD.code);
    }

    /// A certificate of this device's own key the CA's record does not
    /// hold (a renewal) is still revoked at the CA when the CA's record
    /// revokes another certificate of the same key.
    #[tokio::test]
    async fn the_ca_record_revokes_every_certificate_of_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let (state, issued) = ca_with_store(dir.path()).await;
        let ca = CaIssued::new(
            state,
            n("/home/bob"),
            n("/home/bob"),
            RolePolicy::new(n("/home/bob")),
        );
        let mut renewal = issued[1].clone();
        renewal.name = Arc::new(n("/home/bob/guest/tv/KEY/t/NDNCERT/v=99"));
        renewal.valid_until += 1_000_000_000;
        let held = SignedTrustContext::hierarchical(n("/home/bob"));
        let now = issued[1].valid_from / 1_000_000;
        let got = ca.states_with(&held, &[renewal], now);
        let tv = got
            .entries
            .iter()
            .find(|e| e.key == n("/home/bob/guest/tv/KEY/t"))
            .unwrap();
        assert!(
            matches!(tv.state, DeviceState::CaRevoked { .. }),
            "{:?}",
            tv.state
        );
    }

    /// No CA, and a CA the host does not run, are refused with their codes;
    /// a CA is named by its namespace or prefix.
    #[tokio::test]
    async fn refusals_are_coded() {
        let none = HostIssued::new(Vec::new(), Arc::new(Keyring::new()));
        assert_eq!(none.list(None).unwrap_err().code, code::ISSUED_NO_CA.code);
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = ca_with_store(dir.path()).await;
        let hosted = host(state, holding());
        let unknown = hosted.list(Some(&n("/work/acme"))).unwrap_err();
        assert_eq!(unknown.code, code::ISSUED_CA_UNKNOWN.code);
        assert_eq!(unknown.params.get("namespaces").unwrap(), "/home/bob");
        assert_eq!(hosted.list(Some(&n("/home/bob"))).unwrap().len(), 1);
    }
}
