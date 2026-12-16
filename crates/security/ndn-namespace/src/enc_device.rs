//! The person encryption key on a member or admin device (stage 1d rule
//! 8), and what every node that adopts a person's context keeps of it.
//!
//! - A host on 1d hands the device its [`EncKeys`]
//!   ([`Participant::hold_enc_keys`]). An admin or member identity then has
//!   a delivery key `<ns>/<role>/<device>/32=enc/<id>`: made at enrolment,
//!   before NEW (its signed Data travels in `ENC_DELIVERY`), or, for an
//!   identity enrolled before, when the keys are handed over. Its Data,
//!   signed by the device key, is kept beside the contexts and served with
//!   the device's certificates; guest and node identities make none.
//! - Every node that keeps a version of a person's context also keeps and
//!   serves (`<ns>/32=enc`, [`crate::publish`]) the certificates of the
//!   person and escrow keys its versions name, and their grant sets and
//!   grants, fetched from the nodes serving the namespace. The root device
//!   publishes what its operations signed instead
//!   ([`crate::ContextStore::take_enc_outbox`]).
//! - A device holding a delivery key that does not hold the current key
//!   fetches that key's grant set and grants, verifies each under the held
//!   version (schema rule G) and opens the one sealed to it
//!   ([`EncKeys::apply_grant`]); none opening is `enc-grant-missing`
//!   (logged: the root device's next catch-up pass grants it), which
//!   [`ensure_current`] reports.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::report::code;
use ndn_engine::ForwarderEngine;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{EncKeys, KeyRole, Keyring, SignedTrustContext, Signer};

use crate::publish::PublishedContexts;
use crate::publish::enc::{admits, keyword};
use crate::root::enc::{fetch, is_grant_of, is_target_role, listed, set_prefix};
use crate::{ContextStore, KeyVault, Participant, TrustRefusal};

/// The [`EncKeys`] a host handed its participant, once it did.
#[derive(Default)]
pub(crate) struct EncHeld {
    keys: parking_lot::Mutex<Option<Arc<EncKeys>>>,
}

impl EncHeld {
    fn get(&self) -> Option<Arc<EncKeys>> {
        self.keys.lock().clone()
    }
}

fn grant_missing(why: impl std::fmt::Display) -> Refused {
    Refused {
        reason: Reason::new(NextStep::RetryLater, 2),
        why: format!("enc-grant-missing: {why}"),
        retry_after_ms: None,
    }
}

/// The identity of a device key (`<identity>/KEY/<id>`).
fn identity_of(key: &Name) -> Name {
    Name::from_components(
        key.components()[..key.len().saturating_sub(2)]
            .iter()
            .cloned(),
    )
}

/// Whether `name` is a delivery key of an admin or member identity of `ns`
/// (`<ns>/<role>/<device>/32=enc/<id>`).
fn is_delivery_of(ns: &Name, name: &Name) -> bool {
    let n = ns.len();
    name.len() == n + 4
        && name.has_prefix(ns)
        && name.components()[n + 2] == keyword(b"enc")
        && is_target_role(ns, &identity_of(name).append("KEY").append("x"))
}

impl Participant {
    /// Hold `keys`, this device's person, escrow and delivery keys, from
    /// now on: every admin or member identity it holds a certificate of in
    /// a namespace it keeps (not that namespace's root device) gets its
    /// delivery key, made now when it has none, kept beside the contexts
    /// and served with the device's certificates. A host calls this at each
    /// start on 1d, before it enrolls. Refused when a delivery key cannot
    /// be made or kept (the device then joins later grants only once it
    /// can).
    pub async fn hold_enc_keys(
        &self,
        keys: EncKeys,
        vault: &dyn KeyVault,
    ) -> Result<(), TrustRefusal> {
        *self.enc.keys.lock() = Some(Arc::new(keys));
        let device_keys = vault.keys().map_err(|e| {
            TrustRefusal::new(
                code::KEY_NOT_GENERATED,
                format!("the device's keys cannot be listed: {e}"),
            )
            .with("location", vault.location())
            .with("error", e)
        })?;
        for ctx in self.keyring().contexts() {
            let ns = ctx.namespace();
            if self.ca_for(ns).is_some() {
                continue;
            }
            for key in &device_keys {
                if !is_target_role(ns, key)
                    || ctx.is_revoked(key)
                    || !matches!(vault.issued_certificate(key), Ok(Some(_)))
                {
                    continue;
                }
                let signer = vault.signer(key).map_err(|e| {
                    TrustRefusal::new(
                        code::KEY_NOT_GENERATED,
                        format!("the device key {key} cannot sign its delivery key: {e}"),
                    )
                    .with("key", key)
                })?;
                self.delivery(ns, &identity_of(key), signer).await?;
            }
        }
        Ok(())
    }

    /// The delivery key of `identity` (in `ns`): the one kept whose secret
    /// is held and which `signer`'s key signed, served; else a new one,
    /// signed by `signer`, kept and served (a delivery key dies with the
    /// device key: a device enrolled again under a new key sends a new one).
    /// Its Data wire; `None` when no keys are held.
    async fn delivery(
        &self,
        ns: &Name,
        identity: &Name,
        signer: Arc<dyn Signer>,
    ) -> Result<Option<Bytes>, TrustRefusal> {
        let Some(keys) = self.enc.get() else {
            return Ok(None);
        };
        let not_made = |why: String| {
            TrustRefusal::new(
                code::KEY_NOT_GENERATED,
                format!("no delivery key for {identity}: {why}"),
            )
            .with("identity", identity)
        };
        let held = keys.held().map_err(|e| not_made(e.why))?;
        let under = identity.clone().append_component(keyword(b"enc"));
        let kept = self
            .store()
            .stored_enc_packets(ns)
            .unwrap_or_default()
            .into_iter()
            .find(|wire| {
                Data::decode(wire.clone()).is_ok_and(|d| {
                    d.name.has_prefix(&under)
                        && held.iter().any(|(k, _)| *k == *d.name)
                        && d.sig_info()
                            .and_then(|s| s.key_locator_name())
                            .is_some_and(|l| *l == *signer.key_name())
                })
            });
        let wire = match kept {
            Some(wire) => wire,
            None => {
                let (name, public) = keys.make_delivery(identity).map_err(|e| not_made(e.why))?;
                let wire = crate::root::enc::sign_packet(
                    &signer,
                    DataBuilder::new(name, &ndn_security::wrap_x25519(&public)),
                )
                .await
                .map_err(|e| not_made(e.refusal.reason))?;
                self.store()
                    .persist_enc_packet(ns, &wire)
                    .map_err(not_made)?;
                tracing::info!(target: "security", identity = %identity, "made this device's delivery key for the person encryption key");
                wire
            }
        };
        if let Some(own) = self.own_certs() {
            own.serve_delivery(wire.clone());
        }
        Ok(Some(wire))
    }

    /// At enrolment, before NEW: the delivery-key Data of `identity` in
    /// `ns` (an admin or member identity, keys held), signed by the new
    /// device key `signer`; `None` otherwise or when it cannot be made
    /// (logged: the device joins without the key, and the catch-up pass
    /// grants it later).
    pub(crate) async fn enrolment_delivery(
        &self,
        ns: &Name,
        identity: &Name,
        signer: &Arc<dyn Signer>,
    ) -> Option<Bytes> {
        if !is_target_role(ns, &identity.clone().append("KEY").append("x")) {
            return None;
        }
        match self.delivery(ns, identity, Arc::clone(signer)).await {
            Ok(wire) => wire,
            Err(e) => {
                tracing::warn!(target: "security", identity = %identity, error = %e.reason, "enrolling without a delivery key; the root device's catch-up pass grants the encryption key later");
                None
            }
        }
    }

    /// Once an enrolment stored its certificate, before the identity is
    /// activated ([`crate::enroll::install`]): open `grant` (the one SUCCESS
    /// carried, if any), then keep the namespace's encryption packets. The
    /// device enrolled over a path that may carry only its enrollment, so
    /// what is not reached now is tried again each time its route to `ns`
    /// changes (on a task, up to [`ENROLLED_RETRIES`] times; the periodic
    /// [`ensure_current`] covers the rest). A grant that does not open is
    /// logged.
    pub(crate) async fn enrolled_enc(&self, ns: &Name, grant: Option<&Bytes>) {
        let grant = grant.cloned();
        let decoded = |g: &Option<Bytes>| g.as_ref().and_then(|g| Data::decode(g.clone()).ok());
        let follower = Follower::of(self);
        let mut changes = follower.engine.fib().changes();
        let mut route = route_to(&follower.engine, ns);
        let Err(e) = follower.follow(ns, decoded(&grant)).await else {
            return;
        };
        tracing::info!(target: "security", namespace = %ns, error = %e, "this device does not hold the person encryption key yet; it tries again once its route to the namespace changes");
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let ns = ns.clone();
        runtime.spawn(async move {
            let mut last = e;
            for _ in 0..ENROLLED_RETRIES {
                loop {
                    if changes.changed().await.is_err() {
                        return;
                    }
                    let now = route_to(&follower.engine, &ns);
                    if now != route {
                        route = now;
                        break;
                    }
                }
                match follower.follow(&ns, decoded(&grant)).await {
                    Ok(()) => return,
                    Err(e) => last = e,
                }
            }
            tracing::warn!(target: "security", namespace = %ns, error = %last, "this device does not hold the person encryption key yet; the root device's catch-up pass grants it");
        });
    }
}

/// How many changes of its route to the namespace an enrolled device
/// follows the namespace's encryption packets on before it leaves them to
/// the periodic check.
const ENROLLED_RETRIES: usize = 8;

/// The faces `engine` forwards an Interest for `ns` to (its longest match).
fn route_to(engine: &ForwarderEngine, ns: &Name) -> Vec<u64> {
    let mut faces: Vec<u64> = engine
        .fib()
        .lpm(ns)
        .map(|e| e.nexthops.iter().map(|h| h.face_id.0).collect())
        .unwrap_or_default();
    faces.sort_unstable();
    faces
}

/// Check every namespace this device holds a delivery key in: it holds the
/// current person key, else it fetches the grants and opens its own. What
/// still does not hold it, with why (`enc-grant-missing`, `enc-*`).
pub async fn ensure_current(p: &Participant) -> Vec<(Name, Refused)> {
    let follower = Follower::of(p);
    let Some(keys) = &follower.keys else {
        return Vec::new();
    };
    let held = keys.held().unwrap_or_default();
    let mut missing = Vec::new();
    for ctx in p.keyring().contexts() {
        let ns = ctx.namespace();
        if p.ca_for(ns).is_some() || !held.iter().any(|(k, _)| is_delivery_of(ns, k)) {
            continue;
        }
        let Some(current) = listed(&ctx) else {
            continue;
        };
        if held.iter().any(|(k, _)| *k == current) {
            continue;
        }
        if let Err(e) = follower.follow(ns, None).await {
            missing.push((ns.clone(), e));
        }
    }
    missing
}

/// After `ctx` was kept (stored and published) on `p`: the root device
/// publishes its outbox; any other node keeps the namespace's encryption
/// packets and opens its grant (on a task: logged).
pub(crate) fn kept(p: &Participant, ctx: &SignedTrustContext) {
    let ns = ctx.namespace().clone();
    if p.ca_for(&ns).is_some() {
        crate::root::enc::drain(p.store(), p.publisher(), &ns);
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let follower = Follower::of(p);
    runtime.spawn(async move {
        if let Err(e) = follower.follow(&ns, None).await {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "this device does not hold the person encryption key yet; the root device's catch-up pass grants it");
        }
    });
}

/// Record, in `p`'s store, the certificate of every admin and member device
/// of a held namespace that the engine vouched for and the held version
/// does not revoke, and the namespace's CA certificates their chains rest on
/// ([`ContextStore::record_device_cert`]): the devices a root device
/// recovered on this node grants the person key to, validated through the
/// earlier CA's certificate when nothing serves it any more. How many were
/// newly recorded.
pub fn record_devices(p: &Participant) -> usize {
    let Some(mgr) = p.engine().security() else {
        return 0;
    };
    let mut recorded = 0;
    for ctx in p.keyring().contexts() {
        let ns = ctx.namespace();
        let ca = ns.clone().append("CA");
        for cert in mgr.cert_cache().vouched_under(ns) {
            let key = cert.key_name();
            if !(is_target_role(ns, &key) || key.has_prefix(&ca)) || ctx.is_revoked(&key) {
                continue;
            }
            let Some(wire) = cert.data_wire() else {
                continue;
            };
            match p.store().record_device_cert(ns, &wire) {
                Ok(true) => recorded += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(target: "security", certificate = %cert.name, error = %e, "a device certificate was not recorded; a root device recovered here may not grant it the person key")
                }
            }
        }
    }
    recorded
}

/// Keep [`record_devices`] current: at once, then each time the engine
/// vouches for a certificate it had not (an event, not a timer), until
/// `cancel`.
pub fn spawn_device_record(
    p: Arc<Participant>,
    cancel: tokio_util::sync::CancellationToken,
    tasks: &tokio_util::task::TaskTracker,
) {
    let Some(mut changes) = p
        .engine()
        .security()
        .map(|mgr| mgr.cert_cache().vouched_changes())
    else {
        return;
    };
    tasks.spawn(async move {
        loop {
            record_devices(&p);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                changed = changes.changed() => if changed.is_err() { return },
            }
        }
    });
}

/// What following a namespace's encryption packets works with.
struct Follower {
    engine: ForwarderEngine,
    keyring: Arc<Keyring>,
    store: Arc<dyn ContextStore>,
    publisher: Option<PublishedContexts>,
    keys: Option<Arc<EncKeys>>,
}

impl Follower {
    fn of(p: &Participant) -> Self {
        Self {
            engine: p.engine().clone(),
            keyring: Arc::clone(p.keyring()),
            store: Arc::clone(&p.store),
            publisher: p.publisher().cloned(),
            keys: p.enc.get(),
        }
    }

    /// Drop, from the store and from serving, every packet kept for `ns`
    /// that rests on a key `ctx` revokes ([`crate::publish::enc::revoked_by`]):
    /// a grant set an admin signed before its revocation never shadows the
    /// root's sets afterwards.
    fn purge(&self, ns: &Name, ctx: &SignedTrustContext) {
        let revoked: Vec<Name> = self
            .store
            .stored_enc_packets(ns)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|wire| Data::decode(wire).ok())
            .filter(|data| crate::publish::enc::revoked_by(ctx, data))
            .map(|data| (*data.name).clone())
            .collect();
        for name in &revoked {
            match self.store.forget_enc_packet(ns, name) {
                Ok(()) => {
                    tracing::info!(target: "security", name = %name, "a packet resting on a revoked key is no longer kept")
                }
                Err(e) => {
                    tracing::warn!(target: "security", name = %name, error = %e, "a packet resting on a revoked key is still kept; it is not served")
                }
            }
        }
        if let Some(publisher) = &self.publisher {
            publisher.withdraw_enc(ns, &revoked);
        }
    }

    /// The issuer certificates kept beside `ns`'s encryption packets (the
    /// CA's, the admin devices'), each the newest of its key this node
    /// validated, cached for the validator so this node validates offline.
    /// The publisher serves them under `<ns>` behind every upstream route,
    /// so an Interest for an issuer reaches its owner first and a renewal
    /// is learned there.
    fn cache_kept_issuers(&self, ns: &Name) {
        let Some(cache) = self.engine.security().map(|mgr| mgr.cert_cache_arc()) else {
            return;
        };
        for cert in self.kept_issuers(ns) {
            cache.insert_unverified(cert);
        }
    }

    /// The issuer certificates kept for `ns` (the packets kept that are not
    /// under `<ns>/32=enc`).
    fn kept_issuers(&self, ns: &Name) -> Vec<ndn_security::Certificate> {
        let enc = crate::publish::enc::prefix(ns);
        self.store
            .stored_enc_packets(ns)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|wire| Data::decode(wire).ok())
            .filter(|data| !data.name.has_prefix(&enc))
            .filter_map(|data| ndn_security::Certificate::decode(&data).ok())
            .collect()
    }

    /// Keep, of each key some of `validated` (issuer certificates on a
    /// chain that just validated) certify, only its newest kept
    /// certificate: a renewed issuer replaces the copy kept before.
    fn replace_issuers(&self, ns: &Name, validated: &[Bytes]) {
        let keys: Vec<Name> = validated
            .iter()
            .filter_map(|wire| Data::decode(wire.clone()).ok())
            .filter_map(|data| ndn_security::Certificate::decode(&data).ok())
            .map(|cert| cert.key_name())
            .collect();
        let kept = self.kept_issuers(ns);
        for key in keys {
            let Some(newest) = kept
                .iter()
                .filter(|cert| cert.key_name() == key)
                .map(|cert| &*cert.name)
                .max()
            else {
                continue;
            };
            for cert in kept
                .iter()
                .filter(|cert| cert.key_name() == key && &*cert.name != newest)
            {
                if let Err(e) = self.store.forget_enc_packet(ns, &cert.name) {
                    tracing::warn!(target: "security", certificate = %cert.name, error = %e, "a replaced issuer certificate is still kept; the newer one is used once cached");
                }
            }
        }
    }

    /// Keep and serve `data` when it is a packet of `ns` this node keeps
    /// ([`admits`]) and it validates under the held context (grants and
    /// sets: signed by an admin key, schema rule G; certificates: through
    /// the CA to an anchor), with the issuer certificates on its chain
    /// (served under `<ns>` behind every upstream route). Whether it was
    /// kept. Nothing unvalidated is ever kept or served.
    async fn keep(&self, ns: &Name, data: &Data, validator: &ndn_security::Validator) -> bool {
        if !admits(ns, data) {
            tracing::debug!(target: "security", name = %data.name, "a packet of the wrong shape under the encryption prefix is not kept");
            return false;
        }
        let chain = match validator.validate_chain(data).await {
            ndn_security::ValidationResult::Valid(safe) => match safe.trust_path() {
                ndn_security::safe_data::TrustPath::CertChain(names) => names.clone(),
                _ => Vec::new(),
            },
            other => {
                tracing::warn!(target: "security", name = %data.name, result = ?other, "an encryption packet that does not validate under the held context is neither kept nor served");
                return false;
            }
        };
        let mut wires = vec![data.raw().clone()];
        if let Some(mgr) = self.engine.security() {
            wires.extend(
                chain
                    .into_iter()
                    .filter_map(|name| mgr.cert_cache().get(&Arc::new(name)))
                    .filter_map(|cert| cert.data_wire()),
            );
        }
        for wire in &wires {
            if let Err(e) = self.store.persist_enc_packet(ns, wire) {
                tracing::warn!(target: "security", error = %e, "an encryption packet was not kept; it is served until the next start only");
            }
        }
        self.replace_issuers(ns, &wires[1..]);
        if let Some(publisher) = &self.publisher {
            publisher.publish_enc(ns, std::slice::from_ref(data.raw()));
            publisher.publish_issuers(ns, &wires[1..]);
        }
        true
    }

    /// Keep the certificates, grant sets and grants of every person and
    /// escrow key the held versions of `ns` name, each validated first;
    /// then, holding a delivery key of `ns` and not its current key, open
    /// the grant sealed to it (`first`, a grant given directly, tried
    /// first).
    async fn follow(&self, ns: &Name, first: Option<Data>) -> Result<(), Refused> {
        let Some(ctx) = self
            .keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == ns)
        else {
            return Ok(());
        };
        self.purge(ns, &ctx);
        self.cache_kept_issuers(ns);
        let cancel = tokio_util::sync::CancellationToken::new();
        let _faces = cancel.clone().drop_guard();
        let validator = crate::root::enc::validator(&self.engine, &self.keyring, &cancel);
        let mut keys: Vec<Name> = Vec::new();
        let mut versions: Vec<Arc<SignedTrustContext>> = self
            .store
            .stored_versions(ns)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| s.read.ok().map(|(c, _)| Arc::new(c)))
            .collect();
        versions.push(Arc::clone(&ctx));
        for version in &versions {
            keys.extend(version.keys_with_role(KeyRole::PERSON_ENCRYPTION).cloned());
            keys.extend(version.keys_with_role(KeyRole::ESCROW).cloned());
        }
        keys.extend(
            ctx.revocations()
                .iter()
                .filter(|k| ndn_security::is_enc_key_name(ns, k))
                .cloned(),
        );
        keys.sort();
        keys.dedup();
        let current = listed(&ctx);
        let mut current_grants: Vec<Data> = Vec::new();
        if let Some(grant) = first
            && is_grant_of(ns, current.as_ref().unwrap_or(&Name::root()), &grant.name)
            && self.keep(ns, &grant, &validator).await
        {
            current_grants.push(grant);
        }
        {
            let _bypass = self.publisher.as_ref().map(|p| p.bypass_enc(ns));
            for key in &keys {
                if let Some(cert) = fetch(&self.engine, key.clone(), true).await {
                    self.keep(ns, &cert, &validator).await;
                }
                if ndn_security::is_escrow_key_name(ns, key) {
                    continue;
                }
                let Some(set) = fetch(&self.engine, set_prefix(ns, key), true).await else {
                    continue;
                };
                // Only a set that validated names grants to fetch.
                if !self.keep(ns, &set, &validator).await {
                    continue;
                }
                let content = set.content().cloned().unwrap_or_default();
                for r in content.chunks(16) {
                    let name = crate::root::enc::grant_name_of(ns, key, r);
                    if !is_grant_of(ns, key, &name) {
                        continue;
                    }
                    let Some(grant) = fetch(&self.engine, name, false).await else {
                        continue;
                    };
                    if self.keep(ns, &grant, &validator).await && current.as_ref() == Some(key) {
                        current_grants.push(grant);
                    }
                }
            }
        }
        let (Some(keys), Some(current)) = (&self.keys, current) else {
            return Ok(());
        };
        let held = keys.held().map_err(|e| grant_missing(e.why))?;
        let via: Vec<Name> = held
            .iter()
            .map(|(k, _)| k.clone())
            .filter(|k| is_delivery_of(ns, k))
            .collect();
        if via.is_empty() || held.iter().any(|(k, _)| *k == current) {
            return Ok(());
        }
        let cert = fetch(&self.engine, current.clone(), true)
            .await
            .ok_or_else(|| {
                grant_missing(format_args!(
                    "the certificate of {current} cannot be fetched"
                ))
            })?;
        let cert = ndn_security::resolve(&ctx, &cert, &validator, now_ms()).await?;
        let mut last = grant_missing(format_args!(
            "no grant of {current} is sealed to this device"
        ));
        // Every grant here validated under the held context when kept.
        for grant in current_grants {
            for v in &via {
                match keys.apply_grant(&grant, &cert, v) {
                    Ok(key) => {
                        tracing::info!(target: "security", key = %key, "this device holds the person encryption key");
                        return Ok(());
                    }
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
