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
use crate::publish::enc::{admits, keyword, root_device_signed};
use crate::root::enc::{
    fetch, fetch_past, is_grant_of, is_target_role, listed, set_prefix, set_version,
};
use crate::{ContextStore, KeyVault, Participant, TrustRefusal};

/// The [`EncKeys`] a host handed its participant, once it did.
#[derive(Default)]
pub(crate) struct EncHeld {
    keys: parking_lot::Mutex<Option<Arc<EncKeys>>>,
}

impl EncHeld {
    pub(crate) fn get(&self) -> Option<Arc<EncKeys>> {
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
pub(crate) fn is_delivery_of(ns: &Name, name: &Name) -> bool {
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
        self.serve_handed_up(ns, signer.key_name());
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

    /// Once SUCCESS arrived, before the enrolment stores its certificate
    /// ([`crate::enroll::install`]): open `grant` (the one SUCCESS
    /// carried, if any) alone, one certificate fetch, so the device holds
    /// the key before a host lists the membership and nothing longer delays
    /// the certificate. Then, on a task, keep the namespace's encryption
    /// packets ([`Follower::follow`]). The device enrolled over a path that
    /// may carry only its enrollment, so what is not reached is tried again
    /// each time its route to `ns` changes (up to [`ENROLLED_RETRIES`]
    /// times; the periodic [`ensure_current`] covers the rest). A grant
    /// that does not open is logged.
    /// `approved`: a person approved this enrollment, whose root device is
    /// noted then ([`crate::older::note_root`]).
    pub(crate) async fn enrolled_enc(
        &self,
        ns: &Name,
        grant: Option<&Bytes>,
        approved: Option<crate::older::Approved>,
    ) {
        let grant = grant.cloned();
        let follower = Follower::of(self);
        let mut changes = follower.engine.fib().changes();
        let mut route = route_to(&follower.engine, ns);
        if let Some(grant) = &grant
            && let Err(e) = follower.open_first(ns, grant, approved.as_ref()).await
        {
            tracing::info!(target: "security", namespace = %ns, error = %e, "the grant SUCCESS carried does not open yet; it is tried again as the namespace is followed");
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let ns = ns.clone();
        runtime.spawn(async move {
            let attempt = async |follower: &Follower| {
                if let Some(grant) = &grant {
                    let _ = follower.open_first(&ns, grant, approved.as_ref()).await;
                }
                follower.follow(&ns).await
            };
            let Err(mut last) = attempt(&follower).await else {
                return;
            };
            tracing::info!(target: "security", namespace = %ns, error = %last, "this device does not hold the person encryption key yet; it tries again once its route to the namespace changes");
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
                match attempt(&follower).await {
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

/// The encryption packets this node still lacks of the namespaces it keeps
/// (the root device's aside), as [`ensure_current`] judges them: a key's own
/// name for its certificate (any version), the grant set the held version
/// names or, when it names none, the set's name without its version, and
/// each grant the newest set kept names. Empty, a check asks nobody, unless
/// this device lacks the person key itself, which the check answers.
///
/// Read from the store alone, nothing is fetched. To get what is named,
/// call [`ensure_current`], which keeps only what validates. The names say
/// which namespaces this node keeps: they are for its owner, never for an
/// app or another node.
pub fn missing_packets(p: &Participant) -> Vec<Name> {
    let follower = Follower::of(p);
    p.keyring()
        .contexts()
        .iter()
        .filter(|ctx| p.ca_for(ctx.namespace()).is_none())
        .flat_map(|ctx| follower.missing(ctx.namespace(), ctx))
        .collect()
}

/// Check every namespace this node keeps (the root device's aside): it
/// keeps the certificate of every person and escrow key the held version
/// lists and the grants the newest set it keeps of each names, and, holding
/// a delivery key of it, holds the current person key; else it follows the
/// namespace once (each fetch bounded by its Interest lifetime), and what
/// it still lacks waits for the next check. What still does not hold the
/// current key, with why (`enc-grant-missing`, `enc-*`).
pub async fn ensure_current(p: &Participant) -> Vec<(Name, Refused)> {
    let follower = Follower::of(p);
    let held = follower
        .keys
        .as_ref()
        .and_then(|keys| keys.held().ok())
        .unwrap_or_default();
    let mut missing = Vec::new();
    for ctx in p.keyring().contexts() {
        let ns = ctx.namespace();
        if p.ca_for(ns).is_some() {
            continue;
        }
        let lacks_key = held.iter().any(|(k, _)| is_delivery_of(ns, k))
            && listed(&ctx).is_some_and(|current| !held.iter().any(|(k, _)| *k == current));
        if !lacks_key && follower.missing(ns, &ctx).is_empty() {
            follower.take_older(ns, &ctx).await;
            continue;
        }
        if let Err(e) = follower.follow(ns).await {
            missing.push((ns.clone(), e));
        }
    }
    missing
}

/// Before `ctx` is published on `p`: what root operations on this PIB
/// signed for its namespace moves out of the outbox (durable for serving
/// first) and is served, so the version is announced only once every
/// packet it lists is servable — on a recovered root device too, before
/// its CA runs. A store no root operation wrote into keeps no outbox.
pub(crate) fn publish_outbox(p: &Participant, ctx: &SignedTrustContext) {
    crate::root::enc::drain(p.store(), p.publisher(), ctx.namespace());
}

/// After a version of `ns` was kept on `p`, a node other than its root
/// device keeps the namespace's encryption packets and opens its grant, on
/// a task (logged).
pub(crate) fn kept(p: &Participant, ns: &Name) {
    if p.ca_for(ns).is_some() {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let follower = Follower::of(p);
    let ns = ns.clone();
    runtime.spawn(async move {
        if let Err(e) = follower.follow(&ns).await {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "this device does not hold the person encryption key yet; the root device's catch-up pass grants it");
        }
    });
}

/// [`kept`], awaited: once `ns` is adopted by link, its encryption packets
/// are fetched over the routes it was adopted over, validated and kept
/// before the adoption answers (each fetch bounded by its Interest
/// lifetime). What is not kept is logged; the next [`ensure_current`]
/// follows again.
pub(crate) async fn follow_adopted(p: &Participant, ns: &Name) {
    if p.ca_for(ns).is_some() {
        return;
    }
    if let Err(e) = Follower::of(p).follow(ns).await {
        tracing::warn!(target: "security", namespace = %ns, error = %e, "this device does not hold the person encryption key yet; the root device's catch-up pass grants it");
    }
}

/// Record, in `p`'s store, the certificate of every admin and member device
/// of a held namespace that the engine vouched for and the held version
/// does not revoke, and the namespace's CA certificates their chains rest on
/// ([`ContextStore::record_device_cert`]): the devices a root device
/// recovered on this node grants the person key to, validated through the
/// earlier CA's certificate when nothing serves it any more. Each device
/// key a held version revokes leaves the record (`forget_revoked_devices`),
/// on a root device too. How many were newly recorded.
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
        forget_revoked_devices(p.store(), ns, &ctx);
    }
    recorded
}

/// Drop from `store`'s record of `ns`'s devices
/// ([`ContextStore::record_device_cert`]) each device key `ctx` revokes;
/// the CA certificates recorded stay, for the chains of the devices an
/// earlier CA certified.
fn forget_revoked_devices(store: &dyn ContextStore, ns: &Name, ctx: &SignedTrustContext) {
    let recorded = store.recorded_device_certs(ns).unwrap_or_default();
    for key in recorded
        .into_iter()
        .filter_map(|wire| Data::decode(wire).ok())
        .filter_map(|data| ndn_security::Certificate::decode(&data).ok())
        .map(|cert| cert.key_name())
        .filter(|key| is_target_role(ns, key) && ctx.is_revoked(key))
    {
        match store.forget_device_key(ns, &key) {
            Ok(()) => {
                tracing::info!(target: "security", key = %key, "a revoked device key is no longer recorded")
            }
            Err(e) => {
                tracing::warn!(target: "security", key = %key, error = %e, "a revoked device key is still recorded; the root's catch-up pass refuses it as revoked")
            }
        }
    }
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
    /// root's sets afterwards. The record of the namespace's devices drops
    /// each device key `ctx` revokes ([`forget_revoked_devices`]).
    fn purge(&self, ns: &Name, ctx: &SignedTrustContext) {
        forget_revoked_devices(self.store.as_ref(), ns, ctx);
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
    /// sets: signed by an admin key, schema rule G, that is the root
    /// device's key a held or stored version lists, [`root_device_signed`];
    /// certificates: through the CA to an anchor), with the issuer
    /// certificates on its chain (served under `<ns>` behind every upstream
    /// route). Whether it was kept. Nothing unvalidated is ever kept or
    /// served.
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
        let mut versions: Vec<Arc<SignedTrustContext>> = self
            .store
            .stored_versions(ns)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| s.read.ok().map(|(c, _)| Arc::new(c)))
            .collect();
        versions.extend(self.held(ns));
        if !root_device_signed(ns, versions.iter().map(|v| v.as_ref()), data) {
            tracing::warn!(target: "security", name = %data.name, signer = ?data.sig_info().and_then(|s| s.key_locator_name()), "a grant or grant set not signed by the root device's key (KeyRole::ROOT_DEVICE) of a held version is neither kept nor served: only the root device signs them; if this admin device is lost or stolen, revoke it on the root device");
            return false;
        }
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

    /// Open `grant` (the one SUCCESS carried) alone, kept once it
    /// validates under the held context of `ns`: one certificate fetch, no
    /// walk of the namespace's other packets ([`Self::follow`] does that).
    async fn open_first(
        &self,
        ns: &Name,
        grant: &Bytes,
        approved: Option<&crate::older::Approved>,
    ) -> Result<(), Refused> {
        let Some(ctx) = self.held(ns) else {
            return Ok(());
        };
        let grant = Data::decode(grant.clone()).map_err(|e| {
            grant_missing(format_args!(
                "the grant SUCCESS carried is not a Data packet: {e}"
            ))
        })?;
        let cancel = tokio_util::sync::CancellationToken::new();
        let _faces = cancel.clone().drop_guard();
        let validator = crate::root::enc::validator(&self.engine, &self.keyring, &cancel);
        let current = listed(&ctx);
        let grants = match &current {
            Some(key) if is_grant_of(ns, key, &grant.name) => {
                if self.keep(ns, &grant, &validator).await {
                    if let Some(of) = approved {
                        let store = self.store.as_ref();
                        crate::older::note_root(store, &ctx, &grant, of, &validator).await;
                    }
                    vec![grant]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        self.open(ns, &ctx, current, grants, &validator).await
    }

    /// The held context of `ns`.
    fn held(&self, ns: &Name) -> Option<Arc<SignedTrustContext>> {
        self.keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == ns)
    }

    /// What this node lacks of `ns` ([`missing_packets`]): the certificate
    /// of each person and escrow key `ctx` lists, and of each person key the
    /// grants the newest set it keeps names (the escrow grants among them),
    /// that set being the one `ctx` names ([`KeyRole::GRANT_SET`]) or a
    /// newer one.
    fn missing(&self, ns: &Name, ctx: &SignedTrustContext) -> Vec<Name> {
        let kept: Vec<Data> = self
            .store
            .stored_enc_packets(ns)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|wire| Data::decode(wire).ok())
            .collect();
        let mut missing = Vec::new();
        for key in enc_keys(ns, ctx) {
            if !kept.iter().any(|d| d.name.has_prefix(key)) {
                missing.push(key.clone());
            }
            if ndn_security::is_escrow_key_name(ns, key) {
                continue;
            }
            let sets = set_prefix(ns, key);
            let named = named_set(ctx, &sets);
            let set = kept
                .iter()
                .filter(|d| d.name.has_prefix(&sets))
                .max_by(|a, b| a.name.cmp(&b.name))
                .filter(|set| named.is_none_or(|(_, at)| set_version(&set.name) >= Some(at)));
            let Some(set) = set else {
                missing.push(named.map_or(sets, |(name, _)| name.clone()));
                continue;
            };
            missing.extend(
                set.content()
                    .cloned()
                    .unwrap_or_default()
                    .chunks(16)
                    .map(|r| crate::root::enc::grant_name_of(ns, key, r))
                    .filter(|name| !kept.iter().any(|d| *d.name == *name)),
            );
        }
        missing
    }

    /// Keep the certificates, grant sets and grants of every person and
    /// escrow key the held versions of `ns` name, each validated first;
    /// then, holding a delivery key of `ns` and not its current key, open
    /// the grant sealed to it.
    async fn follow(&self, ns: &Name) -> Result<(), Refused> {
        let Some(ctx) = self.held(ns) else {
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
            keys.extend(enc_keys(ns, version).cloned());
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
        {
            // What others have, not the copies this node keeps.
            let own = self.publisher.as_ref().map(|p| p.face());
            let fetch = |name, prefix| fetch_past(&self.engine, own, name, prefix);
            for key in &keys {
                if let Some(cert) = fetch(key.clone(), true).await {
                    self.keep(ns, &cert, &validator).await;
                }
                if ndn_security::is_escrow_key_name(ns, key) {
                    continue;
                }
                // The newest set reached, kept once it validated; when none
                // validated or it is older than the set the held version
                // names, that one, by its exact name. A set that did not
                // validate decides nothing; a valid older one still names
                // grants to keep (and the check stays incomplete).
                let sets = set_prefix(ns, key);
                let mut set = None;
                if let Some(newest) = fetch(sets.clone(), true).await
                    && self.keep(ns, &newest, &validator).await
                {
                    set = Some(newest);
                }
                if let Some((named, at)) = named_set(&ctx, &sets)
                    && set
                        .as_ref()
                        .is_none_or(|s: &Data| set_version(&s.name) < Some(at))
                    && let Some(exact) = fetch(named.clone(), false).await
                    && self.keep(ns, &exact, &validator).await
                {
                    set = Some(exact);
                }
                let Some(set) = set else {
                    continue;
                };
                let content = set.content().cloned().unwrap_or_default();
                for r in content.chunks(16) {
                    let name = crate::root::enc::grant_name_of(ns, key, r);
                    if !is_grant_of(ns, key, &name) {
                        continue;
                    }
                    let Some(grant) = fetch(name, false).await else {
                        continue;
                    };
                    if self.keep(ns, &grant, &validator).await && current.as_ref() == Some(key) {
                        current_grants.push(grant);
                    }
                }
            }
        }
        let opened = self
            .open(ns, &ctx, current, current_grants, &validator)
            .await;
        self.take_older(ns, &ctx).await;
        opened
    }

    /// Take the person's earlier keys the root device sealed to this device
    /// ([`crate::older::take`]), if one is known that isn't held here.
    async fn take_older(&self, ns: &Name, ctx: &SignedTrustContext) {
        let Some(keys) = &self.keys else { return };
        let cancel = tokio_util::sync::CancellationToken::new();
        let _faces = cancel.clone().drop_guard();
        let validator = crate::root::enc::validator(&self.engine, &self.keyring, &cancel);
        let own = self.publisher.as_ref().map(|p| p.face());
        let store = self.store.as_ref();
        let taken = crate::older::take(store, keys, ctx, &validator, &self.engine, own);
        if let Err(e) = taken.await {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "the person's earlier encryption keys were not taken; they are asked for again");
        }
    }

    /// Holding a delivery key of `ns` and not `current` (the person key
    /// `ctx` lists), open the first of `grants` (of `current`, each
    /// validated when kept) sealed to this device.
    async fn open(
        &self,
        ns: &Name,
        ctx: &SignedTrustContext,
        current: Option<Name>,
        grants: Vec<Data>,
        validator: &ndn_security::Validator,
    ) -> Result<(), Refused> {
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
        let cert = ndn_security::resolve(ctx, &cert, validator, now_ms()).await?;
        let mut last = grant_missing(format_args!(
            "no grant of {current} is sealed to this device"
        ));
        for grant in grants {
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

/// The grant set under `sets` (`<ns>/32=enc/32=grant/<kid>/32=set`) `ctx`
/// names as current when it was signed ([`KeyRole::GRANT_SET`]), with its
/// version.
pub(crate) fn named_set<'a>(ctx: &'a SignedTrustContext, sets: &Name) -> Option<(&'a Name, u64)> {
    ctx.keys_with_role(KeyRole::GRANT_SET)
        .filter(|s| s.has_prefix(sets) && s.len() == sets.len() + 1)
        .find_map(|s| Some((s, set_version(s)?)))
}

/// The person and escrow keys `ctx`, of `ns`, lists: those named as keys of
/// `ns`. Another name listed in the role is no key of it, and is not asked for.
fn enc_keys<'a>(ns: &'a Name, ctx: &'a SignedTrustContext) -> impl Iterator<Item = &'a Name> {
    ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION)
        .chain(ctx.keys_with_role(KeyRole::ESCROW))
        .filter(|key| {
            ndn_security::is_enc_key_name(ns, key) || ndn_security::is_escrow_key_name(ns, key)
        })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
