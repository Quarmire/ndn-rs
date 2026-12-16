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
    /// is held, served; else a new one, signed by `signer`, kept and
    /// served. Its Data wire; `None` when no keys are held.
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
                    d.name.has_prefix(&under) && held.iter().any(|(k, _)| *k == *d.name)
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

    /// After an enrolment installed its certificate: open `grant` (the one
    /// SUCCESS carried, if any), then keep the namespace's encryption
    /// packets. A grant that does not open is logged.
    pub(crate) async fn enrolled_enc(&self, ns: &Name, grant: Option<&Bytes>) {
        let grant = grant.and_then(|g| Data::decode(g.clone()).ok());
        if let Err(e) = Follower::of(self).follow(ns, grant).await {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "this device does not hold the person encryption key yet; the root device's catch-up pass grants it");
        }
    }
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

    fn keep(&self, ns: &Name, data: &Data) {
        if !admits(ns, data) {
            return;
        }
        if let Err(e) = self.store.persist_enc_packet(ns, data.raw()) {
            tracing::warn!(target: "security", name = %data.name, error = %e, "an encryption packet was not kept; it is served until the next start only");
        }
        if let Some(publisher) = &self.publisher {
            publisher.publish_enc(ns, std::slice::from_ref(data.raw()));
        }
    }

    /// Keep the certificates, grant sets and grants of every person and
    /// escrow key the held versions of `ns` name; then, holding a delivery
    /// key of `ns` and not its current key, open the grant sealed to it
    /// (`first`, a grant given directly, tried first).
    async fn follow(&self, ns: &Name, first: Option<Data>) -> Result<(), Refused> {
        let Some(ctx) = self
            .keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == ns)
        else {
            return Ok(());
        };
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
        let mut current_grants: Vec<Data> = first.into_iter().collect();
        {
            let _bypass = self.publisher.as_ref().map(|p| p.bypass_enc(ns));
            for key in &keys {
                if let Some(cert) = fetch(&self.engine, key.clone(), true).await {
                    self.keep(ns, &cert);
                }
                if ndn_security::is_escrow_key_name(ns, key) {
                    continue;
                }
                let Some(set) = fetch(&self.engine, set_prefix(ns, key), true).await else {
                    continue;
                };
                self.keep(ns, &set);
                let content = set.content().cloned().unwrap_or_default();
                for r in content.chunks(16) {
                    let name = crate::root::enc::grant_name_of(ns, key, r);
                    if !is_grant_of(ns, key, &name) {
                        continue;
                    }
                    let Some(grant) = fetch(&self.engine, name, false).await else {
                        continue;
                    };
                    self.keep(ns, &grant);
                    if current.as_ref() == Some(key) {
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
        let cancel = tokio_util::sync::CancellationToken::new();
        let _faces = cancel.clone().drop_guard();
        let validator = crate::root::enc::validator(&self.engine, &self.keyring, &cancel);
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
        for grant in current_grants {
            if !is_grant_of(ns, &current, &grant.name) {
                continue;
            }
            match validator.validate_chain(&grant).await {
                ndn_security::ValidationResult::Valid(_) => {}
                other => {
                    tracing::debug!(target: "security", grant = %grant.name, result = ?other, "a grant that does not validate is not opened");
                    continue;
                }
            }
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
