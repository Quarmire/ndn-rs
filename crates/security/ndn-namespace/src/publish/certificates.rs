//! Serving the device's own certificates.
//!
//! A validator that meets Data this device signed follows its KeyLocator
//! (the key name, `/<id>/KEY/<key-id>`) and fetches the newest valid
//! certificate under it with CanBePrefix. The namespace CA serves every
//! certificate it issued, but only where routing reaches the CA; by NDN
//! convention a producer also makes its own certificate retrievable, so a
//! relay that routes a device's prefix toward the device resolves the chain
//! there as well. [`OwnCertificates`] serves, on one in-process face with a
//! FIB entry per key name:
//!
//! - the certificates the host keeps (a forwarder's PIB: every valid
//!   certificate of each key, a root device's CA and device certificates,
//!   the issuer certificates kept at enrollment and renewal — after the root
//!   device that ran the CA was replaced, nobody else may serve the earlier
//!   CA's certificate), and one an enrollment or a renewal adds while the
//!   device runs (a renewed certificate has its own name, so the old one
//!   stays retrievable by name while the key name resolves to the new one);
//! - every valid certificate the engine's key store caches for each key the
//!   device signs with (the node key and every signing identity's), kept or
//!   not: an ephemeral identity serves its self-signed certificate, so a
//!   verifier resolves its KeyLocator here;
//! - the device's delivery keys (`<identity>/32=enc/<id>`, signed by its
//!   device key; stage 1d), which the root device's catch-up pass fetches
//!   with CanBePrefix under `<identity>/32=enc`.
//!
//! Which certificate answers is [`ndn_security::CertSet`]'s rule. A
//! certificate that a held trust context revokes (its key, or the
//! certificate itself) is not served, and is withdrawn once a context
//! version revoking it is adopted — unless the version revokes its key with
//! a revocation cut: a reader verifies the packets the cut accepts with
//! that certificate, so it stays served ([`stops_serving`]). One whose
//! issuer the context revokes is never served: no cut excuses an issuer.

use std::sync::{Arc, PoisonError, RwLock};

use bytes::Bytes;
use ndn_app::Producer;
use ndn_engine::ForwarderEngine;
use ndn_face::local::InProcFace;
use ndn_packet::{Data, Interest, NackReason, Name};
use ndn_security::cert_name::key_name_of;
use ndn_security::{CertSet, Certificate, Keyring, SecurityManager, SignedTrustContext};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// The certificates this device serves, by certificate name.
pub struct OwnCertificates {
    engine: ForwarderEngine,
    face_id: FaceId,
    certs: RwLock<CertSet>,
    /// Delivery-key Data by name.
    deliveries: RwLock<std::collections::BTreeMap<Name, Bytes>>,
}

impl OwnCertificates {
    /// Serve `stored` (the certificate Data the host keeps) and the
    /// certificates the engine's key store caches for `signing_keys` (the
    /// keys the device signs with: its node key and each signing identity's)
    /// that `keyring` does not revoke, now and as long as `cancel` runs, and
    /// withdraw each one a context adopted later revokes. The server runs on
    /// `tasks`: cancel, then close and await `tasks`, and it has ended.
    pub fn spawn(
        engine: &ForwarderEngine,
        stored: Vec<Bytes>,
        signing_keys: &[Name],
        keyring: &Keyring,
        cancel: CancellationToken,
        tasks: &TaskTracker,
    ) -> Arc<Self> {
        let face_id = engine.faces().alloc_id();
        let (face, handle) = InProcFace::new(face_id, 64);
        engine.add_face(face, cancel.clone());
        let own = Arc::new(Self {
            engine: engine.clone(),
            face_id,
            certs: RwLock::new(CertSet::new()),
            deliveries: RwLock::new(std::collections::BTreeMap::new()),
        });
        let running: Vec<Bytes> = engine
            .security()
            .map(|mgr| {
                signing_keys
                    .iter()
                    .flat_map(|key| running_certificates(&mgr, key))
                    .collect()
            })
            .unwrap_or_default();
        for wire in stored.into_iter().chain(running) {
            match Data::decode(wire.clone()) {
                Ok(cert)
                    if stops_serving(
                        &keyring.context_for(&cert.name),
                        &cert.name,
                        Certificate::decode(&cert)
                            .ok()
                            .and_then(|c| c.issuer)
                            .as_deref(),
                    ) =>
                {
                    tracing::info!(
                        target: "security",
                        certificate = %cert.name,
                        "not serving a certificate the held trust context revokes"
                    );
                }
                Ok(_) => own.serve(wire),
                Err(e) => tracing::warn!(
                    target: "security",
                    error = %e,
                    "not serving an undecodable stored certificate"
                ),
            }
        }
        let weak = Arc::downgrade(&own);
        keyring.on_revocation(move |ctx, _| {
            if let Some(own) = weak.upgrade() {
                own.withdraw_where(|cert| stops_serving(ctx, &cert.name, cert.issuer.as_deref()));
            }
        });
        let served = Arc::downgrade(&own);
        let producer = Producer::from_handle(handle, Name::root());
        tasks.spawn(async move {
            let serving = producer.serve(|interest, responder| {
                let reply = served.upgrade().and_then(|own| own.answer(&interest));
                async move {
                    let _ = match reply {
                        Some(wire) => responder.respond_bytes(wire).await,
                        None => responder.nack(NackReason::NoRoute).await,
                    };
                }
            });
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                result = serving => result,
            };
            if let Err(e) = result {
                tracing::error!(target: "security", error = %e, "certificate server exited");
            }
        });
        own
    }

    /// Serve the certificate Data `wire` from now on, beside the other
    /// certificates of its key. A certificate already served under its name
    /// (several sources can hold the same one) is served once: no second
    /// entry, FIB route or log line.
    pub fn serve(&self, wire: Bytes) {
        let cert = match Data::decode(wire.clone())
            .map_err(|e| e.to_string())
            .and_then(|data| Certificate::decode(&data).map_err(|e| e.to_string()))
        {
            Ok(cert) => cert,
            Err(e) => {
                tracing::warn!(target: "security", error = %e, "not serving an undecodable certificate");
                return;
            }
        };
        let name = (*cert.name).clone();
        let key = key_name_of(&name);
        {
            // The route is added under the lock `withdraw_where` removes it
            // under, so the two never interleave.
            let mut certs = self.certs.write().unwrap_or_else(PoisonError::into_inner);
            let routed = certs.holds_key(&key);
            if !certs.insert(cert, wire) {
                return;
            }
            if !routed {
                self.engine.fib().add_nexthop(&key, self.face_id, 0);
            }
        }
        tracing::info!(target: "security", certificate = %name, "serving this node's certificate");
    }

    /// Serve the delivery-key Data `wire` (`<identity>/32=enc/<id>`) from
    /// now on, by name and under `<identity>/32=enc`.
    pub fn serve_delivery(&self, wire: Bytes) {
        let Ok(data) = Data::decode(wire.clone()) else {
            tracing::warn!(target: "security", "not serving an undecodable delivery key");
            return;
        };
        let name = (*data.name).clone();
        let under = Name::from_components(
            name.components()[..name.len().saturating_sub(1)]
                .iter()
                .cloned(),
        );
        let mut deliveries = self
            .deliveries
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if deliveries.insert(name.clone(), wire).is_none() {
            self.engine.fib().add_nexthop(&under, self.face_id, 0);
            tracing::info!(target: "security", key = %name, "serving this node's delivery key");
        }
    }

    fn withdraw_where(&self, revoked: impl Fn(&Certificate) -> bool) {
        let mut certs = self.certs.write().unwrap_or_else(PoisonError::into_inner);
        let withdrawn = certs.remove_where(revoked);
        for name in &withdrawn {
            tracing::info!(
                target: "security",
                certificate = %name,
                "revoked: no longer serving this node's certificate"
            );
        }
        for key in withdrawn.iter().map(key_name_of) {
            if !certs.holds_key(&key) {
                self.engine.fib().remove_nexthop(&key, self.face_id);
            }
        }
    }

    /// The certificate `interest` asks for ([`CertSet::answer`]), else the
    /// delivery key.
    fn answer(&self, interest: &Interest) -> Option<Bytes> {
        let certs = self.certs.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(wire) = certs.answer(interest.name.as_ref(), interest.selectors().can_be_prefix)
        {
            return Some(wire);
        }
        let name: &Name = interest.name.as_ref();
        let deliveries = self
            .deliveries
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(wire) = deliveries.get(name) {
            return Some(wire.clone());
        }
        if !interest.selectors().can_be_prefix {
            return None;
        }
        deliveries
            .range(name.clone()..)
            .take_while(|(n, _)| n.has_prefix(name))
            .last()
            .map(|(_, wire)| wire.clone())
    }

    /// The newest certificate valid now this device serves under `name` (a
    /// key name or a certificate name).
    pub fn certificate(&self, name: &Name) -> Option<Certificate> {
        let certs = self.certs.read().unwrap_or_else(PoisonError::into_inner);
        certs.newest_valid(name).cloned()
    }

    /// This device's certificate of `key` and the issuer certificates it
    /// serves after it, nearest first ([`CertSet::chain_of`]): what a link
    /// hello carries, so the other device can validate it without fetching
    /// anything. Empty when it serves no valid certificate of `key`.
    pub fn chain_of(&self, key: &Name) -> Vec<Bytes> {
        let certs = self.certs.read().unwrap_or_else(PoisonError::into_inner);
        certs.chain_of(key)
    }
}

/// Whether a device stops serving the certificate `cert`, issued by
/// `issuer`, once it holds `ctx`: `ctx` revokes it (its key, or the
/// certificate itself) without a revocation cut for its key that names
/// something, or revokes its issuer's key (another key's). A key revoked with such a cut keeps its
/// certificates served — they authorize only the packets the cut accepts —
/// but never one under a revoked issuer, which authorizes nothing and, held
/// by a peer, would hide a re-certification under a new issuer.
fn stops_serving(ctx: &SignedTrustContext, cert: &Name, issuer: Option<&Name>) -> bool {
    let issuer_revoked = issuer
        .is_some_and(|issuer| key_name_of(issuer) != key_name_of(cert) && ctx.is_revoked(issuer));
    let accepts = |c: &ndn_security::RevocationCut| !c.names_nothing();
    issuer_revoked
        || (ctx.is_revoked(cert) && !ctx.revocation_cut(&key_name_of(cert)).is_some_and(accepts))
}

/// The certificate Data the engine's key store caches for `key`: every
/// valid one (an ephemeral identity's self-signed certificate, or one
/// issued for a kept key).
fn running_certificates(mgr: &SecurityManager, key: &Name) -> Vec<Bytes> {
    mgr.cert_cache()
        .all(key)
        .iter()
        .filter(|cert| cert.is_valid_now())
        .filter_map(Certificate::data_wire)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_security::RevocationCut;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// A certificate of a key revoked with a cut stays served (readers
    /// verify the packets the cut accepts with it); one of a key revoked
    /// without a cut is withdrawn; an unrevoked one is served.
    #[test]
    fn certificates_of_a_key_revoked_with_a_cut_stay_served() {
        let (cut_key, bare_key) = (
            n("/home/bob/member/phone/KEY/k"),
            n("/home/bob/member/tablet/KEY/t"),
        );
        let mut cut = RevocationCut::new(cut_key.clone());
        cut.add_seq(&n("/home/bob/member/phone/32=log/notes"), 3);
        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_revocation(cut_key.clone())
            .with_revocation_cut(cut)
            .with_revocation(bare_key.clone());
        assert!(!stops_serving(
            &ctx,
            &cut_key.clone().append("NDNCERT").append("v1"),
            None
        ));
        assert!(stops_serving(
            &ctx,
            &bare_key.clone().append("NDNCERT").append("v1"),
            None
        ));
        assert!(!stops_serving(
            &ctx,
            &n("/home/bob/member/laptop/KEY/l/NDNCERT/v1"),
            None
        ));
    }

    /// Q-A review 5: after a compromised recovery, the old (revoked) CA's
    /// certificate of a key revoked with a cut is withdrawn — it chains
    /// through a revoked issuer, so served it would hide the new CA's
    /// re-certification from a peer asking by key name — while the
    /// re-certification stays served.
    #[test]
    fn a_certificate_under_a_revoked_issuer_is_not_served() {
        let cut_key = n("/home/bob/member/phone/KEY/k");
        let mut cut = RevocationCut::new(cut_key.clone());
        cut.add_seq(&n("/home/bob/member/phone/32=log/notes"), 3);
        let old_ca = n("/home/bob/CA/KEY/ca");
        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_revocation(cut_key.clone())
            .with_revocation_cut(cut)
            .with_revocation(old_ca.clone());
        let cert = |id: &str| cut_key.clone().append(id).append("v1");
        assert!(stops_serving(&ctx, &cert("CA"), Some(&old_ca)));
        assert!(!stops_serving(
            &ctx,
            &cert("CA2"),
            Some(&n("/home/bob/CA/KEY/ca2"))
        ));
    }
}
