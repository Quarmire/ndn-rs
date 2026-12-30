//! Renewing the device's certificates before they expire: on request
//! ([`renew_now`]) and on a timer ([`spawn_periodic`]).
//!
//! Every certificate a namespace CA issued to a device key the [`KeyVault`]
//! holds — a key `/<ns>/<role>/<device>/KEY/<id>` of a namespace whose trust
//! context the device holds — is renewed at its namespace's CA with
//! [`ndn_identity::renew_via_engine`]: the CA re-certifies the same key on
//! proof of the current certificate, with no invite ([`ndn_cert::renewal`]).
//! The renewal carries the certificate's issuer chain (walked from the
//! issuer certificates the vault kept first), so a later CA of the namespace
//! — after its root device was replaced through a recovery kit — renews a
//! certificate the earlier CA issued. The new certificate has a new name
//! (`<key>/NDNCERT/<version>`); the vault keeps it beside the old one (kept
//! until it expires) with its issuer chain, it is cached for validation and
//! served ([`crate::publish::OwnCertificates`]). The device keeps signing
//! with the same key and KeyLocator (the key name), which verifiers resolve
//! to the newest valid certificate, so nothing else changes.
//!
//! The timer follows [`RenewalSchedule`], the one renewal schedule: a
//! certificate is renewed once its remaining validity falls below a
//! [`RenewBefore`] threshold (a third of its lifetime by default). A
//! threshold at least the lifetime of the certificates the CA issues would
//! make each one due as it is issued: those are renewed once a third of
//! their lifetime is left, with a WARN, once. A key is not renewed again
//! before the certificate its last renewal issued is due. A failed attempt
//! is retried after a growing, jittered backoff (30–60 s, doubling up to
//! 30–60 min; 30–60 min after a refusal) and logged as a WARN with the days
//! the certificate has left; a vault that cannot be read is logged as a WARN
//! and retried likewise. A certificate that expired, a key the CA revoked
//! and a role it does not renew (guest, by default) cannot be renewed: the
//! device re-enrols with a new invite. An expired one is reported once, as an
//! ERROR.

use std::sync::Arc;
use std::time::Duration;

use ndn_cert::IssuedCertificate;
use ndn_cert::report::{Detail, RenewalInfo, RenewalState, TrustRefusal, code, detail_code};
use ndn_cert::roles::parse_device_key;
use ndn_identity::RenewBefore;
use ndn_identity::renewal::{Due, Failed, Now, RenewalSchedule};
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, Signer};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::refresh::{LINKS_ASKED, links_to};
use crate::words::refuse;
use crate::{KeyVault, Participant, iso};

/// The first scan runs this soon after start, once faces and routes are up.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(10);

impl Participant {
    /// Tell the renewal timer the device's certificates changed (a host
    /// kept one outside this crate), so it reads them again now.
    pub fn notify_certificates_changed(&self) {
        self.certificates_changed.notify_one();
    }
}

/// A certificate a namespace CA issued to one of the device's keys.
struct Held {
    key: Name,
    data: Data,
    cert: Certificate,
}

/// The certificates `vault` keeps for device keys `/<ns>/<role>/<device>`
/// of a namespace whose trust context `p` holds, issued by a CA
/// (`/<prefix>/CA/KEY/…`); none when the vault holds no key yet. Err: the
/// vault cannot be read (why, with where).
fn held_certificates(p: &Participant, vault: &dyn KeyVault) -> Result<Vec<Held>, String> {
    let namespaces: Vec<Name> = p
        .keyring()
        .contexts()
        .iter()
        .map(|c| c.namespace().clone())
        .collect();
    let mut held = Vec::new();
    for key in vault.keys()? {
        if !namespaces
            .iter()
            .any(|ns| parse_device_key(ns, &key).is_some())
        {
            continue;
        }
        let Some(wire) = vault.issued_certificate(&key)? else {
            continue;
        };
        let decoded = Data::decode(wire)
            .map_err(|e| e.to_string())
            .and_then(|data| {
                Certificate::decode(&data)
                    .map(|cert| (data, cert))
                    .map_err(|e| e.to_string())
            });
        let (data, cert) = match decoded {
            Ok(decoded) => decoded,
            Err(e) => {
                tracing::warn!(
                    target: "security",
                    key = %key,
                    keys = %vault.location(),
                    error = %e,
                    "the stored certificate of this key does not decode; it is not renewed"
                );
                continue;
            }
        };
        if ndn_cert::issuing_ca_prefix(&cert).is_some() {
            held.push(Held { key, data, cert });
        }
    }
    Ok(held)
}

/// Renew `held` and keep the new certificate: vault, validation cache,
/// served by name. The failure's state says whether retrying can help.
///
/// **Invariant:** nothing is written before the last await (the CA's
/// answer); everything after it is synchronous. [`spawn_periodic`] relies on
/// it to abandon a renewal at the holder's cancel with nothing written: keep
/// every write after the last `.await`.
async fn renew_one(
    p: &Participant,
    vault: &dyn KeyVault,
    held: &Held,
) -> Result<Certificate, (RenewalState, Detail)> {
    let failed = |why: Detail| (RenewalState::Failed, why);
    if p.keyring()
        .context_for(&held.cert.name)
        .is_revoked(&held.cert.name)
    {
        return Err((
            RenewalState::Refused,
            Detail::new(
                detail_code::RENEWAL_REVOKED,
                format!(
                    "the trust context of its namespace revokes {}; a revoked key is never \
                     renewed: enroll a new key with a new invite",
                    held.key
                ),
            )
            .with("key", &held.key),
        ));
    }
    let signer = vault.signer(&held.key).map_err(|e| {
        failed(
            Detail::new(
                detail_code::RENEWAL_KEY_UNAVAILABLE,
                format!("the key {} cannot sign: {e}", held.key),
            )
            .with("key", &held.key)
            .with("error", &e),
        )
    })?;
    // The issuer certificates the vault kept answer the walk of the current
    // certificate's chain first: after a recovery nobody else may serve the
    // earlier CA's certificate.
    let kept: Vec<Data> = vault
        .issuers()
        .into_iter()
        .filter_map(|wire| Data::decode(wire).ok())
        .collect();
    let issued = ndn_identity::renew_via_engine(
        p.engine(),
        p.keyring(),
        &held.data,
        &kept,
        Arc::clone(&signer),
    )
    .await
    .map_err(|e| {
        let (state, code) = if e.is_final() {
            (RenewalState::Refused, detail_code::RENEWAL_REFUSED)
        } else {
            (RenewalState::Failed, detail_code::RENEWAL_FAILED)
        };
        (state, Detail::new(code, e.to_string()).with("error", &e))
    })?;
    keep(p, vault, held, signer, &issued)?;
    tracing::info!(
        target: "security",
        key = %held.key,
        previous = %held.cert.name,
        certificate = %issued.cert.name,
        valid_until = %iso(issued.cert.valid_until),
        "certificate renewed (same key); stored, served and signing with it"
    );
    Ok(issued.cert)
}

/// Keep `issued`, a new certificate of the key of `held`: vault, validation cache, served by
/// name.
fn keep(
    p: &Participant,
    vault: &dyn KeyVault,
    held: &Held,
    signer: Arc<dyn Signer>,
    issued: &IssuedCertificate,
) -> Result<(), (RenewalState, Detail)> {
    vault
        .store_certificate(&held.key, &issued.data)
        .map_err(|e| {
            let failed = |why: Detail| (RenewalState::Failed, why);
            failed(
                Detail::new(
                    detail_code::RENEWAL_NOT_STORED,
                    format!(
                        "the CA issued {}, but storing it in {} failed ({e}); the current \
                     certificate stays in use until it expires",
                        issued.cert.name,
                        vault.location()
                    ),
                )
                .with("certificate", &issued.cert.name)
                .with("location", vault.location())
                .with("error", &e),
            )
        })?;
    // The new certificate's issuer chain, kept and served as at enrollment.
    if let Err(e) = vault.keep_issuers(&issued.issuers) {
        tracing::warn!(
            target: "security",
            error = %e,
            "renewed, but the issuer certificates of its chain were not kept"
        );
    }
    if let Some(mgr) = p.engine().security() {
        mgr.cert_cache().insert(issued.cert.clone());
        // A key the running device does not hold yet (its certificate was
        // not valid when the device started) signs its identity's Data from
        // now on — unless the identity signs with another key already — and
        // the host is told, as at an enrollment (never as a first identity).
        if mgr.get_signer_sync(&held.key).is_err() {
            mgr.register_signer(held.key.clone(), Arc::clone(&signer));
            let identity = key_identity(&held.key);
            vault.activate(&identity, &held.key, signer, false);
        }
    }
    if let Some(own) = p.own_certs() {
        own.serve(issued.data.raw().clone());
        for issuer in &issued.issuers {
            own.serve(issuer.raw().clone());
        }
    }
    p.certificates_changed.notify_one();
    crate::membership::renewed(
        p,
        p.keyring().context_for(&held.key).namespace(),
        &held.key,
        issued.cert.valid_until,
    );
    Ok(())
}

/// Look for the new certificate of every device key whose certificate a recovery ended: the held
/// trust context revokes the CA that made it, and not the key. A recovery certifies the devices
/// its person had in hand again, for the key they have; each link to the namespace is asked for
/// that by the key's name. What is found is kept as a renewal's is, and returned: the device goes
/// on with the same key and is paired with nobody. Nothing is asked while every certificate
/// holds. For a host to call after each refresh of the trust contexts.
pub async fn certified_again(
    p: &Participant,
    vault: &dyn KeyVault,
) -> Result<Vec<Certificate>, TrustRefusal> {
    let _one_at_a_time = p.renewing.lock().await;
    let held = held_certificates(p, vault)
        .map_err(|why| refuse(code::RENEWAL_KEYS_UNREADABLE, [("error", why)]))?;
    let own = p.publisher().map(|publisher| publisher.face());
    let mut found = Vec::new();
    for held in &held {
        let context = p.keyring().context_for(&held.key);
        let issuer = held.cert.issuer.as_deref();
        let ended = context.is_revoked(&held.cert.name)
            || issuer.is_some_and(|issuer| context.is_revoked(issuer));
        if !ended || context.is_revoked(&held.key) {
            continue;
        }
        let Ok(signer) = vault.signer(&held.key) else {
            continue;
        };
        let namespace = context.namespace();
        let links = links_to(p.engine(), own, namespace);
        for (link, _) in links.into_iter().take(LINKS_ASKED) {
            let asked = ndn_identity::certified_again_over_link(
                p.engine(),
                p.keyring(),
                own,
                link,
                namespace,
                signer.as_ref(),
            );
            let kept = match asked.await {
                Ok(issued) => keep(p, vault, held, Arc::clone(&signer), &issued)
                    .map(|()| issued.cert)
                    .map_err(|(_, why)| why.text),
                Err(e) => Err(e.to_string()),
            };
            match kept {
                Ok(cert) => {
                    tracing::info!(
                        target: "security", key = %held.key, certificate = %cert.name,
                        "a recovery of the namespace certified this device's key again; kept"
                    );
                    found.push(cert);
                    break;
                }
                Err(why) => tracing::debug!(
                    target: "security", key = %held.key, %link, %why,
                    "no new certificate for this device's key over a link"
                ),
            }
        }
    }
    Ok(found)
}

/// The identity of the device key `key`: its name before `KEY`.
pub(crate) fn key_identity(key: &Name) -> Name {
    let comps = key.components();
    let at = comps
        .iter()
        .position(|c| c.value.as_ref() == b"KEY")
        .unwrap_or(comps.len());
    Name::from_components(comps[..at].iter().cloned())
}

fn info(held: &Held, result: &Result<Certificate, (RenewalState, Detail)>) -> RenewalInfo {
    let mut info = RenewalInfo {
        key: held.key.to_string(),
        state: RenewalState::Renewed,
        previous: held.cert.name.to_string(),
        previous_valid_until: iso(held.cert.valid_until),
        certificate: None,
        valid_until: None,
        validity_secs: None,
        detail: None,
    };
    match result {
        Ok(cert) => {
            info.certificate = Some(cert.name.to_string());
            info.valid_until = Some(iso(cert.valid_until));
            info.validity_secs =
                Some(cert.valid_until.saturating_sub(cert.valid_from) / 1_000_000_000);
        }
        Err((state, detail)) => {
            info.state = *state;
            info.detail = Some(detail.clone());
        }
    }
    info
}

/// Renew every certificate a namespace CA issued to the device's keys now,
/// whatever their remaining validity.
pub async fn renew_now(
    p: &Participant,
    vault: &dyn KeyVault,
) -> Result<Vec<RenewalInfo>, TrustRefusal> {
    let _one_at_a_time = p.renewing.lock().await;
    let held = held_certificates(p, vault)
        .map_err(|why| refuse(code::RENEWAL_KEYS_UNREADABLE, [("error", why)]))?;
    if held.is_empty() {
        return Err(refuse(
            code::NOTHING_TO_RENEW,
            [("location", vault.location())],
        ));
    }
    let mut out = Vec::with_capacity(held.len());
    for h in &held {
        let result = renew_one(p, vault, h).await;
        if let Err((state, why)) = &result {
            tracing::warn!(target: "security", key = %h.key, error = %why.text, "certificate not renewed");
            crate::events::renewal_failed(p, &h.key, &h.cert.name, *state, Some(&why.code));
        }
        out.push(info(h, &result));
    }
    Ok(out)
}

/// Renew each held certificate on the [`RenewalSchedule`] for `before`,
/// until `cancel`, on a task of `tasks` (cancel, then close and await
/// `tasks`: the task has ended). The first scan runs 10 s after start; a scan
/// also runs whenever the device's certificates change (an enrollment, a
/// renewal, [`Participant::notify_certificates_changed`]).
///
/// A renewal still asking the CA at the cancel is abandoned with nothing
/// written: everything `renew_one` keeps (vault, cache, signer, served
/// certificates) is written after its last await, so dropping it at an await
/// leaves the held certificate as it was; one past its last await runs to its
/// end before the task can see the cancel. No renewal starts after it.
pub fn spawn_periodic(
    p: Arc<Participant>,
    vault: Arc<dyn KeyVault>,
    before: RenewBefore,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    tracing::info!(target: "security", renew_before = ?before, "renewing certificates before they expire");
    tasks.spawn(async move {
        let mut schedule = RenewalSchedule::new(before);
        let mut wait = FIRST_CHECK_AFTER;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
                _ = p.certificates_changed.notified() => {}
            }
            let held = match held_certificates(&p, vault.as_ref()) {
                Ok(held) => held,
                Err(why) => {
                    wait = schedule.unreadable();
                    tracing::warn!(
                        target: "security",
                        error = %why,
                        retry_in_secs = wait.as_secs(),
                        "{}",
                        p.words().renewal_waits_for_storage()
                    );
                    continue;
                }
            };
            schedule.begin_scan(held.iter().map(|h| (&h.key, &*h.cert.name)));
            for h in &held {
                if schedule.first_short_lived(&h.key, &h.cert) {
                    tracing::warn!(
                        target: "security",
                        key = %h.key,
                        certificate = %h.cert.name,
                        validity_days = (h.cert.valid_until.saturating_sub(h.cert.valid_from)) / 86_400_000_000_000,
                        renew_before = ?before,
                        "{}",
                        p.words().renew_before_too_long()
                    );
                }
                if schedule.check(&h.key, &h.cert, Now::current()) != Due::Now {
                    continue;
                }
                let renewal = async {
                    let _one_at_a_time = p.renewing.lock().await;
                    renew_one(&p, vault.as_ref(), h).await
                };
                // Abandoned at an await, before anything is written (see above).
                let result = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    result = renewal => result,
                };
                let (state, why) = match result {
                    Ok(issued) => {
                        schedule.renewed(&h.key, &h.cert, &issued);
                        continue;
                    }
                    Err(failure) => failure,
                };
                crate::events::renewal_failed(&p, &h.key, &h.cert.name, state, Some(&why.code));
                match schedule.failed(&h.cert, state == RenewalState::Refused, Now::current()) {
                    Failed::Expired => tracing::error!(
                        target: "security",
                        key = %h.key,
                        certificate = %h.cert.name,
                        expired_at = %iso(h.cert.valid_until),
                        "certificate expired and was not renewed in time: renewal needs a \
                         current certificate, so this device needs a new invite to enroll again"
                    ),
                    Failed::Retry {
                        attempts,
                        delay,
                        days_left,
                    } => tracing::warn!(
                        target: "security",
                        key = %h.key,
                        certificate = %h.cert.name,
                        days_left = %format!("{days_left:.1}"),
                        valid_until = %iso(h.cert.valid_until),
                        attempts,
                        retry_in_secs = delay.as_secs(),
                        error = %why.text,
                        "certificate renewal failed; the certificate works until it expires"
                    ),
                }
            }
            wait = schedule.wait();
        }
    });
}
