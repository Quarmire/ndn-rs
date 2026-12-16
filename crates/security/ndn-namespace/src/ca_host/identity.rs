//! The CA's signing identity: loaded from a PIB (the `/<ns>/CA` key and its
//! certificate issued by the namespace root), or minted for a demo CA.

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::namespace::{ANCHOR_CERT_FILE, CA_CERT_FILE};
use ndn_packet::Name;
use ndn_security::{Certificate, FilePib, KeyChain, SecurityManager};

use crate::{TrustRefusal, code};

fn missing(identity: &Name, location: &Path, reason: String) -> TrustRefusal {
    TrustRefusal::new(code::CA_IDENTITY_MISSING, reason)
        .with("identity", identity)
        .with("location", location.display())
}

fn invalid(identity: &Name, why: &str, reason: String) -> TrustRefusal {
    TrustRefusal::new(code::CA_IDENTITY_INVALID, reason)
        .with("identity", identity)
        .with("why", why)
}

/// A throwaway self-signed CA key: the keychain and its anchor (itself).
pub(super) fn ephemeral(identity: &Name) -> Result<(KeyChain, Certificate), TrustRefusal> {
    let not_started = |e: String| {
        TrustRefusal::new(
            code::CA_NOT_STARTED,
            format!("[ca] keychain init failed for '{identity}': {e}"),
        )
        .with("prefix", identity)
        .with("error", e)
    };
    let keychain =
        KeyChain::ephemeral(identity.to_string()).map_err(|e| not_started(e.to_string()))?;
    let anchor = keychain
        .manager_arc()
        .trust_anchor(keychain.key_name())
        .ok_or_else(|| not_started("the keychain produced no self-signed anchor".into()))?;
    Ok((keychain, anchor))
}

/// Load the CA signing identity from the PIB at `pib_root`, opened with the
/// process's `keeper`: the certificate `ca-cert.data` in the CA's directory
/// ([`ndn_cert::ca_dir_of`]) names the key, whose private half must be in
/// the PIB; the certificate must be signed by the namespace root anchor
/// (the key its KeyLocator names). A key the key store refuses (a locked
/// keychain, no keeper in this build, …) is refused with that store's code
/// (§3.4), naming the identity. Returns the keychain, that anchor and the
/// CA certificate's Data wire.
pub(super) async fn load_pib(
    identity: &Name,
    pib_root: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
) -> Result<(KeyChain, Certificate, Bytes, FilePib), TrustRefusal> {
    let pib = FilePib::open(pib_root, keeper).map_err(|e| {
        missing(
            identity,
            pib_root,
            format!(
                "[ca] cannot open PIB {}: {e}; run `ndn-fwd init --namespace <ns>` or set \
                 `ephemeral = true` for a throwaway demo CA",
                pib_root.display()
            ),
        )
        .with("error", e)
    })?;
    let ca_dir = ndn_cert::ca_dir_of(pib_root, identity);
    let cert_path = ca_dir.join(CA_CERT_FILE);
    let (ca_cert, ca_cert_wire) = read_cert_data(&cert_path)
        .map_err(|e| invalid(identity, "unreadable", e))?
        .ok_or_else(|| {
            let ns = super::namespace_of(identity)
                .map_or_else(|| "<ns>".to_string(), |n| n.to_string());
            missing(
                identity,
                &cert_path,
                format!(
                    "[ca] no CA certificate at {}: run `ndn-fwd init --namespace {ns}` to create \
                     the CA identity '{identity}', or set `ephemeral = true` for a throwaway demo CA",
                    cert_path.display()
                ),
            )
        })?;

    let cert_name = (*ca_cert.name).clone();
    let key_name = ca_cert.key_name();
    let invalid =
        |why: &str, reason: String| invalid(identity, why, reason).with("certificate", &cert_name);
    if !key_name.has_prefix(&identity.clone().append("KEY")) {
        return Err(invalid(
            "other-identity",
            format!(
                "[ca] {} certifies {key_name}, which is not a key of identity '{identity}'",
                cert_path.display()
            ),
        ));
    }
    if !ca_cert.is_valid_now() {
        return Err(invalid(
            "not-valid-now",
            format!("[ca] CA certificate {cert_name} is expired or not yet valid"),
        ));
    }
    let signer = pib.get_signer(&key_name).map_err(|e| match e {
        ndn_security::PibError::KeyStore(refused) => {
            ndn_cert::report::key_store_refusal(&refused).with("identity", identity)
        }
        e => missing(
            identity,
            pib_root,
            format!(
                "[ca] CA key {key_name} not in PIB {}: {e}",
                pib_root.display()
            ),
        )
        .with("error", e),
    })?;
    if signer.public_key().as_deref() != Some(ca_cert.public_key.as_ref()) {
        return Err(invalid(
            "key-mismatch",
            format!(
                "[ca] PIB key {key_name} does not match the public key in {}",
                cert_path.display()
            ),
        ));
    }

    let issuer = ca_cert.issuer.clone().ok_or_else(|| {
        invalid(
            "no-issuer",
            format!("[ca] CA certificate {cert_name} has no issuer KeyLocator"),
        )
    })?;
    // The KeyLocator names the root key (or one certificate of it).
    let issuer_key = ndn_security::cert_name::key_name_of(&issuer);
    let anchor = match read_cert_wire(&ca_dir.join(ANCHOR_CERT_FILE))
        .map_err(|e| invalid("unreadable", e))?
    {
        Some(anchor) => anchor,
        None => pib
            .trust_anchors()
            .map_err(|e| {
                missing(
                    identity,
                    pib_root,
                    format!("[ca] reading PIB trust anchors: {e}"),
                )
                .with("error", e)
            })?
            .into_iter()
            .find(|a| a.key_name() == issuer_key)
            .ok_or_else(|| {
                invalid(
                    "issuer-not-anchor",
                    format!(
                        "[ca] CA certificate {cert_name} is issued by {issuer}, which is not a \
                         trust anchor in PIB {}",
                        pib_root.display()
                    ),
                )
            })?,
    };
    if anchor.key_name() != issuer_key {
        return Err(invalid(
            "issuer-not-anchor",
            format!(
                "[ca] CA certificate {cert_name} is issued by {issuer}, not by the anchor {}",
                anchor.name
            ),
        ));
    }
    let (Some(region), Some(sig)) = (&ca_cert.signed_region, &ca_cert.sig_value) else {
        return Err(invalid(
            "unsigned",
            format!("[ca] CA certificate {cert_name} carries no signature"),
        ));
    };
    let verdict = ndn_security::verifier::verify_by_sig_type(
        ca_cert.sig_type,
        region,
        sig,
        &anchor.public_key,
    )
    .await;
    if !matches!(verdict, Ok(ndn_security::VerifyOutcome::Valid)) {
        return Err(invalid(
            "bad-signature",
            format!("[ca] CA certificate {cert_name} is not validly signed by anchor {issuer}"),
        ));
    }

    let mgr = SecurityManager::new();
    mgr.register_signer(key_name.clone(), signer);
    mgr.cert_cache().insert(ca_cert);
    if !mgr.add_trust_anchor(anchor.clone()) {
        return Err(invalid(
            "anchor-not-valid-now",
            format!("[ca] root anchor {issuer} is expired or not yet valid"),
        ));
    }
    Ok((
        KeyChain::from_parts(Arc::new(mgr), identity.clone(), key_name),
        anchor,
        ca_cert_wire,
        pib,
    ))
}

/// Decode a certificate stored as a signed Data wire; `None` if absent.
pub(super) fn read_cert_wire(path: &Path) -> Result<Option<Certificate>, String> {
    Ok(read_cert_data(path)?.map(|(cert, _)| cert))
}

/// [`read_cert_wire`] with the wire.
fn read_cert_data(path: &Path) -> Result<Option<(Certificate, Bytes)>, String> {
    let wire = match std::fs::read(path) {
        Ok(w) => Bytes::from(w),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("[ca] reading {}: {e}", path.display())),
    };
    ndn_cert::ca::deserialize_cert(&wire)
        .map(|cert| Some((cert, wire)))
        .ok_or_else(|| format!("[ca] {} is not a certificate Data", path.display()))
}
