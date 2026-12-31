//! After a recovery every device the person didn't tick asks for itself to be certified again,
//! with the key it has (recovery-kit.md §6.7): its old certificate stands in place of an
//! invite, and six digits that it shows and the person types on the recovered computer stand
//! for the yes.
//!
//! - **Only on the device recovered on, for [`OPEN_SECS`]** after the recovery or since the person
//!   opened it again. Once [`MAX_ASKED`] have asked it takes no more, and those that wait still
//!   do; closing drops them.
//! - **The old certificate** must hold by the exact version the recovery started from, for the
//!   very key that asks and under its name. Its dates don't count: the device may have been
//!   away, and a date the old CA gave proves nothing. No version kept here revokes the key, the
//!   recovery's own and later ones included. A Hub (role `node`) doesn't ask: the lost computer
//!   often had the login to it, so a code gives it a new key.
//! - **Whoever has the old CA can still ask,** with as many keys and names as they like. So
//!   nothing is shown unasked, and what is listed has no digits.
//! - **The digits can't be made to match.** They come from a number of each side. NEW and its
//!   answer carry the hashes, CHALLENGE and its answer the numbers: neither side chose knowing the
//!   other's, and who asks learns the digits only once his request is counted. So nobody can go on
//!   asking until he has those that another device shows. That device takes the CA's word only by
//!   the version it holds.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ndn_packet::{Data, Name, NameComponent};
use ndn_security::{
    CertCache, Certificate, KeyRole, Keyring, Signer, ValidationResult, Validator, secure_fs,
};
use serde::{Deserialize, Serialize};

use crate::approval::{
    ApprovalEnrollError, ApprovalRecord, ApprovalRefusal, ApprovalStore, DEVICE_APPROVAL,
    EXPIRES_PARAM, PendingRequest, REQUEST_PARAM, hex, sha256,
};
use crate::client::{CaExchange, EnrollmentSession, response_content};
use crate::error::CertError;
use crate::invite::{IssuedCheckError, check_chain};
use crate::roles::{Role, parse_device_key};

/// How long a recovery, or the person's press, lets devices ask.
pub const OPEN_SECS: u64 = 86_400;
/// How many ask at once, apart from every other request.
pub const MAX_AT_ONCE: usize = 8;
/// Of these, how many may be by keys this device never verified, where it verified any before
/// the loss: a thief with the old CA then doesn't crowd out the devices known here.
pub const MAX_UNKNOWN_AT_ONCE: usize = 4;
/// How many ask in all while it is open.
pub const MAX_ASKED: u32 = 64;
/// The most a former certificate's chain may bring.
const MAX_ISSUERS: usize = crate::invite::MAX_ISSUER_FETCHES;

/// CHALLENGE parameter: the requester's former certificate (base64url of its Data).
pub const FORMER_PARAM: &str = "former-certificate";
/// CHALLENGE parameter: the issuer certificates of its chain (a JSON list of the same).
pub const FORMER_ISSUERS_PARAM: &str = "former-issuers";
/// CHALLENGE parameter: the number whose hash was in NEW (64 lowercase hex digits).
pub const NUMBER_PARAM: &str = "number";
/// Parameter of the pending answer: the CA's own number, whose hash was in NEW's answer (the
/// same form). The CA tells the challenge its number by this name, never taken from the requester.
pub const CA_NUMBER_PARAM: &str = "ca-number";
/// The hash NEW carried, as the CA tells it the challenge, likewise.
pub(crate) const NUMBER_HASH_PARAM: &str = "number-hash";

const FILE: &str = "asked-again.json";

/// The digits of a device that asks again: like [`verification_code`](crate::verification_code),
/// but from the numbers of both sides, and under a label of their own.
pub fn asked_again_code(
    ca_prefix: &Name,
    public_key: &[u8],
    number: &[u8; 32],
    ca_number: &[u8; 32],
) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"ndncert-asked-again-code/v1\0");
    h.update(ca_prefix.to_string().as_bytes());
    h.update([0]);
    h.update(sha2::Sha256::digest(public_key));
    h.update(number);
    h.update(ca_number);
    crate::approval::six_digits(&h.finalize())
}

#[derive(Clone, Serialize, Deserialize)]
struct Window {
    /// The version the recovery started from.
    from_version: u64,
    /// When the person said the old root device was lost (ms since the Unix epoch), if they did.
    lost_at: Option<u64>,
    /// When the recovery was made (Unix seconds); one by an older program doesn't say.
    #[serde(default)]
    made: Option<u64>,
    /// 0: closed.
    open_until: u64,
    asked: u32,
}

impl Window {
    fn takes(&self, now: u64) -> bool {
        now < self.open_until && self.asked < MAX_ASKED
    }

    fn lost_by(&mut self, at: u64) {
        // They may have said nothing: it was no later than the recovery then.
        let latest = (self.lost_at).or(self.made.map(|made| made.saturating_mul(1_000)));
        self.lost_at = latest.map(|latest| latest.min(at));
    }
}

/// What the device recovered on knows of keys by itself. A public key is named by its SHA-256.
pub trait SeenHere: Send + Sync {
    /// Whether it verified this key before `lost_at`.
    fn before(&self, key: &Name, public_key: &[u8; 32], lost_at: u64) -> bool;
    /// Whether it verified any device's of `namespace` before `lost_at`.
    fn any_before(&self, namespace: &Name, lost_at: u64) -> bool;
    /// Whether this key is marked here as a lost device's.
    fn marked(&self, key: &Name, public_key: &[u8; 32]) -> bool;
}

/// The window in which devices ask to be certified again, on the device recovered on.
pub struct AskedAgain {
    pib_root: PathBuf,
    namespace: Name,
    seen: Arc<dyn SeenHere>,
    requests: ApprovalStore,
    window: Mutex<Option<Window>>,
}

/// What a request to be certified again keeps in its record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedAgainMark {
    /// What its device shows, for this CA alone: listed nowhere, and gone once decided.
    pub digits: String,
    pub known: bool,
}

/// A device's request to be certified again, as the person is shown it: without its digits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskingAgain {
    pub request_id: String,
    pub key: String,
    pub role: String,
    pub device: String,
    /// Whether this device verified that key itself before the loss; never where the person didn't
    /// say when that was.
    pub known: bool,
    pub asked_secs: u64,
}

fn path(pib_root: &Path, namespace: &Name) -> PathBuf {
    crate::ca_dir(pib_root, namespace).join(FILE)
}

fn store(pib_root: &Path, namespace: &Name, window: &Window) -> Result<(), CertError> {
    let json = serde_json::to_vec(window).map_err(|e| CertError::Storage(e.to_string()))?;
    let path = path(pib_root, namespace);
    secure_fs::write_private(&path, json)
        .map_err(|e| CertError::Storage(format!("{}: {e}", path.display())))
}

/// Open the window after a recovery of `namespace` onto the PIB at `pib_root`, which started
/// from `from_version`: the CA that runs there once the recovery is taken lets devices ask.
/// `lost_at`: when the person said the old root device was lost.
pub fn open_after_recovery(
    pib_root: &Path,
    namespace: &Name,
    from_version: u64,
    lost_at: Option<u64>,
    now: u64,
) -> Result<(), CertError> {
    let window = Window {
        from_version,
        lost_at,
        made: Some(now),
        open_until: now.saturating_add(OPEN_SECS),
        asked: 0,
    };
    store(pib_root, namespace, &window)
}

/// The person finishes the recovery of `namespace` that was cut off once it was taken, and now says
/// that the old root device was lost at `lost_at`: the earlier of what they said stands, so that no
/// device is shown as known that this one verified since. If they said nothing before, it is no
/// later than the recovery. Only where no CA of the namespace runs: it would write the time it has
/// back, and takes [`AskedAgain::lost_by`]. To be called before they see who asks, and told to them
/// if it fails. `false`: no recovery was made here.
pub fn lost_by(pib_root: &Path, namespace: &Name, lost_at: u64) -> Result<bool, CertError> {
    let Some(mut window) = read_window(pib_root, namespace)? else {
        return Ok(false);
    };
    window.lost_by(lost_at);
    store(pib_root, namespace, &window)?;
    Ok(true)
}

fn read_window(pib_root: &Path, namespace: &Name) -> Result<Option<Window>, CertError> {
    let path = path(pib_root, namespace);
    let unreadable = |e: String| CertError::Storage(format!("{}: {e}", path.display()));
    match std::fs::read(&path) {
        Ok(json) => serde_json::from_slice(&json).map_err(|e| unreadable(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unreadable(e.to_string())),
    }
}

/// Take back [`open_after_recovery`], of a recovery that isn't taken.
pub fn not_recovered(pib_root: &Path, namespace: &Name) -> Result<(), CertError> {
    let path = path(pib_root, namespace);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(CertError::Storage(format!("{}: {e}", path.display())))
        }
        _ => Ok(()),
    }
}

impl AskedAgain {
    /// What a recovery of `namespace` left in the PIB at `pib_root`, if it was one, for the CA
    /// that keeps its requests in `requests`.
    pub fn load(
        pib_root: &Path,
        namespace: &Name,
        requests: ApprovalStore,
        seen: Arc<dyn SeenHere>,
    ) -> Result<Self, CertError> {
        let window = read_window(pib_root, namespace)?;
        Ok(Self {
            pib_root: pib_root.to_path_buf(),
            namespace: namespace.clone(),
            seen,
            requests,
            window: Mutex::new(window),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Window>> {
        self.window.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a recovery was made on this device: only then it can be opened again.
    pub fn recovered_here(&self) -> bool {
        self.lock().is_some()
    }

    /// Until when devices may ask (Unix seconds); `None` while none may: it is closed, or as many
    /// asked as may.
    pub fn open_until(&self) -> Option<u64> {
        let now = self.requests.now();
        let window = self.lock();
        let open = window.as_ref().filter(|w| w.takes(now));
        open.map(|w| w.open_until)
    }

    /// Whether those that asked may still be let in.
    fn stands(&self) -> bool {
        let now = self.requests.now();
        (self.lock().as_ref()).is_some_and(|w| now < w.open_until)
    }

    /// Let devices ask again for [`OPEN_SECS`]. `false`: no recovery was made here.
    pub fn open_again(&self) -> Result<bool, CertError> {
        if !self.stands() {
            self.requests.drop_asked_again();
        }
        let until = self.requests.now().saturating_add(OPEN_SECS);
        self.change(|w| {
            w.open_until = until;
            w.asked = 0;
        })
    }

    /// [`lost_by`] for the CA that runs: those that wait already are judged by it too.
    pub fn lost_by(&self, lost_at: u64) -> Result<bool, CertError> {
        self.change(|w| w.lost_by(lost_at))
    }

    /// Let nobody ask any more, and drop what waits: a code is the way then.
    pub fn close(&self) -> Result<(), CertError> {
        self.change(|w| w.open_until = 0)?;
        self.requests.drop_asked_again();
        Ok(())
    }

    /// Who asks now, oldest first.
    pub fn waiting(&self) -> Vec<AskingAgain> {
        if !self.stands() {
            return Vec::new();
        }
        let lost_at = self.lock().as_ref().and_then(|w| w.lost_at);
        // Asked before the person said that it was lost earlier.
        let still_known = |key: &Name, public_key: &[u8; 32]| {
            lost_at.is_some_and(|at| self.seen.before(key, public_key, at))
        };
        self.requests.asked_again(still_known)
    }

    /// Who shows `digits`: the one [`accept`](Self::accept) would certify, if any.
    pub fn asks_with(&self, digits: &str) -> Option<AskingAgain> {
        let mut waiting = self.waiting();
        let id = self.requests.asks_again_with(digits)?;
        let at = waiting.iter().position(|a| a.request_id == id)?;
        Some(waiting.swap_remove(at))
    }

    /// Certify the device that shows `digits`, as the person `who` typed them. Refused when no
    /// one device does.
    pub fn accept(&self, digits: &str, who: &str) -> Result<ApprovalRecord, ApprovalRefusal> {
        if !self.stands() {
            return Err(crate::approval::no_such_digits());
        }
        self.requests.accept_asked_again(digits, who)
    }

    fn change(&self, with: impl FnOnce(&mut Window)) -> Result<bool, CertError> {
        let mut window = self.lock();
        let Some(mut next) = window.clone() else {
            return Ok(false);
        };
        with(&mut next);
        store(&self.pib_root, &self.namespace, &next)?;
        *window = Some(next);
        Ok(true)
    }

    /// Open the request of `key`, whose CHALLENGE carried `asked`; why not, else. The old
    /// certificate is judged before it takes a slot.
    pub(crate) async fn ask(
        &self,
        key: &Name,
        public_key: &[u8],
        asked: Asked,
    ) -> Result<ApprovalRecord, String> {
        let closed = "devices can't ask to be let in again now: pair this one with a code";
        let Some(until) = self.open_until() else {
            return Err(closed.into());
        };
        let known = (self.judge(key, public_key, &asked.former, &asked.issuers)).await?;
        let now = self.requests.now();
        let mut counted = false;
        self.change(|w| {
            counted = w.takes(now);
            w.asked += u32::from(counted);
        })
        .map_err(|e| e.to_string())?;
        if !counted {
            return Err(closed.into());
        }
        let ca = self.requests.ca_prefix();
        let mark = AskedAgainMark {
            digits: asked_again_code(ca, public_key, &asked.number, &asked.ca_number),
            known,
        };
        let unknown = self.unknown_at_once();
        (self.requests).open_asked_again(key, public_key, mark, until, unknown)
    }

    /// Whether `former`, with its `issuers`, lets `key` ask: `Ok(known)`, whether this device
    /// verified it before the loss; else why not. Reads the versions kept each time: a request
    /// is rare, and a key revoked since must not ask.
    pub(crate) async fn judge(
        &self,
        key: &Name,
        public_key: &[u8],
        former: &Data,
        issuers: &[Data],
    ) -> Result<bool, String> {
        let Some((from, lost_at)) = self.lock().as_ref().map(|w| (w.from_version, w.lost_at))
        else {
            return Err("no recovery was made on this device".into());
        };
        let ns = &self.namespace;
        let Some(device) = parse_device_key(ns, key).filter(|d| d.role != Role::Guest) else {
            return Err(format!("{key} is no key of a device of {ns}"));
        };
        if device.role == Role::Node {
            return Err("a Hub is let in by a code alone, with a new key".into());
        }
        let mut held_by = None;
        let mut newest = None;
        let versions = crate::context_store::read_stored_versions(&self.pib_root, ns)
            .map_err(|e| e.to_string())?;
        for (_, read) in versions {
            let (context, data) = read.map_err(|e| e.to_string())?;
            if context.is_revoked(key) {
                return Err(format!("{key} is revoked"));
            }
            // By a later version than the one it has to hold by.
            if context.is_revoked(&former.name) {
                return Err(format!("{} is revoked", former.name));
            }
            match context.version() == from {
                true => held_by = Some((context, data)),
                false => newest = Some(context),
            }
        }
        let own = |key: &Name| {
            parse_device_key(ns, key).is_some_and(|d| d.device.eq_ignore_ascii_case(&device.device))
        };
        if (newest.iter()).any(|c| c.keys_with_role(KeyRole::ROOT_DEVICE).any(own)) {
            return Err(format!("{:?} is this device's own name", device.device));
        }
        let (held_by, held_data) = held_by.ok_or_else(|| {
            format!("version {from}, which the recovery started from, isn't kept here")
        })?;
        let cert = Certificate::decode(former).map_err(|e| e.to_string())?;
        if cert.key_name() != *key || cert.public_key.as_ref() != public_key {
            return Err("the former certificate is another key's".into());
        }
        let keyring = Arc::new(Keyring::new());
        crate::adopt_stored_context(&self.pib_root, &keyring, held_by, &held_data)
            .map_err(|e| e.to_string())?;
        let certs = Arc::new(CertCache::new());
        for issuer in issuers.iter().take(MAX_ISSUERS) {
            let issuer = Certificate::decode(issuer).map_err(|e| e.to_string())?;
            certs.insert_unverified(issuer);
        }
        let validator = Validator::with_keyring(keyring, certs, None, MAX_ISSUERS);
        match validator.validate_durable_cached(former).await.0 {
            ValidationResult::Valid(safe)
                if matches!(
                    safe.trust_path(),
                    ndn_security::safe_data::TrustPath::CertChain(_)
                ) => {}
            other => {
                return Err(format!(
                    "the former certificate doesn't hold by version {from}: {other:?}"
                ));
            }
        }
        let digest = ndn_security::public_key_digest(public_key);
        if self.seen.marked(key, &digest) {
            return Err(format!("{key} is marked as a lost device's"));
        }
        Ok(lost_at.is_some_and(|at| self.seen.before(key, &digest, at)))
    }

    /// How many of those that ask at once may be of keys unknown here.
    pub(crate) fn unknown_at_once(&self) -> usize {
        let lost_at = self.lock().as_ref().and_then(|w| w.lost_at);
        match lost_at.is_some_and(|at| self.seen.any_before(&self.namespace, at)) {
            true => MAX_UNKNOWN_AT_ONCE,
            false => MAX_AT_ONCE,
        }
    }
}

/// The parameters of a CHALLENGE that asks again.
pub(crate) fn parameters(
    former: &Data,
    issuers: &[Data],
    number: &[u8; 32],
) -> serde_json::Map<String, serde_json::Value> {
    use base64::Engine as _;
    let b64 = |d: &Data| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d.raw());
    let mut params = serde_json::Map::new();
    params.insert(FORMER_PARAM.into(), b64(former).into());
    let issuers: Vec<serde_json::Value> = issuers.iter().map(|d| b64(d).into()).collect();
    params.insert(FORMER_ISSUERS_PARAM.into(), issuers.into());
    params.insert(NUMBER_PARAM.into(), hex(number).into());
    params
}

/// What a CHALLENGE that asks again carries, read.
pub(crate) struct Asked {
    pub former: Data,
    pub issuers: Vec<Data>,
    pub number: [u8; 32],
    /// This CA's own.
    pub ca_number: [u8; 32],
}

/// `None`: this CHALLENGE doesn't ask again.
pub(crate) fn read(
    params: &serde_json::Map<String, serde_json::Value>,
) -> Option<Result<Asked, String>> {
    use base64::Engine as _;
    let former = params.get(FORMER_PARAM)?;
    let data = |v: &serde_json::Value| {
        let wire = v.as_str().and_then(|s| {
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            b64.decode(s).ok()
        })?;
        Data::decode(Bytes::from(wire)).ok()
    };
    let text = |k: &str| params.get(k).and_then(|v| v.as_str());
    let read = || {
        let former = data(former).ok_or("the former certificate can't be read")?;
        // A parameter's value is text: a list comes as its JSON.
        let list: Vec<serde_json::Value> = text(FORMER_ISSUERS_PARAM)
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let issuers: Option<Vec<Data>> = list.iter().take(MAX_ISSUERS).map(data).collect();
        let issuers = issuers.ok_or("an issuer of the former certificate can't be read")?;
        let number = text(NUMBER_PARAM)
            .and_then(crate::offline_mark::unhex)
            .ok_or("the number isn't 64 hex digits")?;
        let hash = hex(&sha256(&number));
        if text(NUMBER_HASH_PARAM) != Some(hash.as_str()) {
            return Err("the number isn't the one NEW gave the hash of".to_string());
        }
        let ca_number = text(CA_NUMBER_PARAM).and_then(crate::offline_mark::unhex);
        let ca_number = ca_number.ok_or("NEW brought no number's hash")?;
        Ok(Asked {
            former,
            issuers,
            number,
            ca_number,
        })
    };
    Some(read())
}

/// Ask the CA of `namespace` to certify `device_key` again after a recovery, with `former`, the
/// certificate it had, and its `issuers`: one NEW and one CHALLENGE. The answer names the
/// request, whose digits this device then shows, to be typed on the computer recovered on;
/// it is waited for and fetched like any other ([`crate::request_status`],
/// [`crate::poll_approval`]). **Only for a device that holds the recovery's version:** each
/// answer counts only if the CA which *that* version in `keyring` names signed it.
#[allow(clippy::too_many_arguments)]
pub async fn ask_again<E>(
    exchange: &mut E,
    keyring: &Arc<Keyring>,
    namespace: &Name,
    ca_prefix: &Name,
    device_key: Arc<dyn Signer>,
    former: &Data,
    issuers: &[Data],
) -> Result<PendingRequest, ApprovalEnrollError>
where
    E: CaExchange + ?Sized,
{
    let failed = |e: CertError| match e {
        CertError::ChallengeFailed(why) => ApprovalEnrollError::Denied(why),
        e => ApprovalEnrollError::from_cert(e, ca_prefix),
    };
    let public_key = device_key
        .public_key()
        .ok_or_else(|| ApprovalEnrollError::Signing("the device key has no public key".into()))?;
    let mut number = [0u8; 32];
    crate::ecdh::fill_random(&mut number).map_err(failed)?;
    let mut session = EnrollmentSession::new(device_key.key_name().clone(), device_key, 0);
    session.number_hash = Some(sha256(&number));

    let ca = ca_prefix.clone().append("CA");
    let body = session.new_request_body().await.map_err(failed)?;
    let answer = session.ask(exchange, ca.clone().append("NEW"), body).await;
    let answer = answer.map_err(failed)?;
    by_the_ca(&answer, keyring, exchange, namespace, ca_prefix).await?;
    let read = response_content(&answer, "NEW").and_then(|c| session.handle_new_response(c));
    read.map_err(failed)?;
    let committed = session.ca_number_hash.ok_or_else(|| {
        ApprovalEnrollError::CaRefused("this CA takes no device that asks again".into())
    })?;
    let id_bytes = session.request_id_bytes().copied().unwrap_or_default();
    let name = ca.append("CHALLENGE");
    let name = name.append_component(NameComponent::generic(Bytes::copy_from_slice(&id_bytes)));
    let params = parameters(former, issuers, &number);
    let body = session
        .challenge_request_body(DEVICE_APPROVAL, params)
        .map_err(failed)?;
    let answer = session.ask(exchange, name, body).await.map_err(failed)?;
    by_the_ca(&answer, keyring, exchange, namespace, ca_prefix).await?;
    let read =
        response_content(&answer, "CHALLENGE").and_then(|c| session.handle_challenge_response(c));
    read.map_err(failed)?;

    let said = |k: &str| (session.challenge_parameters().get(k)).and_then(|v| v.as_str());
    let ca_number = said(CA_NUMBER_PARAM).and_then(crate::offline_mark::unhex);
    let ca_number = ca_number
        .filter(|n| sha256(n) == committed)
        .ok_or_else(|| {
            let why = "the CA's number isn't the one it gave the hash of";
            ApprovalEnrollError::UntrustedAnswer(why.into())
        })?;
    let request_id = said(REQUEST_PARAM)
        .ok_or_else(|| ApprovalEnrollError::CaRefused("the CA named no request".into()))?;
    Ok(PendingRequest {
        request_id: request_id.to_owned(),
        code: asked_again_code(ca_prefix, &public_key, &number, &ca_number),
        expires_secs: said(EXPIRES_PARAM)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    })
}

async fn by_the_ca<E>(
    answer: &Data,
    keyring: &Arc<Keyring>,
    exchange: &mut E,
    namespace: &Name,
    ca_prefix: &Name,
) -> Result<(), ApprovalEnrollError>
where
    E: CaExchange + ?Sized,
{
    match check_chain(answer, keyring, exchange, namespace).await {
        Ok(_) => Ok(()),
        Err(IssuedCheckError::Exchange(e)) => Err(ApprovalEnrollError::from_cert(e, ca_prefix)),
        Err(IssuedCheckError::Refused(why) | IssuedCheckError::Signing(why)) => {
            Err(ApprovalEnrollError::UntrustedAnswer(why))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nobody;

    impl SeenHere for Nobody {
        fn before(&self, _: &Name, _: &[u8; 32], _: u64) -> bool {
            false
        }
        fn any_before(&self, _: &Name, _: u64) -> bool {
            false
        }
        fn marked(&self, _: &Name, _: &[u8; 32]) -> bool {
            false
        }
    }

    /// A request that was under way while the person closed it isn't let in by its digits, nor
    /// found waiting once it is opened again.
    #[test]
    fn one_that_came_in_while_it_was_closed_is_not_let_in() {
        let dir = tempfile::tempdir().unwrap();
        let ns: Name = "/home/bob".parse().unwrap();
        std::fs::create_dir_all(crate::ca_dir(dir.path(), &ns)).unwrap();
        let day = std::time::Duration::from_secs(OPEN_SECS);
        let requests = ApprovalStore::new(ns.clone(), Some(ns.clone()), day);
        let now = requests.now();
        open_after_recovery(dir.path(), &ns, 1, None, now).unwrap();
        let again = AskedAgain::load(dir.path(), &ns, requests.clone(), Arc::new(Nobody)).unwrap();
        let late = || {
            let mark = AskedAgainMark {
                digits: "123 456".into(),
                known: false,
            };
            let key = "/home/bob/member/phone/KEY/k".parse().unwrap();
            let until = now + OPEN_SECS;
            (requests.open_asked_again(&key, &[1; 32], mark, until, MAX_AT_ONCE)).unwrap()
        };
        late();
        assert_eq!(again.asks_with("123456").as_ref(), again.waiting().first());
        assert!(again.waiting().len() == 1 && again.asks_with("123457").is_none());
        again.close().unwrap();
        late();
        assert!(again.waiting().is_empty() && again.asks_with("123456").is_none());
        assert!(again.accept("123456", "her").is_err());
        assert!(again.open_again().unwrap());
        assert!(again.waiting().is_empty() && again.accept("123456", "her").is_err());
        late();
        again.accept("123456", "her").unwrap();
    }
}
