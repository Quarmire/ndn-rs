//! The person encryption key on the root device (stage 1d,
//! SHAPES-DATA-CORE §13.1d): the first key, its rotation in every version
//! that revokes a key, renewal of its certificate, the grants that hand its
//! private half to the person's admin and member devices, escrow, and the
//! catch-up pass of the running root device.
//!
//! What the root device keeps beside the PIB, `<pib>/enc/`:
//!
//! - `delivery/`: the directory, one verified delivery-key Data per device
//!   key (`<ns>/<role>/<device>/32=enc/<id>`, signed by that device key);
//!   filled at pairing (the CA's [`RootGrants`]), with the root device's own
//!   delivery key, and by the catch-up pass.
//! - `certs/<ns>/`: the certificates of the person and escrow keys.
//! - `grants/<ns>/<kid>`: which grants (`<r>`, and to whom) each key's grant
//!   set lists; changed read-modify-write under `<kid>.lock`, so every set
//!   version lists every `<r>` of its `<kid>`.
//! - `outbox/<ns>/`: what an operation signed (certificates, grants, grant
//!   sets) for the running root device to publish, now or at its next start
//!   ([`crate::ContextStore::take_enc_outbox`]).
//!
//! A version that revokes a device key, the escrow key or the person key is
//! made with a rotation ([`ndn_cert::EncRotation`]): the new key is
//! generated (kept before anything else), certified by the CA key and
//! sealed to every target before the root signs; the certificate, grants
//! and grant set go to the outbox after it signed, before the version is
//! handed over. A failure before the signature leaves an unlisted key that
//! nothing uses. Grants and sets are signed by the root device's admin key
//! (schema rule G); certificates by the CA key.
//!
//! The private halves stay in the PIB's secret store ([`EncKeys`]), opened
//! through the PIB each operation opened with the process's keeper, so a
//! PIB whose keys the OS keychain keeps rotates as any other.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::ca::{EncDelivery, GrantSource};
use ndn_cert::report::code;
use ndn_cert::roles::Role;
use ndn_cert::{CaState, EncRotation, KitFormat};
use ndn_engine::ForwarderEngine;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Name, NameComponent};
use ndn_security::cert_name::key_name_of;
use ndn_security::person_enc::EscrowGrant;
use ndn_security::{
    Certificate, EncKeys, FilePib, KeyId, KeyRole, Keyring, SignedTrustContext, Signer,
};
use tokio_util::sync::CancellationToken;

use super::RootError;
use crate::publish::PublishedContexts;
use crate::publish::enc::{self as packets, CERTS, GRANTS, OUTBOX, keyword};
use crate::{ContextStore, PibContextStore};

/// What a file kit made with escrow warns, at creation and in a form.
pub const FILE_KIT_ESCROW_WARNING: &str =
    "anyone with this file and its passphrase can open everything sealed to you";
/// What a word kit made with escrow warns, at creation and in a form.
pub const WORD_KIT_ESCROW_WARNING: &str =
    "anyone with these words can open everything sealed to you";
/// What a recovery made without escrow (`RecoverRequest::without_escrow`)
/// says, when the person chooses it and when it is done.
pub const WITHOUT_ESCROW_WARNING: &str = "nothing was opened through escrow: what was shared with \
     you, sealed to your old keys, stays closed until a recovery that reaches your escrow \
     packets (your Hub, or another device that kept them)";

/// The warning a kit of `format` made with escrow shows; `None` for a
/// YubiKey kit, which takes no escrow (`escrow-unsupported-kit`).
pub fn escrow_warning(format: KitFormat) -> Option<&'static str> {
    match format {
        KitFormat::Words => Some(WORD_KIT_ESCROW_WARNING),
        KitFormat::File => Some(FILE_KIT_ESCROW_WARNING),
        KitFormat::Yubikey => None,
    }
}

/// The rotation a version made: the key it lists, the one it replaced
/// (`None`: the first key), whether that one is revoked (else retired), and
/// how many grants of the new key were sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncRotated {
    pub key: Name,
    pub retired: Option<Name>,
    pub revoked: bool,
    pub grants: usize,
}

impl EncRotated {
    /// "encryption key rotated; `<n>` grants", or the first key's note.
    pub fn describe(&self) -> String {
        match &self.retired {
            Some(_) => format!("encryption key rotated; {} grants", self.grants),
            None => format!(
                "encryption key {} listed; {} grants",
                key_id(&self.key),
                self.grants
            ),
        }
    }
}

/// A namespace's person encryption key and escrow, as its held version
/// lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncStatus {
    pub namespace: Name,
    pub key: Option<Name>,
    pub escrow: Option<Name>,
}

impl EncStatus {
    /// "encryption key `<id>`, escrow on" (or off; "no encryption key"
    /// before the schema update lists one).
    pub fn describe(&self) -> String {
        let escrow = if self.escrow.is_some() { "on" } else { "off" };
        match &self.key {
            Some(key) => format!("encryption key {}, escrow {escrow}", key_id(key)),
            None => format!("no encryption key, escrow {escrow}"),
        }
    }
}

/// The person encryption key and escrow of `namespace` (else of the only
/// namespace whose root the PIB at `pib_dir` holds), from its held version.
pub fn status(
    pib_dir: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
) -> Result<EncStatus, RootError> {
    let pib = super::open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "the encryption key is read")?;
    let ctx = &root.context;
    Ok(EncStatus {
        namespace: ctx.namespace().clone(),
        key: listed(ctx),
        escrow: ctx.keys_with_role(KeyRole::ESCROW).next().cloned(),
    })
}

/// The `<id>` of a key name (its last component), as text.
fn key_id(key: &Name) -> String {
    key.components()
        .last()
        .map(|c| String::from_utf8_lossy(&c.value).into_owned())
        .unwrap_or_default()
}

/// The code-3 key `ctx` lists.
pub(crate) fn listed(ctx: &SignedTrustContext) -> Option<Name> {
    ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION)
        .next()
        .cloned()
}

/// Whether `ctx`'s schema has rule G (an admin key signs grants under
/// `<ns>/32=enc/32=grant/`): without it, no key is made and no grant is
/// published for the namespace (`enc-schema-outdated`).
pub fn has_rule_g(ctx: &SignedTrustContext) -> bool {
    let ns = ctx.namespace();
    let grant =
        grants_prefix(ns, &NameComponent::generic(Bytes::from_static(b"probe"))).append("probe");
    let admin = ns
        .clone()
        .append("admin")
        .append("probe")
        .append("KEY")
        .append("probe");
    ctx.authorizes_hop(&grant, &admin, None)
}

// ── names ──────────────────────────────────────────────────────────────────

/// `<ns>/32=enc/32=grant/<kid>`.
fn grants_prefix(ns: &Name, kid: &NameComponent) -> Name {
    packets::prefix(ns)
        .append_component(keyword(b"grant"))
        .append_component(kid.clone())
}

fn kid(key: &Name) -> NameComponent {
    key.components()
        .last()
        .cloned()
        .unwrap_or_else(|| NameComponent::generic(Bytes::new()))
}

/// `<ns>/32=enc/32=grant/<kid>/32=set`.
pub(crate) fn set_prefix(ns: &Name, key: &Name) -> Name {
    grants_prefix(ns, &kid(key)).append_component(keyword(b"set"))
}

/// The grant `<r>` of `key`.
fn grant_name(ns: &Name, key: &Name, r: &[u8; 16]) -> Name {
    grant_name_of(ns, key, r)
}

/// `<ns>/32=enc/32=grant/<kid of key>/<r>`.
pub(crate) fn grant_name_of(ns: &Name, key: &Name, r: &[u8]) -> Name {
    grants_prefix(ns, &kid(key)).append_component(NameComponent::generic(Bytes::copy_from_slice(r)))
}

/// Whether `name` is a grant of `key` (`<ns>/32=enc/32=grant/<kid>/<r>`).
pub(crate) fn is_grant_of(ns: &Name, key: &Name, name: &Name) -> bool {
    let prefix = grants_prefix(ns, &kid(key));
    name.len() == prefix.len() + 1
        && name.has_prefix(&prefix)
        && name.components()[prefix.len()].value.len() == 16
}

// ── what the root device keeps ─────────────────────────────────────────────

pub(crate) fn local(what: &str, e: impl std::fmt::Display) -> RootError {
    RootError::new(
        code::ROOT_LOCAL_FAILURE,
        format!("the person encryption key: {what}"),
    )
    .with("error", e)
}

pub(crate) fn refused(e: ndn_refusal::Refused) -> RootError {
    local("the encryption key store refused", &e.why)
}

fn delivery_dir(pib_dir: &Path) -> PathBuf {
    pib_dir.join("enc").join("delivery")
}

/// The root device's directory: each device key it knows a delivery key
/// of, with that delivery-key Data (verified when it was kept). The device
/// key is the one the entry was kept under (`keep_delivery` files it by
/// that key); an entry whose KeyLocator names another key, or a key whose
/// identity is not the delivery key's (`<identity>/32=enc/<id>`), is no
/// entry of anyone's: it is skipped (logged), so the catch-up pass fetches
/// the device's own delivery key in its place.
pub fn directory(pib_dir: &Path) -> Result<Vec<(Name, Data)>, RootError> {
    let dir = delivery_dir(pib_dir);
    let read = packets::read_packets(&dir).map_err(|e| local("the directory cannot be read", e))?;
    Ok(read
        .into_iter()
        .filter_map(|(path, wire)| {
            let data = Data::decode(wire).ok()?;
            let device = data
                .sig_info()
                .and_then(|s| s.key_locator_name())
                .map(|locator| key_name_of(locator.as_ref()));
            match device {
                Some(device)
                    if path == packets::packet_path(&dir, &device)
                        && identity_of(&device) == identity_of(&data.name) =>
                {
                    Some((device, data))
                }
                _ => {
                    tracing::warn!(target: "security", entry = %path.display(), name = %data.name, "a directory entry not signed by the device key it is kept under is skipped; the catch-up pass fetches that device's own delivery key");
                    None
                }
            }
        })
        .collect())
}

/// The identity of a device key (`<identity>/KEY/<id>`) or of a delivery
/// key (`<identity>/32=enc/<id>`): the name without its last two components.
pub(crate) fn identity_of(name: &Name) -> Name {
    Name::from_components(
        name.components()[..name.len().saturating_sub(2)]
            .iter()
            .cloned(),
    )
}

/// Keep `data`, the delivery key of `device_key`, in the directory (in
/// place of the one it had).
fn keep_delivery(pib_dir: &Path, device_key: &Name, data: &Bytes) -> io::Result<()> {
    let dir = delivery_dir(pib_dir);
    ndn_security::secure_fs::create_private_dir_all(&dir)?;
    ndn_security::secure_fs::write_private(&packets::packet_path(&dir, device_key), data)
}

/// The newest certificate of `key` (a person or escrow key of `ns`) the
/// root device at `pib_dir` keeps.
pub fn certificate(pib_dir: &Path, ns: &Name, key: &Name) -> Result<Option<Data>, RootError> {
    let under = key.clone().append(ndn_security::cert_name::NDNCERT_ISSUER);
    let read = packets::read_packets(&packets::ns_dir(pib_dir, CERTS, ns))
        .map_err(|e| local("its certificates cannot be read", e))?;
    Ok(read
        .into_iter()
        .filter_map(|(_, wire)| Data::decode(wire).ok())
        .filter(|d| d.name.has_prefix(&under))
        .max_by_key(version))
}

fn version(data: &Data) -> u64 {
    data.name
        .components()
        .last()
        .and_then(NameComponent::as_version)
        .unwrap_or(0)
}

pub(crate) fn to_outbox(pib_dir: &Path, ns: &Name, wires: &[Bytes]) -> io::Result<()> {
    let dir = packets::ns_dir(pib_dir, OUTBOX, ns);
    for wire in wires {
        packets::write_packet(&dir, wire)?;
    }
    Ok(())
}

fn keep_certificate(pib_dir: &Path, ns: &Name, wire: &Bytes) -> io::Result<()> {
    packets::write_packet(&packets::ns_dir(pib_dir, CERTS, ns), wire)?;
    to_outbox(pib_dir, ns, std::slice::from_ref(wire))
}

/// Give the devices the person let in the earlier keys they lack
/// ([`crate::older::give`]), and serve what that replaces no more.
async fn give_older(pib: &FilePib, ctx: &SignedTrustContext, published: &PublishedContexts) {
    let (ns, store) = (ctx.namespace(), PibContextStore::new(pib.root()));
    match crate::older::give(pib, ctx).await {
        Ok(gone) => {
            for name in &gone {
                if let Err(e) = store.forget_enc_packet(ns, name) {
                    tracing::warn!(target: "security", %name, error = %e, "a replaced packet of older keys is still kept");
                }
            }
            published.withdraw_enc(ns, &gone);
        }
        Err(e) => {
            tracing::warn!(target: "security", namespace = %ns, error = %e.refusal.reason, "a paired device was not given the earlier encryption keys; the next pass tries again");
        }
    }
}

/// Publish what the outbox of `ns` holds (moved to the packets served).
pub(crate) fn drain(store: &dyn ContextStore, publisher: Option<&PublishedContexts>, ns: &Name) {
    match store.take_enc_outbox(ns) {
        Ok(taken) if taken.is_empty() => {}
        Ok(taken) => {
            let served = publisher.map_or(0, |p| p.publish_enc(ns, &taken));
            tracing::info!(target: "security", namespace = %ns, taken = taken.len(), served, "published the encryption packets a root operation signed");
        }
        Err(e) => {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "the encryption outbox was not published; it is tried again at the next start")
        }
    }
}

// ── keys and signers ───────────────────────────────────────────────────────

pub(crate) fn enc_keys(pib: &FilePib) -> EncKeys {
    EncKeys::open(Arc::new(pib.clone()))
}

/// The key of the certificate file `file` of `ns`'s CA directory.
fn ca_dir_key(pib_dir: &Path, ns: &Name, file: &str) -> Result<Name, RootError> {
    let path = ndn_cert::ca_dir(pib_dir, ns).join(file);
    let wire = std::fs::read(&path)
        .map_err(|e| local(&format!("{} cannot be read", path.display()), e))?;
    ndn_cert::ca::deserialize_cert(&wire)
        .map(|c| c.key_name())
        .ok_or_else(|| {
            local(
                &format!("{} is not a certificate", path.display()),
                "undecodable",
            )
        })
}

fn signer(pib: &FilePib, key: &Name) -> Result<Arc<dyn Signer>, RootError> {
    pib.get_signer(key)
        .map_err(|e| local(&format!("the key {key} cannot sign"), e))
}

/// The root device's admin key (it signs grants and grant sets).
pub(crate) fn device_signer(pib: &FilePib, ns: &Name) -> Result<Arc<dyn Signer>, RootError> {
    let key = ca_dir_key(pib.root(), ns, ndn_cert::namespace::DEVICE_CERT_FILE)?;
    signer(pib, &key)
}

/// `data` signed by `signer`, its key named in the KeyLocator.
pub(crate) async fn sign_packet(
    signer: &Arc<dyn Signer>,
    data: DataBuilder,
) -> Result<Bytes, RootError> {
    let s = Arc::clone(signer);
    let locator = signer.key_name().clone();
    data.sign_fallible(s.sig_type(), Some(&locator), |region| {
        let region = region.to_vec();
        async move { s.sign(&region).await }
    })
    .await
    .map_err(|e| local("a packet could not be signed", e))
}

/// The certificate of `key` (public `public`), issued by `ns`'s CA key.
async fn certify(
    pib: &FilePib,
    ns: &Name,
    key: &Name,
    public: &[u8; 32],
) -> Result<Data, RootError> {
    let ca_key = ca_dir_key(pib.root(), ns, ndn_cert::namespace::CA_CERT_FILE)?;
    let ca = signer(pib, &ca_key)?;
    certify_by(ca, key, public).await
}

/// The same, by the CA's signer `ca`.
pub(super) async fn certify_by(
    ca: Arc<dyn Signer>,
    key: &Name,
    public: &[u8; 32],
) -> Result<Data, RootError> {
    let ca_key = ca.key_name().clone();
    let mgr = ndn_security::SecurityManager::new();
    mgr.register_signer(ca_key.clone(), ca);
    ndn_cert::certify_enc_key(
        &mgr,
        key,
        ndn_security::wrap_x25519(public),
        &ca_key,
        ndn_cert::ENC_CERT_VALIDITY_MS,
    )
    .await
    .map_err(|e| local(&format!("{key} could not be certified"), e))
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Renew the certificates of `ns`'s current person key and of its escrow
/// key (code 4, when listed), each when `now_ms` is in the last third of
/// its validity: the same key, `v` + 1, issued by the CA key; no context
/// version. The new certificates' names; none when none is due.
pub async fn renew(
    pib_dir: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    ns: &Name,
    now_ms: u64,
) -> Result<Vec<Name>, RootError> {
    renew_in(&super::open_pib(pib_dir, keeper)?, ns, now_ms).await
}

async fn renew_in(pib: &FilePib, ns: &Name, now_ms: u64) -> Result<Vec<Name>, RootError> {
    let pib_dir = pib.root();
    let Some((ctx, _)) = ndn_cert::read_stored_context(pib_dir, ns)? else {
        return Ok(Vec::new());
    };
    let keys = listed(&ctx)
        .into_iter()
        .chain(ctx.keys_with_role(KeyRole::ESCROW).next().cloned());
    let mut renewed = Vec::new();
    for key in keys {
        let Some(held) = certificate(pib_dir, ns, &key)? else {
            continue;
        };
        let cert =
            Certificate::decode(&held).map_err(|e| local("its certificate cannot be read", e))?;
        let now_ns = now_ms.saturating_mul(1_000_000);
        let due = cert.valid_until - cert.valid_until.saturating_sub(cert.valid_from) / 3;
        if now_ns < due {
            continue;
        }
        let content = held.content().cloned().unwrap_or_default();
        let name = key
            .clone()
            .append(ndn_security::cert_name::NDNCERT_ISSUER)
            .append_version(version(&held) + 1);
        let ca_key = ca_dir_key(pib_dir, ns, ndn_cert::namespace::CA_CERT_FILE)?;
        let ca = signer(pib, &ca_key)?;
        let until = now_ns.saturating_add(ndn_cert::ENC_CERT_VALIDITY_MS.saturating_mul(1_000_000));
        let wire = ndn_security::encode_cert_data(&name, &content, ca.as_ref(), now_ns, until)
            .await
            .map_err(|e| local("its certificate could not be renewed", e))?;
        keep_certificate(pib_dir, ns, &wire)
            .map_err(|e| local("the renewed certificate was not kept", e))?;
        tracing::info!(target: "security", certificate = %name, "renewed an encryption key's certificate");
        renewed.push(name);
    }
    Ok(renewed)
}

// ── grants ─────────────────────────────────────────────────────────────────

/// Someone a grant is sealed to: a delivery key or the escrow key.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) recipient: Name,
    pub(crate) public: [u8; 32],
}

/// A grant sealed and signed, not yet listed.
#[derive(Debug, Clone)]
pub(crate) struct Sealed {
    wire: Bytes,
    r: [u8; 16],
    recipient: Name,
    /// Which secret of the key it wraps, where several may be held: to an
    /// escrow key. Else the one under the key's name.
    bits: Option<KeyId>,
}

/// Grants of a key to put into its set.
struct Grants {
    sealed: Vec<Sealed>,
    /// Which secrets sealed to an escrow key before stay listed beside them.
    stay: Vec<KeyId>,
}

impl From<Vec<Sealed>> for Grants {
    fn from(sealed: Vec<Sealed>) -> Self {
        let stay = Vec::new();
        Self { sealed, stay }
    }
}

/// Seal the secret of `key` under its name to each of `targets`.
async fn seal(
    keys: &EncKeys,
    device: &Arc<dyn Signer>,
    ns: &Name,
    key: &Name,
    targets: &[Target],
) -> Result<Vec<Sealed>, RootError> {
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        out.push(seal_one(keys, device, ns, key, None, target).await?);
    }
    Ok(out)
}

async fn seal_one(
    keys: &EncKeys,
    device: &Arc<dyn Signer>,
    ns: &Name,
    key: &Name,
    bits: Option<KeyId>,
    target: &Target,
) -> Result<Sealed, RootError> {
    let mut r = [0u8; 16];
    getrandom::getrandom(&mut r).map_err(|e| local("the system random generator failed", e))?;
    let name = grant_name(ns, key, &r);
    let grant = match bits {
        Some(bits) => keys.grant_bits(key, bits, &target.public, &name),
        None => keys.grant(key, &target.public, &name),
    };
    let wire = sign_packet(
        device,
        DataBuilder::new(name, &grant.map_err(refused)?.encode()),
    )
    .await?;
    Ok(Sealed {
        wire,
        r,
        recipient: target.recipient.clone(),
        bits,
    })
}

/// Which grants a key's set lists, kept at `grants/<ns>/<kid>`.
#[derive(Default)]
struct SetState {
    version: u64,
    entries: Vec<Listed>,
}

/// A grant a set lists: its `<r>`, to whom, and which secret ([`Sealed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    r: [u8; 16],
    recipient: Name,
    bits: Option<KeyId>,
}

impl SetState {
    fn read(path: &Path) -> io::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let bad = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is damaged", path.display()),
            )
        };
        let mut lines = text.lines();
        let version = lines.next().and_then(|l| l.parse().ok()).ok_or_else(bad)?;
        let mut entries = Vec::new();
        for line in lines {
            let mut parts = line.split(' ');
            let mut part = || parts.next().ok_or_else(bad);
            entries.push(Listed {
                r: unhex(part()?).ok_or_else(bad)?,
                recipient: part()?.parse().map_err(|_| bad())?,
                bits: match parts.next() {
                    Some(id) => Some(KeyId(unhex(id).ok_or_else(bad)?)),
                    None => None,
                },
            });
        }
        Ok(Self { version, entries })
    }

    fn encode(&self) -> String {
        let mut text = format!("{}\n", self.version);
        for of in &self.entries {
            text.push_str(&format!("{} {}", crate::hex(&of.r), of.recipient));
            if let Some(id) = &of.bits {
                text.push_str(&format!(" {}", crate::hex(&id.0)));
            }
            text.push('\n');
        }
        text
    }
}

pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn set_path(pib_dir: &Path, ns: &Name, key: &Name) -> PathBuf {
    packets::ns_dir(pib_dir, GRANTS, ns).join(key_id(key))
}

/// The grants `key`'s grant set lists.
fn granted(pib_dir: &Path, ns: &Name, key: &Name) -> Result<Vec<Listed>, RootError> {
    SetState::read(&set_path(pib_dir, ns, key))
        .map(|s| s.entries)
        .map_err(|e| local("a grant set cannot be read", e))
}

/// The grant set of `key` a version about to be signed names
/// ([`KeyRole::GRANT_SET`]): the next set of `key`, at a version after the
/// set kept and after `after`. It is signed at exactly that version right
/// after the version ([`list_grants`] with `at`), unless another set of
/// the key is signed between; that one is newer, and lists every grant
/// the named one would have (a node keeps the named set or a newer one).
pub(crate) fn next_set(
    pib_dir: &Path,
    ns: &Name,
    key: &Name,
    after: u64,
) -> Result<Name, RootError> {
    let state = SetState::read(&set_path(pib_dir, ns, key))
        .map_err(|e| local("a grant set cannot be read", e))?;
    let version = now_ms().max(state.version + 1).max(after + 1);
    Ok(set_prefix(ns, key).append_version(version))
}

/// The version a grant set `set` is named at.
pub(crate) fn set_version(set: &Name) -> Option<u64> {
    set.components().last()?.as_version()
}

/// The version of a set of `key` signed now, no context version naming it:
/// today's time, or the version `ctx` names for `key`
/// ([`KeyRole::GRANT_SET`]) when that is later, so a set made in place of
/// one never written is not older than the named one.
fn set_version_now(ctx: &SignedTrustContext, key: &Name) -> u64 {
    crate::enc_device::named_set(ctx, &set_prefix(ctx.namespace(), key))
        .map_or(0, |(_, at)| at)
        .max(now_ms())
}

/// Put `sealed` (grants of `key`) in the outbox, then a new version of
/// `key`'s grant set listing them beside every grant listed before, one
/// per device (a device's earlier entry is replaced; of those to an escrow
/// key, the ones of a secret that stays are not) — read, changed,
/// signed and written under `<kid>.lock`, so no concurrent change
/// (another task, or a root operation in another process) drops an `<r>`.
/// `missing_only` (a catch-up pass, which sealed what it found missing
/// before it held the lock, under a version that may be replaced since):
/// nothing is listed of a key no stored version names ([`names_key`]: a
/// root operation still making its version keeps the new key first), nor to
/// an escrow key the newest stored version does not list or revokes. A
/// recipient listed since, or no longer the delivery key in the directory
/// of a device that version does not revoke, is left out too, and an entry
/// of such a delivery key is not replaced, so a device paired meanwhile
/// keeps its fresh grant.
/// The set's version is `at` (a version named it, [`next_set`], or
/// [`set_version_now`]) unless the kept set is at or past it, then the
/// next. The lock is a blocking file lock, so the whole read-modify-write
/// runs on a blocking thread: a runtime worker never waits on it, and the
/// signature it waits for is made on that thread. How many grants were added.
async fn list_grants(
    pib_dir: &Path,
    ns: &Name,
    key: &Name,
    grants: impl Into<Grants>,
    device: &Arc<dyn Signer>,
    at: u64,
    missing_only: bool,
) -> Result<usize, RootError> {
    let Grants { mut sealed, stay } = grants.into();
    if sealed.is_empty() {
        return Ok(0);
    }
    let (pib_dir, ns, key, device) = (
        pib_dir.to_path_buf(),
        ns.clone(),
        key.clone(),
        Arc::clone(device),
    );
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let path = set_path(&pib_dir, &ns, &key);
        let dir = packets::ns_dir(&pib_dir, GRANTS, &ns);
        ndn_security::secure_fs::create_private_dir_all(&dir)
            .map_err(|e| local("its grant sets cannot be kept", e))?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{}.lock", key_id(&key))))
            .map_err(|e| local("a grant set cannot be locked", e))?;
        ndn_security::secure_fs::lock_file(&lock, true)
            .map_err(|e| local("a grant set cannot be locked", e))?;
        let mut state =
            SetState::read(&path).map_err(|e| local("a grant set cannot be read", e))?;
        // The delivery keys whose entries stay as they are.
        let mut fresh: Vec<Name> = Vec::new();
        if missing_only {
            let versions = stored_versions(&pib_dir, &ns)?;
            let Some(newest) = versions.last().filter(|_| names_key(&versions, &key)) else {
                skipped_unnamed(&key);
                return Ok(0);
            };
            fresh.extend(
                directory(&pib_dir)?
                    .into_iter()
                    .filter(|(device, _)| !newest.is_revoked(device))
                    .map(|(_, data)| (*data.name).clone()),
            );
            sealed.retain(|s| {
                !(state.entries.iter()).any(|l| l.recipient == s.recipient && l.bits == s.bits)
                    && (fresh.contains(&s.recipient)
                        || (newest.has_key_role(&s.recipient, KeyRole::ESCROW)
                            && !newest.is_revoked(&s.recipient)))
            });
            if sealed.is_empty() {
                return Ok(0);
            }
        }
        // One entry per device: a device paired again (another SUCCESS,
        // with a fresh delivery key or the same) replaces its earlier one.
        state.entries.retain(|listed| {
            let again = |s: &Sealed| {
                let stays = s.recipient == listed.recipient
                    && listed.bits != s.bits
                    && listed.bits.is_some_and(|id| stay.contains(&id));
                identity_of(&s.recipient) == identity_of(&listed.recipient) && !stays
            };
            fresh.contains(&listed.recipient) || !sealed.iter().any(again)
        });
        if state.entries.len() + sealed.len() > packets::MAX_SET_GRANTS {
            return Err(local(
                "the key's grant set is full; rotate the person encryption key (revoke a lost device, or recover) so a new key starts a new set",
                format_args!(
                    "{} grants listed, {} more, at most {}",
                    state.entries.len(),
                    sealed.len(),
                    packets::MAX_SET_GRANTS
                ),
            ));
        }
        let added = sealed.len();
        let mut wires: Vec<Bytes> = Vec::with_capacity(added + 1);
        for s in sealed {
            wires.push(s.wire);
            state.entries.push(Listed {
                r: s.r,
                recipient: s.recipient,
                bits: s.bits,
            });
        }
        state.version = at.max(state.version + 1);
        let content: Vec<u8> = state.entries.iter().flat_map(|l| l.r).collect();
        let set = runtime.block_on(sign_packet(
            &device,
            DataBuilder::new(set_prefix(&ns, &key).append_version(state.version), &content)
                .freshness(Duration::from_secs(1)),
        ))?;
        // The grants before the set that lists them.
        wires.push(set);
        to_outbox(&pib_dir, &ns, &wires)
            .map_err(|e| local("a grant set and its grants were not kept", e))?;
        ndn_security::secure_fs::write_private(&path, state.encode())
            .map_err(|e| local("a grant set was not kept", e))?;
        drop(lock);
        Ok(added)
    })
    .await
    .map_err(|e| local("the grant set update did not finish", e))?
}

/// The versions of `ns` stored at `pib_dir`, the newest last. Whether a key
/// is named and whom the newest version lists are both read from one answer:
/// the version that first names a new key is in it, so what that version
/// revokes is seen with it. A version file that cannot be read names
/// nothing; the current one unreadable or absent is an error, for the
/// others may all predate a revocation.
pub(crate) fn stored_versions(
    pib_dir: &Path,
    ns: &Name,
) -> Result<Vec<SignedTrustContext>, RootError> {
    let Some((current, _)) = ndn_cert::read_stored_context(pib_dir, ns)? else {
        return Err(local(
            &format!(
                "no current trust context of {ns} is stored here, so no key is granted to \
                 anyone; restore this device's identity files from a backup"
            ),
            pib_dir.display(),
        ));
    };
    let mut versions: Vec<SignedTrustContext> = ndn_cert::read_stored_versions(pib_dir, ns)?
        .into_iter()
        .filter_map(|(_, read)| read.ok().map(|(ctx, _)| ctx))
        .collect();
    versions.push(current);
    versions.sort_by_key(SignedTrustContext::version);
    Ok(versions)
}

/// Say that `key` is granted to nobody for now: no stored version names it.
fn skipped_unnamed(key: &Name) {
    tracing::info!(target: "security", key = %key, "this encryption key is granted to nobody yet: no stored version of the trust context names it; the pass after such a version is stored grants it");
}

/// Whether one of `versions` lists `key` as the person key or revokes it.
pub(crate) fn names_key<'a>(
    versions: impl IntoIterator<Item = &'a SignedTrustContext>,
    key: &Name,
) -> bool {
    versions
        .into_iter()
        .any(|v| v.has_key_role(key, KeyRole::PERSON_ENCRYPTION) || v.is_revoked(key))
}

/// The devices whose delivery keys a grant of `ns`'s key goes to, from the
/// directory: admin and member device keys that `ctx` does not revoke, not
/// in `excluded` (revoked by the version being made), not revoked in the
/// CA's record, not pending their end; and the escrow key `ctx` lists
/// unless excluded. A CA record or pending list that cannot be read
/// refuses (a device revoked only there must never be granted), before
/// anything is signed.
pub(crate) fn targets(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    excluded: &[Name],
) -> Result<Vec<Target>, RootError> {
    let (ns, pib_dir) = (ctx.namespace(), pib.root());
    let (ca_revoked, ending) = super::end_keys::revoked_or_ending(pib_dir, ctx, now_ms())?;
    let mut out: Vec<Target> = directory(pib_dir)?
        .into_iter()
        .filter(|(device, _)| {
            is_target_role(ns, device)
                && !ctx.is_revoked(device)
                && !excluded.contains(device)
                && !ca_revoked.contains(device)
                && !ending.contains(device)
        })
        .filter_map(|(_, data)| delivery_target(&data))
        .collect();
    out.extend(escrow_target(pib_dir, ctx)?.filter(|t| !excluded.contains(&t.recipient)));
    Ok(out)
}

/// The escrow key `ctx` lists and does not revoke, when its certificate is
/// kept here.
fn escrow_target(pib_dir: &Path, ctx: &SignedTrustContext) -> Result<Option<Target>, RootError> {
    let Some(escrow) = ctx
        .keys_with_role(KeyRole::ESCROW)
        .next()
        .filter(|escrow| !ctx.is_revoked(escrow))
    else {
        return Ok(None);
    };
    Ok(certificate(pib_dir, ctx.namespace(), escrow)?
        .and_then(|cert| ndn_security::unwrap_x25519(cert.content()?))
        .map(|public| Target {
            recipient: escrow.clone(),
            public,
        }))
}

/// Whether `device_key` is an admin's or member's key of `ns`.
pub(crate) fn is_target_role(ns: &Name, device_key: &Name) -> bool {
    ndn_cert::roles::parse_device_key(ns, device_key)
        .is_some_and(|d| matches!(d.role, Role::Admin | Role::Member))
}

fn delivery_target(data: &Data) -> Option<Target> {
    Some(Target {
        recipient: (*data.name).clone(),
        public: ndn_security::unwrap_x25519(data.content()?)?,
    })
}

// ── rotations ──────────────────────────────────────────────────────────────

/// A new key made, certified and sealed to its targets before the root
/// signs the version listing it ([`EncRotation`]).
pub(crate) struct Prepared {
    namespace: Name,
    pub(crate) rotation: EncRotation,
    pub(super) cert: Data,
    sealed: Vec<Sealed>,
}

/// A new person key of `ns`, kept before this returns: its name and public
/// key. Nothing lists it yet.
pub(crate) fn new_key(pib: &FilePib, ns: &Name) -> Result<(Name, [u8; 32]), RootError> {
    let key = ndn_security::enc_key_name(ns).map_err(|e| local("no key name", e))?;
    let public = enc_keys(pib).generate(&key).map_err(refused)?;
    Ok((key, public))
}

/// Seal the new key of `rotation`, certified by `cert`, to the targets of
/// `ctx`'s namespace (`excluded`: the keys the version being made revokes).
pub(super) async fn sealed(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    rotation: EncRotation,
    cert: Data,
    excluded: &[Name],
) -> Result<Prepared, RootError> {
    let ns = ctx.namespace().clone();
    let targets = targets(pib, ctx, excluded)?;
    let device = device_signer(pib, &ns)?;
    let sealed = seal(&enc_keys(pib), &device, &ns, &rotation.new_key, &targets).await?;
    Ok(Prepared {
        namespace: ns,
        rotation,
        cert,
        sealed,
    })
}

/// The rotation a version of `ctx` revoking `revoking` must carry: `None`
/// when `ctx` lists no key or the version revokes no device key, escrow key
/// or person key it does not revoke already. The old key is revoked.
pub(crate) async fn rotation_for(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    revoking: &[Name],
) -> Result<Option<Prepared>, RootError> {
    let Some(current) = listed(ctx) else {
        return Ok(None);
    };
    let ns = ctx.namespace();
    let escrow = ctx.keys_with_role(KeyRole::ESCROW).next();
    let needed = revoking.iter().any(|k| {
        !ctx.is_revoked(k)
            && (ndn_cert::roles::parse_device_key(ns, k).is_some()
                || Some(k) == escrow
                || *k == current)
    });
    if !needed {
        return Ok(None);
    }
    rotate(pib, ctx, Some(current), true, revoking)
        .await
        .map(Some)
}

/// A new key retiring (`revoke`: revoking) `retire`, made and sealed.
pub(crate) async fn rotate(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    retire: Option<Name>,
    revoke: bool,
    excluded: &[Name],
) -> Result<Prepared, RootError> {
    let (key, public) = new_key(pib, ctx.namespace())?;
    let grant_set = next_set(pib.root(), ctx.namespace(), &key, 0)?;
    let rotation = EncRotation {
        new_key: key,
        retire,
        revoke,
        grant_set,
    };
    let cert = certify(pib, ctx.namespace(), &rotation.new_key, &public).await?;
    sealed(pib, ctx, rotation, cert, excluded).await
}

/// After the version listing `prepared` is signed, before it is handed
/// over: its certificate, grants and grant set go to the outbox. What fails
/// here is logged (the version is signed: a missing grant is made by the
/// next catch-up pass).
pub(crate) async fn commit(pib: &FilePib, prepared: Prepared) -> EncRotated {
    let pib_dir = pib.root();
    let Prepared {
        namespace,
        rotation,
        cert,
        sealed,
    } = prepared;
    if let Err(e) = keep_certificate(pib_dir, &namespace, cert.raw()) {
        tracing::error!(target: "security", key = %rotation.new_key, error = %e, "the new encryption key's certificate was not kept: renew it from the root device");
    }
    let grants = match device_signer(pib, &namespace) {
        Ok(device) => {
            let at = set_version(&rotation.grant_set).unwrap_or_else(now_ms);
            list_grants(
                pib_dir,
                &namespace,
                &rotation.new_key,
                sealed,
                &device,
                at,
                false,
            )
            .await
        }
        Err(e) => Err(e),
    }
    .unwrap_or_else(|e| {
        tracing::error!(target: "security", key = %rotation.new_key, error = %e.refusal.reason, "the new encryption key's grants were not kept; the next catch-up pass makes them");
        0
    });
    EncRotated {
        key: rotation.new_key,
        retired: rotation.retire,
        revoked: rotation.revoke,
        grants,
    }
}

/// The root device's own delivery key of `ns`, made (signed by its device
/// key) and kept in the directory unless one is kept whose secret it holds.
pub(crate) async fn ensure_own_delivery(pib: &FilePib, ns: &Name) -> Result<(), RootError> {
    let pib_dir = pib.root();
    let device = device_signer(pib, ns)?;
    let device_key = device.key_name().clone();
    let keys = enc_keys(pib);
    let held = keys.held().map_err(refused)?;
    if directory(pib_dir)?
        .iter()
        .any(|(k, d)| *k == device_key && held.iter().any(|(h, _)| *h == *d.name))
    {
        return Ok(());
    }
    let identity = identity_of(&device_key);
    let (name, public) = keys.make_delivery(&identity).map_err(refused)?;
    let wire = sign_packet(
        &device,
        DataBuilder::new(name, &ndn_security::wrap_x25519(&public)),
    )
    .await?;
    keep_delivery(pib_dir, &device_key, &wire)
        .map_err(|e| local("the root device's delivery key was not kept", e))
}

/// Grant `key` (held here) to every target of `ctx` it has no grant to;
/// how many.
async fn grant_missing(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    key: &Name,
) -> Result<usize, RootError> {
    let (ns, pib_dir) = (ctx.namespace(), pib.root());
    let granted = granted(pib_dir, ns, key)?;
    let missing: Vec<Target> = targets(pib, ctx, &[])?
        .into_iter()
        .filter(|t| !granted.iter().any(|l| l.recipient == t.recipient))
        .collect();
    if missing.is_empty() {
        return Ok(0);
    }
    let device = device_signer(pib, ns)?;
    let sealed = seal(&enc_keys(pib), &device, ns, key, &missing).await?;
    let at = set_version_now(ctx, key);
    list_grants(pib_dir, ns, key, sealed, &device, at, true).await
}

/// Grant every key the root device holds of `ns` (current, retired and
/// revoked) whose grant set does not list the escrow key `escrow` (public
/// `public`) to it; a key that fails stops no other. Of one that devices
/// gave several secrets for, each is granted ([`crate::older::for_escrow`]):
/// nothing here tells which is the true one. A key no version names
/// yet is never granted. `signed`: the version just signed that lists the
/// escrow key, not stored yet, with the person key and the version of its
/// grant set it names; that key goes first, its set at that version.
/// `None`: a catch-up pass, which rechecks the stored versions under the
/// lock ([`list_grants`]). How many; the first failure once every key was
/// tried.
pub(crate) async fn grant_to_escrow(
    pib: &FilePib,
    ns: &Name,
    escrow: &Name,
    public: &[u8; 32],
    signed: Option<(&SignedTrustContext, &Name, u64)>,
) -> Result<usize, RootError> {
    let keys = enc_keys(pib);
    let versions = stored_versions(pib.root(), ns)?;
    let device = device_signer(pib, ns)?;
    let target = Target {
        recipient: escrow.clone(),
        public: *public,
    };
    let Some(newest) = signed.map(|(ctx, ..)| ctx).or(versions.last()) else {
        return Ok(0);
    };
    let mut held: Vec<(Name, Vec<KeyId>)> = crate::older::for_escrow(pib, newest)?
        .into_iter()
        .filter(|(key, _)| {
            let named = names_key(versions.iter().chain(signed.map(|(ctx, ..)| ctx)), key);
            if !named {
                skipped_unnamed(key);
            }
            named
        })
        .collect();
    held.sort_by_key(|(key, _)| signed.is_none_or(|(_, k, _)| k != key));
    let (mut total, mut first) = (0, None);
    for (key, bits) in held {
        let at = signed
            .filter(|(_, k, _)| **k == key)
            .map_or_else(now_ms, |(.., at)| at);
        let made = async {
            let mut listed = granted(pib.root(), ns, &key)?;
            listed.retain(|l| l.recipient == *escrow);
            // An earlier build noted no bits: it granted the one it held under the name.
            let mut sealed = Vec::new();
            for id in &bits {
                let has = |l: &Listed| l.bits.map_or(bits.len() == 1, |of| of == *id);
                if !listed.iter().any(has) {
                    sealed.push(seal_one(&keys, &device, ns, &key, Some(*id), &target).await?);
                }
            }
            let grants = Grants { sealed, stay: bits };
            list_grants(pib.root(), ns, &key, grants, &device, at, signed.is_none()).await
        };
        match made.await {
            Ok(n) => total += n,
            Err(e) => {
                tracing::error!(target: "security", key = %key, error = %e.refusal.reason, "this key was not granted to the escrow key");
                first.get_or_insert(e);
            }
        }
    }
    match first {
        Some(e) => Err(e),
        None => Ok(total),
    }
}

/// The escrow key of a kit made with escrow: `seed`'s ([`ndn_cert::RecoverySeed::escrow_key`]),
/// named after its recovery key `kit_public`, certified before the version
/// listing it is signed, with the grant set of the person key that version
/// lists (`listed`) that seals it to the escrow key, after the set at
/// `after` (a rotation's in the same version). The root device never holds
/// its secret.
pub(crate) struct Escrow {
    pub(crate) listing: ndn_cert::EscrowListing,
    listed: Name,
    public: [u8; 32],
    cert: Bytes,
}

pub(crate) async fn make_escrow(
    pib: &FilePib,
    ns: &Name,
    seed: &ndn_cert::RecoverySeed,
    kit_public: &[u8],
    listed: &Name,
    after: u64,
) -> Result<Escrow, RootError> {
    let name = ndn_security::escrow_key_name(ns, kit_public)
        .ok_or_else(|| local("the kit's key is not an Ed25519 key", "no escrow key name"))?;
    let public = seed.escrow_key();
    let cert = certify(pib, ns, &name, &public).await?;
    let grant_set = next_set(pib.root(), ns, listed, after)?;
    Ok(Escrow {
        listing: ndn_cert::EscrowListing {
            key: name,
            grant_set,
        },
        listed: listed.clone(),
        public,
        cert: cert.raw().clone(),
    })
}

/// After the version `ctx` listing `escrow` is signed: its certificate kept
/// and published, and every key the root device holds that a version names
/// granted to it (the warning covers the past), the listed key's grant set
/// at the version the version names. How many grants; what fails is logged.
pub(crate) async fn commit_escrow(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    escrow: &Escrow,
) -> usize {
    let (ns, name) = (ctx.namespace(), &escrow.listing.key);
    if let Err(e) = keep_certificate(pib.root(), ns, &escrow.cert) {
        tracing::error!(target: "security", key = %name, error = %e, "the escrow key's certificate was not kept");
    }
    let at = set_version(&escrow.listing.grant_set).unwrap_or_else(now_ms);
    let signed = Some((ctx, &escrow.listed, at));
    grant_to_escrow(pib, ns, name, &escrow.public, signed)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(target: "security", key = %name, error = %e.refusal.reason, "the grants to the escrow key were not all made");
            0
        })
}

/// At `init`, after the first version (`ctx`) listing the key `cert`
/// certifies: the certificate kept, the root device's delivery key made and
/// the key granted to it, all for the running root device to publish. What
/// fails is logged (the start pass makes what is missing).
pub(crate) async fn first_key(pib: &FilePib, ctx: &SignedTrustContext, cert: &Data) {
    let ns = ctx.namespace();
    if let Err(e) = keep_certificate(pib.root(), ns, cert.raw()) {
        tracing::error!(target: "security", certificate = %cert.name, error = %e, "the encryption key's certificate was not kept");
    }
    let granted = async {
        ensure_own_delivery(pib, ns).await?;
        match listed(ctx) {
            Some(key) => grant_missing(pib, ctx, &key).await,
            None => Ok(0),
        }
    }
    .await;
    if let Err(e) = granted {
        tracing::warn!(target: "security", namespace = %ns, error = %e.refusal.reason, "the root device does not hold its grant of the encryption key yet; its next start makes it");
    }
}

/// What an escrow recovery opens, checked before the recovery version is
/// signed and stored only after ([`EscrowOpening::open`]): a refused
/// recovery keeps nothing of it, and the same recovery redone opens it all.
pub(crate) struct EscrowOpening {
    namespace: Name,
    escrow: Name,
    grants: Vec<EscrowGrant>,
    cert: Option<Bytes>,
}

/// A recovery with a kit made with escrow (`seed`, its recovery key
/// `kit_public`), before the recovery version is signed: when the escrow
/// key `held` lists is this kit's, the grants sealed to it among the
/// packets this device keeps of the namespace, each with what its key's
/// certificate says, and the escrow key's certificate; `None` when the kit is
/// not the escrow kit. Nothing is stored here.
///
/// Nothing kept is trusted for being kept: the certificate of each code-3
/// key a held version lists is the one [`ndn_security::resolve`] accepts
/// under that version (never the highest `v=`), and a grant is opened only
/// when it validates under `held` (schema rule G), both offline, through
/// the issuer certificates kept with the packets. An earlier key may have no
/// certificate left, and grants of several secrets: each is opened.
pub(crate) async fn escrow_opening(
    pib: &FilePib,
    held: &SignedTrustContext,
    seed: &ndn_cert::RecoverySeed,
    kit_public: &[u8],
) -> Result<Option<EscrowOpening>, RootError> {
    let ns = held.namespace();
    let Some(escrow) = held.keys_with_role(KeyRole::ESCROW).next() else {
        return Ok(None);
    };
    if ndn_security::escrow_key_name(ns, kit_public).as_ref() != Some(escrow) {
        return Ok(None);
    }
    let store = PibContextStore::new(pib.root());
    let kept: Vec<Data> = store
        .stored_enc_packets(ns)
        .map_err(|e| local("the namespace's encryption packets cannot be read", e))?
        .into_iter()
        .filter_map(|wire| Data::decode(wire).ok())
        .collect();
    // The held version, owned for the validator, and every held version,
    // each naming the code-3 key it lists.
    let (owned, owned_data) = ndn_cert::read_stored_context(pib.root(), ns)?
        .ok_or_else(|| local("the held version cannot be read", ns))?;
    let (validator, owned) = offline_validator(pib, owned, &owned_data, &kept)?;
    let mut versions: Vec<Arc<SignedTrustContext>> = store
        .stored_versions(ns)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| s.read.ok().map(|(c, _)| Arc::new(c)))
        .collect();
    versions.push(owned);
    // Each key with the version listing it, if held; the keys the held
    // version revokes as person keys, listed only by versions not held
    // here, are checked without a listing.
    let mut named: Vec<(Name, Option<&SignedTrustContext>)> = Vec::new();
    for version in &versions {
        if let Some(key) = listed(version)
            && !named.iter().any(|(k, _)| *k == key)
        {
            named.push((key, Some(version.as_ref())));
        }
    }
    for key in held.revocations() {
        if ndn_security::is_enc_key_name(ns, key)
            && !ndn_security::is_escrow_key_name(ns, key)
            && !named.iter().any(|(k, _)| k == key)
        {
            named.push((key.clone(), None));
        }
    }
    let keys: Vec<Name> = named.iter().map(|(k, _)| k.clone()).collect();
    let current = listed(held);
    let mut grants: Vec<EscrowGrant> = Vec::new();
    for (key, listing) in named {
        let person = resolve_kept(&key, listing, &kept, &validator).await;
        let public = person.map(|p| p.public);
        let earlier = current.as_ref() != Some(&key);
        if public.is_none() && !earlier {
            continue;
        }
        for grant in kept.iter().filter(|d| is_grant_of(ns, &key, &d.name)) {
            if !packets::root_device_signed(ns, versions.iter().map(|v| v.as_ref()), grant) {
                tracing::warn!(target: "security", grant = %grant.name, "a kept grant not signed by the root device's key (KeyRole::ROOT_DEVICE) of a held version is not opened: only the root device signs grants; revoke the admin device that signed it");
                continue;
            }
            match validator.validate_chain(grant).await {
                ndn_security::ValidationResult::Valid(_) => {
                    if let Ok(grant) = Data::decode(grant.raw().clone()) {
                        grants.push(EscrowGrant {
                            grant,
                            key: key.clone(),
                            public,
                            earlier,
                        });
                    }
                }
                other => {
                    tracing::warn!(target: "security", grant = %grant.name, result = ?other, "a kept grant that does not validate under the held version is not opened")
                }
            }
        }
    }
    // The escrow key's certificate: the one carrying this seed's escrow
    // public key and chaining through the CA.
    let escrow_public = seed.escrow_key();
    let under = escrow
        .clone()
        .append(ndn_security::cert_name::NDNCERT_ISSUER);
    let mut certs: Vec<&Data> = kept
        .iter()
        .filter(|d| {
            d.name.has_prefix(&under)
                && d.content().and_then(|c| ndn_security::unwrap_x25519(c)) == Some(escrow_public)
        })
        .collect();
    certs.sort_by_key(|d| std::cmp::Reverse(self::version(d)));
    let mut cert = None;
    for candidate in certs {
        if matches!(
            validator.validate_chain(candidate).await,
            ndn_security::ValidationResult::Valid(_)
        ) {
            cert = Some(candidate.raw().clone());
            break;
        }
    }
    // Escrow must open the key the held version lists, and its certificate
    // must be at hand (every later rotation grants to it): else nothing is
    // signed, and the refusal names what is missing.
    let opens = seed.escrow_opens(escrow, &grants).map_err(refused)?;
    let missing: Vec<&Name> = (keys.iter())
        .filter(|k| !opens.iter().any(|(of, ..)| of == *k))
        .collect();
    let current_missing = listed(held).is_some_and(|current| missing.contains(&&current));
    if current_missing || cert.is_none() {
        let mut what: Vec<String> = missing
            .iter()
            .map(|k| format!("a grant of {k} sealed to {escrow}"))
            .collect();
        if cert.is_none() {
            what.push(format!("the certificate of {escrow}"));
        }
        return Err(RootError::new(
            code::ESCROW_GRANTS_MISSING,
            format!(
                "this device keeps, and could fetch from the nodes the recovery reached, no \
                 valid {}; nothing was signed. Connect this device to a node that keeps {ns}'s \
                 encryption packets (your Hub, or another device that kept {ns}) and recover \
                 again; or recover without escrow, and what was sealed to your old keys stays \
                 closed",
                what.join(", ")
            ),
        )
        .with("namespace", ns)
        .with("escrow", escrow)
        .with(
            "missing",
            missing
                .iter()
                .map(|k| k.to_string())
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    if !missing.is_empty() {
        tracing::warn!(target: "security", namespace = %ns, missing = ?missing, "escrow opens the current person key, not every earlier one: their grants to escrow were not found");
    }
    Ok(Some(EscrowOpening {
        namespace: ns.clone(),
        escrow: escrow.clone(),
        grants,
        cert,
    }))
}

impl EscrowOpening {
    /// After the recovery version is signed: every grant opened with the
    /// escrow secret derived from `seed` for this call only (never kept:
    /// [`ndn_cert::RecoverySeed::open_escrowed`]), so the new root device
    /// holds every key escrow covers (current, retired, revoked); and the
    /// escrow key's certificate kept as the root device that made it keeps
    /// it, so every rotation of the recovered root grants to escrow while
    /// it is listed. The keys held now.
    pub(crate) fn open(
        self,
        pib: &FilePib,
        seed: &ndn_cert::RecoverySeed,
    ) -> Result<Vec<Name>, RootError> {
        let ns = &self.namespace;
        // Before they are held, so that none is ever taken for this device's own.
        let opens = seed
            .escrow_opens(&self.escrow, &self.grants)
            .map_err(refused)?;
        crate::older::note_escrowed(pib, ns, &self.escrow, opens)?;
        let opened = seed
            .open_escrowed(&enc_keys(pib), &self.escrow, &self.grants)
            .map_err(refused)?;
        if let Some(cert) = &self.cert {
            keep_certificate(pib.root(), ns, cert)
                .map_err(|e| local("the escrow key's certificate was not kept", e))?;
        }
        tracing::info!(target: "security", namespace = %ns, opened = opened.len(), "opened the keys sealed to the escrow key");
        Ok(opened)
    }
}

/// The certificate of `key` among `kept` that holds: with `listing` (a
/// held version listing `key` as its code-3 key), the newest one
/// [`ndn_security::resolve`] accepts under it; without (a key only a held
/// version's revocations name), the newest named `<key>/NDNCERT/v=<N>`
/// with an X25519 key that chains through the CA under the held version.
/// Escrow opens past keys, so a certificate that lapsed since still
/// names the key it certified. Never the highest `v=` for being highest.
async fn resolve_kept(
    key: &Name,
    listing: Option<&SignedTrustContext>,
    kept: &[Data],
    validator: &ndn_security::Validator,
) -> Option<ndn_security::PersonEncKey> {
    let now = now_ms();
    let mut certs: Vec<&Data> = kept
        .iter()
        .filter(|d| {
            d.name.len() == key.len() + 2
                && d.name.has_prefix(key)
                && d.name.components()[key.len()].value.as_ref()
                    == ndn_security::cert_name::NDNCERT_ISSUER.as_bytes()
        })
        .collect();
    certs.sort_by_key(|d| std::cmp::Reverse(version(d)));
    for cert in certs {
        let Ok(parsed) = Certificate::decode(cert) else {
            continue;
        };
        let not_after_ms = parsed.valid_until / 1_000_000;
        let found = match listing {
            Some(version) => ndn_security::resolve(version, cert, validator, now.min(not_after_ms))
                .await
                .map_err(|e| e.why),
            None => {
                let public = cert
                    .content()
                    .and_then(|c| ndn_security::unwrap_x25519(c))
                    .ok_or_else(|| "not an X25519 key".to_owned());
                match public {
                    Ok(public) => match validator.validate_chain(cert).await {
                        ndn_security::ValidationResult::Valid(_) => {
                            Ok(ndn_security::PersonEncKey {
                                key: key.clone(),
                                cert: (*cert.name).clone(),
                                public,
                                id: KeyId::of(&public),
                                not_after_ms,
                            })
                        }
                        other => Err(format!("does not chain: {other:?}")),
                    },
                    Err(e) => Err(e),
                }
            }
        };
        match found {
            Ok(person) => return Some(person),
            Err(why) => {
                tracing::warn!(target: "security", certificate = %cert.name, why = %why, "a kept certificate that does not hold under the held versions is not used")
            }
        }
    }
    None
}

/// A validator holding the stored version `held` (its signed Data
/// `held_data`) as the context of its namespace, adopted as the device
/// adopts what its PIB stores ([`ndn_cert::adopt_stored_context`]: a
/// self-certifying namespace from its stored genesis), its certificate
/// cache filled with the issuer certificates `kept` holds (those outside
/// `<ns>/32=enc`, kept beside the packets they validated); it fetches
/// nothing. Returns the validator with `held` as adopted.
fn offline_validator(
    pib: &FilePib,
    held: SignedTrustContext,
    held_data: &Data,
    kept: &[Data],
) -> Result<(ndn_security::Validator, Arc<SignedTrustContext>), RootError> {
    let enc = packets::prefix(held.namespace());
    let keyring = Arc::new(Keyring::new());
    let held = ndn_cert::adopt_stored_context(pib.root(), &keyring, held, held_data)
        .map_err(|e| local("the held version cannot be used to validate", e))?;
    let cache = Arc::new(ndn_security::CertCache::new());
    for data in kept.iter().filter(|d| !d.name.has_prefix(&enc)) {
        if let Ok(cert) = Certificate::decode(data) {
            cache.insert_unverified(cert);
        }
    }
    Ok((
        ndn_security::Validator::with_keyring(keyring, cache, None, 8),
        held,
    ))
}

// ── the CA's grant at pairing ──────────────────────────────────────────────

/// The grant a joiner gets with its certificate ([`GrantSource`]): its
/// delivery key kept in the directory, the current key sealed to it,
/// listed in a new grant set version and published at once.
pub struct RootGrants {
    pib: FilePib,
    namespace: Name,
    keyring: Arc<Keyring>,
    published: PublishedContexts,
}

impl RootGrants {
    async fn grant(&self, delivery: &EncDelivery) -> Result<Option<Bytes>, RootError> {
        let ns = &self.namespace;
        if !is_target_role(ns, &delivery.subject_key) {
            return Err(RootError::new(
                code::ENC_DELIVERY_ROLE,
                "a delivery key of a device that is neither admin nor member is never kept",
            )
            .with("key", &delivery.subject_key));
        }
        let signer = delivery
            .data
            .sig_info()
            .and_then(|s| s.key_locator_name())
            .map(|locator| key_name_of(locator.as_ref()));
        if signer.as_ref() != Some(&delivery.subject_key) {
            return Err(local(
                "a delivery key whose KeyLocator does not name the joiner's key is never kept",
                format_args!("{} for {}", delivery.data.name, delivery.subject_key),
            ));
        }
        keep_delivery(self.pib.root(), &delivery.subject_key, delivery.data.raw())
            .map_err(|e| local("a delivery key was not kept", e))?;
        let Some(ctx) = self
            .keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == ns)
        else {
            return Err(local(
                "the CA's forwarder holds no context of its namespace, so no grant is sealed; \
                 load the namespace's contexts into the engine's keyring before the CA runs its \
                 encryption duties",
                ns,
            ));
        };
        if !has_rule_g(&ctx) {
            tracing::info!(target: "security", code = code::ENC_SCHEMA_OUTDATED.code, namespace = %ns, "no grant at pairing: the namespace's schema predates the encryption key; update the schema to list one");
            return Ok(None);
        }
        let Some(key) = listed(&ctx) else {
            tracing::info!(target: "security", namespace = %ns, "no grant at pairing: the held version lists no person encryption key yet; the root device's next pass makes one");
            return Ok(None);
        };
        let device = device_signer(&self.pib, ns)?;
        let target = [Target {
            recipient: (*delivery.data.name).clone(),
            public: delivery.public,
        }];
        let sealed = seal(&enc_keys(&self.pib), &device, ns, &key, &target).await?;
        let grant = sealed.first().map(|s| s.wire.clone());
        let at = set_version_now(&ctx, &key);
        list_grants(self.pib.root(), ns, &key, sealed, &device, at, false).await?;
        if delivery.approved {
            match crate::older::approve(self.pib.root(), ns, &delivery.subject_key) {
                Ok(()) => give_older(&self.pib, &ctx, &self.published).await,
                Err(e) => {
                    tracing::warn!(target: "security", device = %delivery.subject_key, error = %e, "a device the person let in does not get the earlier encryption keys: it was not written down; let it read older things on this device");
                }
            }
        }
        drain(
            &PibContextStore::new(self.pib.root()),
            Some(&self.published),
            ns,
        );
        Ok(grant)
    }

    async fn approved(&self, subject_key: &Name) -> Result<(), RootError> {
        let ns = &self.namespace;
        if !is_target_role(ns, subject_key) {
            return Err(RootError::new(
                code::ENC_DELIVERY_ROLE,
                "a device that is neither admin nor member does not get older keys",
            )
            .with("key", subject_key));
        }
        let Some(ctx) = self
            .keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == ns)
        else {
            return Err(local(
                "the CA's forwarder holds no context of its namespace, so older keys are not \
                 opened to this device; load the namespace's contexts into the engine's keyring \
                 before the CA runs its encryption duties",
                ns,
            ));
        };
        crate::older::approve(self.pib.root(), ns, subject_key).map_err(|e| {
            local(
                "a device the person let in does not get the earlier encryption keys: it was not \
                 written down; let it read older things on this device",
                e,
            )
        })?;
        give_older(&self.pib, &ctx, &self.published).await;
        drain(
            &PibContextStore::new(self.pib.root()),
            Some(&self.published),
            ns,
        );
        Ok(())
    }
}

impl GrantSource for RootGrants {
    fn grant_at_success<'a>(
        &'a self,
        delivery: &'a EncDelivery,
    ) -> futures::future::BoxFuture<'a, Option<Bytes>> {
        Box::pin(async move {
            match self.grant(delivery).await {
                Ok(grant) => grant,
                Err(e) => {
                    tracing::warn!(target: "security", key = %delivery.subject_key, error = %e.refusal.reason, "no grant at pairing; the catch-up pass at the next start grants the device");
                    None
                }
            }
        })
    }

    fn device_approved<'a>(
        &'a self,
        subject_key: &'a Name,
        _role: Role,
    ) -> futures::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(e) = self.approved(subject_key).await {
                tracing::warn!(target: "security", key = %subject_key, error = %e.refusal.reason, "a device the person let in was not noted for older keys");
            }
        })
    }
}

// ── the running root device ────────────────────────────────────────────────

/// How often the running root device renews and catches up.
const PASS_EVERY: Duration = Duration::from_secs(6 * 3600);
/// How long a catch-up fetch of a delivery key waits.
const FETCH_LIFETIME: Duration = Duration::from_secs(2);

struct Inner {
    pib: FilePib,
    namespace: Name,
    engine: ForwarderEngine,
    published: PublishedContexts,
    ca: Arc<CaState>,
    passing: tokio::sync::Mutex<()>,
}

/// The encryption duties of a running root device
/// ([`crate::ca_host::CaHost::run_enc`]): at start, once a new version of
/// the namespace is stored, and every few hours, a pass that publishes the
/// outbox, makes the root device's delivery key, renews the certificate,
/// grants the current key to every admin or member device that has no grant
/// of it, and grants every key held here to the escrow key, when one is
/// listed.
#[derive(Clone)]
pub struct RootEnc {
    inner: Option<Arc<Inner>>,
    started: tokio::sync::watch::Receiver<bool>,
}

impl RootEnc {
    /// Duties that do nothing (a CA without a PIB or a namespace).
    pub(crate) fn none() -> Self {
        Self {
            inner: None,
            started: tokio::sync::watch::channel(true).1,
        }
    }

    /// Run the duties of `ns`'s root device at `pib`, its CA `ca`, on
    /// `engine`, publishing through `published`, until `cancel`; the CA asks
    /// [`RootGrants`] for its pairing grants from now on.
    pub(crate) fn spawn(
        pib: FilePib,
        namespace: Name,
        engine: ForwarderEngine,
        published: PublishedContexts,
        ca: Arc<CaState>,
        cancel: CancellationToken,
    ) -> Self {
        let keyring = engine
            .security()
            .map(|mgr| Arc::clone(mgr.keyring()))
            .unwrap_or_default();
        ca.set_grant_source(Arc::new(RootGrants {
            pib: pib.clone(),
            namespace: namespace.clone(),
            keyring,
            published: published.clone(),
        }));
        let inner = Arc::new(Inner {
            pib,
            namespace,
            engine,
            published,
            ca,
            passing: tokio::sync::Mutex::new(()),
        });
        let (tx, started) = tokio::sync::watch::channel(false);
        let task = Arc::clone(&inner);
        let mut stored = task.published.changes();
        let mut version = task.published.newest(&task.namespace);
        let mut vouched = task
            .engine
            .security()
            .map(|mgr| mgr.cert_cache().vouched_changes());
        let duties = async move {
            task.pass().await;
            let _ = tx.send(true);
            let mut next = tokio::time::Instant::now() + PASS_EVERY;
            // The devices a pass ran for already: a device whose delivery
            // key cannot be fetched waits for the next timed pass.
            let mut tried: std::collections::HashSet<Name> = Default::default();
            loop {
                let newly_vouched = async {
                    match vouched.as_mut() {
                        Some(rx) => rx.changed().await.is_ok(),
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = tokio::time::sleep_until(next) => {
                        tried.clear();
                        task.pass().await;
                        next = tokio::time::Instant::now() + PASS_EVERY;
                    }
                    // Never closed: `task` keeps the publisher.
                    Ok(()) = stored.changed() => {
                        let newest = task.published.newest(&task.namespace);
                        if newest != version {
                            version = newest;
                            task.pass().await;
                        }
                    }
                    live = newly_vouched => {
                        if !live {
                            vouched = None;
                            continue;
                        }
                        let unknown: Vec<Name> = task
                            .unknown_devices()
                            .into_iter()
                            .filter(|d| !tried.contains(d))
                            .collect();
                        if !unknown.is_empty() {
                            tried.extend(unknown);
                            task.pass().await;
                        }
                    }
                }
            }
        };
        // A pass under way ends with the device too: one going on would take
        // from the outbox what the device started next on this PIB serves.
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                () = duties => {}
            }
        });
        Self {
            inner: Some(inner),
            started,
        }
    }

    /// Wait until the pass at start has run.
    pub async fn started(&self) {
        let mut started = self.started.clone();
        let _ = started.wait_for(|s| *s).await;
    }

    /// Run a pass now (one at a time).
    pub async fn pass(&self) {
        if let Some(inner) = &self.inner {
            inner.pass().await;
        }
    }
}

/// The certificates of `ns`'s devices and CA that `pib_dir`'s store
/// recorded as vouched for ([`crate::ContextStore::record_device_cert`]).
pub(crate) fn recorded_certs(pib_dir: &Path, ns: &Name) -> Vec<ndn_security::Certificate> {
    use crate::ContextStore as _;
    PibContextStore::new(pib_dir)
        .recorded_device_certs(ns)
        .unwrap_or_else(|e| {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "the record of this namespace's devices was not read");
            Vec::new()
        })
        .into_iter()
        .filter_map(|wire| Data::decode(wire).ok())
        .filter_map(|data| ndn_security::Certificate::decode(&data).ok())
        .collect()
}

impl Inner {
    /// The admin and member device keys under the namespace the engine
    /// vouched for that have no delivery key in the directory: a device this
    /// root device met since its last pass.
    fn unknown_devices(&self) -> Vec<Name> {
        let Some(mgr) = self.engine.security() else {
            return Vec::new();
        };
        let known: Vec<Name> = directory(self.pib.root())
            .map(|d| d.into_iter().map(|(k, _)| k).collect())
            .unwrap_or_default();
        mgr.cert_cache()
            .vouched_under(&self.namespace)
            .into_iter()
            .map(|c| c.key_name())
            .filter(|k| is_target_role(&self.namespace, k) && !known.contains(k))
            .collect()
    }

    async fn pass(&self) {
        let _one = self.passing.lock().await;
        let ns = &self.namespace;
        let store = PibContextStore::new(self.pib.root());
        drain(&store, Some(&self.published), ns);
        if let Err(e) = self.catch_up().await {
            tracing::warn!(target: "security", namespace = %ns, error = %e.refusal.reason, "the encryption catch-up pass did not finish; it runs again later");
        }
        drain(&store, Some(&self.published), ns);
    }

    async fn catch_up(&self) -> Result<(), RootError> {
        let (pib, ns) = (&self.pib, &self.namespace);
        let Some(ctx) = self.engine.security().and_then(|mgr| {
            mgr.keyring()
                .contexts()
                .into_iter()
                .find(|c| c.namespace() == ns)
        }) else {
            return Ok(());
        };
        let Some(key) = listed(&ctx) else {
            return Ok(());
        };
        if !has_rule_g(&ctx) {
            return Ok(());
        }
        ensure_own_delivery(pib, ns).await?;
        renew_in(pib, ns, now_ms()).await?;
        if !enc_keys(pib)
            .held()
            .map_err(refused)?
            .iter()
            .any(|(k, _)| *k == key)
        {
            return Ok(());
        }
        // The admin and member device keys this root device knows of: those
        // its CA issued, those named by the certificates it holds, and those
        // recorded durably as vouched for (after a recovery, the devices of
        // the earlier CA this node met as an adopter before).
        let mut devices: Vec<Name> = self
            .ca
            .issued_certificates()
            .into_iter()
            .filter(|(_, revoked)| !revoked)
            .map(|(c, _)| c.key_name())
            .collect();
        if let Some(mgr) = self.engine.security() {
            devices.extend(
                mgr.cert_cache()
                    .vouched_under(ns)
                    .into_iter()
                    .map(|c| c.key_name()),
            );
        }
        // The recorded certificates answer a validation of a recorded
        // device's delivery key as fetched copies would: each is vouched
        // for only by a walk to this version's anchor.
        for cert in recorded_certs(pib.root(), ns) {
            if is_target_role(ns, &cert.key_name()) {
                devices.push(cert.key_name());
            }
            if let Some(mgr) = self.engine.security() {
                mgr.cert_cache().insert_unverified(cert);
            }
        }
        devices.sort();
        devices.dedup();
        let known: Vec<Name> = directory(pib.root())?.into_iter().map(|(k, _)| k).collect();
        for device in devices {
            if !is_target_role(ns, &device)
                || ctx.is_revoked(&device)
                || self.ca.is_revoked(&device.to_string())
                || known.contains(&device)
            {
                continue;
            }
            if let Some(data) = self.fetch_delivery(&device).await {
                keep_delivery(pib.root(), &device, data.raw())
                    .map_err(|e| local("a delivery key was not kept", e))?;
            }
        }
        let made = grant_missing(pib, &ctx, &key).await;
        if let Some(mgr) = self.engine.security() {
            let cancel = CancellationToken::new();
            let _faces = cancel.clone().drop_guard();
            let validator = validator(&self.engine, mgr.keyring(), &cancel);
            if let Err(e) = crate::older::take_handed_up(pib, &ctx, &self.engine, &validator).await
            {
                tracing::warn!(target: "security", namespace = %ns, error = %e.refusal.reason, "the earlier encryption keys a device hands up were not taken; the next pass tries again");
            }
        }
        give_older(pib, &ctx, &self.published).await;
        // The kit opens everything sealed to the person: a key rotated away
        // while its grants could not be written is granted to escrow too.
        let escrowed = match escrow_target(pib.root(), &ctx)? {
            Some(escrow) => grant_to_escrow(pib, ns, &escrow.recipient, &escrow.public, None).await,
            None => Ok(0),
        };
        let made = made?;
        if made > 0 {
            tracing::info!(target: "security", namespace = %ns, key = %key, grants = made, "granted the encryption key to devices that had none");
        }
        let escrowed = escrowed?;
        if escrowed > 0 {
            tracing::info!(target: "security", namespace = %ns, grants = escrowed, "granted earlier encryption keys to the escrow key, which had none of them");
        }
        Ok(())
    }

    /// The delivery key `device_key`'s device serves, verified: named
    /// `<device>/32=enc/<id>`, an X25519 SPKI, signed by `device_key`, valid
    /// under the held context.
    async fn fetch_delivery(&self, device_key: &Name) -> Option<Data> {
        let identity = identity_of(device_key);
        let under = identity.append_component(keyword(b"enc"));
        let data = fetch(&self.engine, under.clone(), true).await;
        let data = data?;
        let signer = data.sig_info()?.key_locator_name().map(|n| key_name_of(&n));
        let ok = data.name.len() == under.len() + 1
            && data.name.has_prefix(&under)
            && data
                .content()
                .is_some_and(|c| ndn_security::is_x25519_spki(c))
            && signer.as_ref() == Some(device_key);
        if !ok {
            tracing::warn!(target: "security", name = %data.name, "a delivery key of the wrong shape or signer was not kept");
            return None;
        }
        let keyring = Arc::clone(self.engine.security()?.keyring());
        let cancel = CancellationToken::new();
        let _faces = cancel.clone().drop_guard();
        match validator(&self.engine, &keyring, &cancel)
            .validate_chain(&data)
            .await
        {
            ndn_security::ValidationResult::Valid(_) => Some(data),
            other => {
                tracing::warn!(target: "security", name = %data.name, result = ?other, "a delivery key that does not validate was not kept");
                None
            }
        }
    }
}

/// The validator a check of person encryption packets walks with: one over
/// `keyring` (the participant's contexts) and the engine's certificate
/// cache, fetching missing certificates through `engine` (its faces live
/// until `cancel`). Never the forwarder's own validator: a validating
/// engine (SecurityProfile::Default, as a host's first-contact node runs)
/// judges by its pipeline's state, not the contexts this check holds, and
/// a grant SUCCESS carried then never opened before the enrolment returned
/// (FROM-FILE-NG-14).
pub(crate) fn validator(
    engine: &ForwarderEngine,
    keyring: &Arc<Keyring>,
    cancel: &CancellationToken,
) -> Arc<ndn_security::Validator> {
    let cache = engine
        .security()
        .map(|mgr| mgr.cert_cache_arc())
        .unwrap_or_else(|| Arc::new(ndn_security::CertCache::new()));
    let fetcher = ndn_app::engine_cert_fetcher(engine, Arc::clone(&cache), cancel.clone());
    let validator = Arc::new(ndn_security::Validator::with_keyring(
        Arc::clone(keyring),
        cache,
        Some(fetcher),
        8,
    ));
    // The keys this device suspects are refused here as by its engine.
    if let Some(marks) = engine.validator().and_then(|v| v.suspect_marks().cloned()) {
        let _ = validator.attach_suspect_marks(marks);
    }
    validator
}

/// Fetch `name` through `engine` (MustBeFresh; CanBePrefix as `prefix`
/// says), waiting at most [`FETCH_LIFETIME`]. `None` for a name under
/// `/localhost` or `/localhop`: what a context lists is its root's word, and
/// such an Interest would be a command to this host's management.
pub(crate) async fn fetch(engine: &ForwarderEngine, name: Name, prefix: bool) -> Option<Data> {
    use ndn_app::EngineAppExt as _;
    let cancel = CancellationToken::new();
    let _face = cancel.clone().drop_guard();
    ask(engine.app_consumer(cancel), name, prefix).await
}

/// [`fetch`], from others only: neither this node's Content Store nor its
/// publisher on the face `own` answers.
pub(crate) async fn fetch_past(
    engine: &ForwarderEngine,
    own: Option<ndn_transport::FaceId>,
    name: Name,
    prefix: bool,
) -> Option<Data> {
    use ndn_app::EngineAppExt as _;
    let cancel = CancellationToken::new();
    let _face = cancel.clone().drop_guard();
    ask(engine.consumer_past(own, cancel), name, prefix).await
}

async fn ask(mut consumer: ndn_app::Consumer, name: Name, prefix: bool) -> Option<Data> {
    if name.is_host_scoped() {
        tracing::warn!(target: "security", %name, "not fetched: a name under /localhost or /localhop is this host's own, never a packet of a namespace");
        return None;
    }
    let mut interest = InterestBuilder::new(name)
        .must_be_fresh()
        .lifetime(FETCH_LIFETIME);
    if prefix {
        interest = interest.can_be_prefix();
    }
    consumer.fetch_with(interest).await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// What a namespace's context lists is fetched by name; a name under
    /// `/localhost` would be a command to this host's management, so nothing
    /// is asked under it.
    #[tokio::test]
    async fn nothing_is_fetched_under_localhost() {
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .security_profile(ndn_security::SecurityProfile::Disabled)
                .build()
                .await
                .unwrap();
        let id = engine.faces().alloc_id();
        let (face, management) = ndn_face::local::InProcFace::new(id, 8);
        engine.add_face(face, CancellationToken::new());
        engine.fib().add_nexthop(&n("/localhost/nfd"), id, 0);
        let shut = n("/localhost/nfd/status/shutdown");
        tokio::select! {
            got = fetch(&engine, shut, true) => assert!(got.is_none()),
            asked = management.recv() => panic!("management was asked: {asked:?}"),
        }
        shutdown.shutdown().await;
    }

    fn sealed(r: u8, recipient: &str) -> Sealed {
        let r = [r; 16];
        let name = n("/home/bob/32=enc/32=grant/0011223344556677").append_component(
            ndn_packet::NameComponent::generic(Bytes::copy_from_slice(&r)),
        );
        Sealed {
            wire: DataBuilder::new(name, b"g").build(),
            r,
            recipient: n(recipient),
            bits: None,
        }
    }

    /// Review R1: a device paired again (another SUCCESS, a fresh delivery
    /// key or the same) replaces its earlier entry in the key's grant set;
    /// another device's entry stays, and the set does not grow.
    #[tokio::test(flavor = "multi_thread")]
    async fn r1_a_device_paired_again_replaces_its_entry_in_the_set() {
        let dir = tempfile::tempdir().unwrap();
        let ns = n("/home/bob");
        let key = n("/home/bob/32=enc/KEY/0011223344556677");
        let device: Arc<dyn Signer> = Arc::new(ndn_security::Ed25519Signer::from_seed(
            &[1; 32],
            n("/home/bob/admin/desk/KEY/device"),
        ));
        for (r, recipient) in [
            (1, "/home/bob/member/phone/32=enc/aa"),
            (2, "/home/bob/member/tv/32=enc/bb"),
            (3, "/home/bob/member/phone/32=enc/cc"),
            (4, "/home/bob/member/phone/32=enc/cc"),
        ] {
            list_grants(
                dir.path(),
                &ns,
                &key,
                vec![sealed(r, recipient)],
                &device,
                now_ms(),
                false,
            )
            .await
            .unwrap();
        }
        let to = || -> Vec<(Name, Option<KeyId>)> {
            let listed = granted(dir.path(), &ns, &key).unwrap();
            listed.into_iter().map(|l| (l.recipient, l.bits)).collect()
        };
        let tv = (n("/home/bob/member/tv/32=enc/bb"), None);
        let phone = (n("/home/bob/member/phone/32=enc/cc"), None);
        assert_eq!(to(), [tv.clone(), phone.clone()]);

        // An escrow key has one of each secret that stays, across a restart of the file.
        let escrow = ndn_security::escrow_key_name(&ns, &[5; 32]).unwrap();
        let id = |i: u8| KeyId([i; 8]);
        let grant = |r: u8, bits: u8| Sealed {
            bits: Some(id(bits)),
            ..sealed(r, &escrow.to_string())
        };
        for (of, stay) in [
            (vec![grant(5, 1), grant(6, 2)], vec![id(1), id(2)]),
            (vec![grant(7, 3)], vec![id(2), id(3)]),
        ] {
            list_grants(
                dir.path(),
                &ns,
                &key,
                Grants { sealed: of, stay },
                &device,
                now_ms(),
                false,
            )
            .await
            .unwrap();
        }
        let both = [2, 3].map(|i| (escrow.clone(), Some(id(i))));
        let want = [vec![tv, phone], both.to_vec()].concat();
        assert_eq!(to(), want);
    }

    struct Passphrase;

    #[async_trait::async_trait]
    impl super::super::SecretSource for Passphrase {
        async fn secret(
            &self,
            _: &super::super::SecretRequest,
        ) -> Result<ndn_cert::RootSecret, RootError> {
            Ok(ndn_cert::RootSecret::new(b"pw".to_vec()))
        }
    }

    /// `/home/bob`'s root device made in `dir`: its PIB and first version.
    async fn made(dir: &Path) -> (FilePib, SignedTrustContext) {
        use super::super::init::{InitNamespace, InitRequest, RootStoreChoice, init};
        init(
            InitRequest {
                pib_dir: dir.to_path_buf(),
                namespace: InitNamespace::Named(n("/home/bob")),
                device: "desk".into(),
                force: false,
                stated: Default::default(),
                root: RootStoreChoice::File,
                keeper: None,
                key_store: Some(ndn_security::keeper::KeyStore::File),
            },
            &Passphrase,
        )
        .await
        .unwrap();
        let (ctx, _) = ndn_cert::read_stored_context(dir, &n("/home/bob"))
            .unwrap()
            .unwrap();
        (FilePib::open(dir, None).unwrap(), ctx)
    }

    /// Review L2: a set the pass makes anew is at least at the version the
    /// context names for the key, though the clock that named it was ahead
    /// of today's: a node keeps the named set or a newer one, so an older
    /// one would never complete what it keeps.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_repaired_set_is_not_older_than_the_one_the_context_names() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, ctx) = made(dir.path()).await;
        let (ns, key) = (n("/home/bob"), listed(&ctx).unwrap());
        let named = now_ms() + 3_600_000;
        let ctx = ctx.with_key_role(
            KeyRole::GRANT_SET,
            set_prefix(&ns, &key).append_version(named),
        );
        let set = set_path(dir.path(), &ns, &key);
        std::fs::remove_file(&set).unwrap();
        assert_eq!(grant_missing(&pib, &ctx, &key).await.unwrap(), 1);
        assert_eq!(SetState::read(&set).unwrap().version, named);
    }

    /// Review L3: a pass sealed a grant to a delivery key it read before it
    /// held the lock, and the device paired again meanwhile: its fresh entry
    /// stays, the older key is not listed and its grant not kept. A fresh
    /// key the pass found missing still replaces the older one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pass_never_replaces_a_fresh_entry_with_an_older_delivery_key() {
        let dir = tempfile::tempdir().unwrap();
        let (_, ctx) = made(dir.path()).await;
        let (ns, key) = (n("/home/bob"), listed(&ctx).unwrap());
        let phone_key = n("/home/bob/member/phone/KEY/k");
        let phone: Arc<dyn Signer> = Arc::new(ndn_security::Ed25519Signer::from_seed(
            &[2; 32],
            phone_key.clone(),
        ));
        let (old, new) = (
            n("/home/bob/member/phone/32=enc/aa"),
            n("/home/bob/member/phone/32=enc/bb"),
        );
        let keep = async |delivery: &Name| {
            let spki = ndn_security::wrap_x25519(&[9; 32]);
            let wire = sign_packet(&phone, DataBuilder::new(delivery.clone(), &spki))
                .await
                .unwrap();
            keep_delivery(dir.path(), &phone_key, &wire).unwrap();
        };
        let list = async |r: u8, to: &Name, missing_only: bool| {
            let grant = vec![sealed(r, &to.to_string())];
            list_grants(dir.path(), &ns, &key, grant, &phone, now_ms(), missing_only)
                .await
                .unwrap()
        };
        let kept = || {
            let outbox = packets::ns_dir(dir.path(), OUTBOX, &ns);
            packets::read_packets(&outbox).unwrap().len()
        };
        let phones = || -> Vec<Name> {
            let listed = granted(dir.path(), &ns, &key).unwrap().into_iter();
            let mut to: Vec<Name> = listed.map(|l| l.recipient).collect();
            to.retain(|l| l.has_prefix(&n("/home/bob/member/phone")));
            to
        };
        keep(&new).await;
        assert_eq!(list(1, &new, false).await, 1);
        let before = kept();
        assert_eq!(list(2, &old, true).await, 0);
        assert_eq!(list(3, &new, true).await, 0, "listed already");
        assert_eq!(phones(), std::slice::from_ref(&new));
        assert_eq!(kept(), before, "nothing of what was left out is kept");

        assert_eq!(list(4, &old, false).await, 1);
        assert_eq!(list(5, &new, true).await, 1);
        assert_eq!(phones(), [new]);
    }

    /// With no current version stored, a pass grants nothing and says so: the
    /// versions kept beside it may all predate a revocation.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pass_grants_nothing_when_no_current_version_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, ctx) = made(dir.path()).await;
        let (ns, key) = (n("/home/bob"), listed(&ctx).unwrap());
        std::fs::remove_file(set_path(dir.path(), &ns, &key)).unwrap();
        std::fs::remove_file(ndn_cert::context_file_path(dir.path(), &ns)).unwrap();
        assert!(
            !ndn_cert::read_stored_versions(dir.path(), &ns)
                .unwrap()
                .is_empty()
        );
        let refused = grant_missing(&pib, &ctx, &key).await.unwrap_err();
        let why = &refused.refusal.reason;
        assert!(why.contains("no current trust context"), "{why}");
        assert!(granted(dir.path(), &ns, &key).unwrap().is_empty());
    }

    /// Review M6: a pass lists nothing of a key no stored version names (a
    /// root operation keeps the new key before it signs), to a device or to
    /// escrow, and of a listed key nothing to an escrow key the stored
    /// version does not list.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pass_lists_no_unnamed_key_and_no_unlisted_escrow_key() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, ctx) = made(dir.path()).await;
        let (ns, key) = (n("/home/bob"), listed(&ctx).unwrap());
        let device = device_signer(&pib, &ns).unwrap();
        let desk = (*directory(dir.path()).unwrap()[0].1.name).clone();
        let escrow = ndn_security::escrow_key_name(&ns, &[5; 32]).unwrap();
        let (unnamed, _) = new_key(&pib, &ns).unwrap();
        for (key, to) in [(&unnamed, &desk), (&unnamed, &escrow), (&key, &escrow)] {
            let grant = Sealed {
                recipient: to.clone(),
                ..sealed(1, "/unused")
            };
            let before = granted(dir.path(), &ns, key).unwrap();
            let made = list_grants(dir.path(), &ns, key, vec![grant], &device, now_ms(), true);
            assert_eq!(made.await.unwrap(), 0, "{key} to {to}");
            assert_eq!(granted(dir.path(), &ns, key).unwrap(), before);
        }
    }

    /// Grants listed at once are all in the set: each change waits for the
    /// file lock, so none writes over another's entry.
    #[tokio::test(flavor = "multi_thread")]
    async fn grants_listed_at_once_are_all_kept() {
        let dir = tempfile::tempdir().unwrap();
        let ns = n("/home/bob");
        let key = n("/home/bob/32=enc/KEY/0011223344556677");
        let device: Arc<dyn Signer> = Arc::new(ndn_security::Ed25519Signer::from_seed(
            &[1; 32],
            n("/home/bob/admin/desk/KEY/device"),
        ));
        let all = (0..16u8).map(|r| {
            let grant = sealed(r, &format!("/home/bob/member/d{r}/32=enc/aa"));
            list_grants(dir.path(), &ns, &key, vec![grant], &device, now_ms(), false)
        });
        for listed in futures::future::join_all(all).await {
            assert_eq!(listed.unwrap(), 1);
        }
        assert_eq!(granted(dir.path(), &ns, &key).unwrap().len(), 16);
    }
}
