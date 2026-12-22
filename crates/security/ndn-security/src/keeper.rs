//! Key custody: a [`SecretKeeper`] keeps the 32-octet secret that seals a
//! PIB key or secret, and the record beside it says so (SHAPES-R8 §3).
//!
//! The keeper only keeps secrets; sealing stays here. A key kept by a keeper
//! has no plaintext on disk:
//!
//! ```text
//! keys/<hash>/
//!   name.uri
//!   custody.toml      # the record; written last, by rename (the commit point)
//!   private.sealed    # the PKCS#8, sealed by the keeper's secret
//!   certs/ …
//! secrets/<hash>/
//!   name.uri
//!   custody.toml
//!   secret.sealed
//! ```
//!
//! The record names the keeper's kind and entry and the public key the
//! opened key must carry:
//!
//! ```toml
//! kind = "os-keyring"
//! service = "ndn device key"
//! account = "/alice/laptop/KEY/7f… @ /home/alice/.local/share/ndn-agent/pib"
//! public_key = "<base64>"
//! ```
//!
//! An entry is bound to the PIB's canonical path: a PIB moved or copied
//! elsewhere finds no entry ([`KeeperError::Missing`]) and its keys are
//! refused, never guessed.
//!
//! The PIB's policy for **new** keys and secrets is data too:
//! `<pib>/custody.toml` `new_keys = "os-keyring" | "file"` ([`KeyStore`]),
//! written by an operator's choice (`FilePib::set_new_keys`).
//!
//! Sealing: ChaCha20-Poly1305 under the keeper's secret (a fresh random
//! 32-octet key per key or secret, so no key derivation), the nonce random,
//! the associated data the sealed item's NDN name — a sealed file moved to
//! another key's directory does not open.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
#[cfg(any(test, feature = "memory-keeper"))]
use std::sync::Mutex;

use zeroize::Zeroizing;

/// The keychain service of PIB signing keys.
pub const KEY_SERVICE: &str = "ndn device key";
/// The keychain service of PIB secrets (`FilePib::store_secret`).
pub const SECRET_SERVICE: &str = "ndn device secret";
/// The record file in a key's or secret's directory, and the PIB's policy
/// file at its root.
pub const CUSTODY_FILE: &str = "custody.toml";

/// Keeps 32-octet secrets by entry: the OS keychain (`ndn-keychain`), a
/// phone's keystore, or `MemoryKeeper` in tests (feature `memory-keeper`).
pub trait SecretKeeper: Send + Sync {
    /// The kind recorded in `custody.toml` for what this keeper keeps
    /// (`"os-keyring"`).
    fn kind(&self) -> &'static str;
    /// Reachable and unlocked now.
    fn probe(&self) -> Result<(), KeeperError>;
    /// Keep `secret` at `at`, replacing what was there.
    fn put(&self, at: &KeeperEntry, secret: &Zeroizing<[u8; 32]>) -> Result<(), KeeperError>;
    /// The secret kept at `at`.
    fn get(&self, at: &KeeperEntry) -> Result<Zeroizing<[u8; 32]>, KeeperError>;
    /// Forget the secret at `at`; an absent entry is `Ok`.
    fn delete(&self, at: &KeeperEntry) -> Result<(), KeeperError>;
}

/// Where a keeper keeps one secret.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct KeeperEntry {
    pub service: String,
    pub account: String,
}

impl fmt::Display for KeeperEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}/{:?}", self.service, self.account)
    }
}

/// Why a keeper did not do what was asked.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeeperError {
    /// No keychain service in this session.
    #[error("no OS keychain is reachable ({reason})")]
    Unreachable { reason: String },
    /// Reachable and locked: the user can unlock it.
    #[error("the OS keychain is locked ({reason})")]
    Locked { reason: String },
    /// The user or the keychain's access list refused this program.
    #[error("the OS keychain refused access ({reason})")]
    Denied { reason: String },
    /// No such entry: the keychain was reset, or the PIB was moved or
    /// copied from elsewhere.
    #[error("the OS keychain holds no entry {at}")]
    Missing { at: KeeperEntry },
    /// An entry is there but holds nothing this PIB wrote (not a 32-octet
    /// secret in the expected form), or the keychain matched more than one
    /// entry: refused, never read as another secret.
    #[error(
        "the OS keychain entry {at} is not one this PIB wrote ({reason}): remove or repair \
         that entry in the keychain, or enroll this device again"
    )]
    Malformed { at: KeeperEntry, reason: String },
}

/// Where a PIB keeps its new keys and secrets (`<pib>/custody.toml`
/// `new_keys`), and where one key or secret is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyStore {
    /// Sealed by the process's [`SecretKeeper`] (the OS keychain).
    OsKeyring,
    /// Plaintext PKCS#8 / octets in the PIB (`0600`): readable by every
    /// program of the user.
    File,
}

impl KeyStore {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OsKeyring => "os-keyring",
            Self::File => "file",
        }
    }
}

impl fmt::Display for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyStore {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "os-keyring" => Ok(Self::OsKeyring),
            "file" => Ok(Self::File),
            other => Err(format!("unknown key store {other:?} (os-keyring, file)")),
        }
    }
}

/// Why a key or secret was not opened or made, from the custody record and
/// the keeper — never by trying another place. `ndn_cert::report` maps each
/// to its refusal code.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyStoreRefusal {
    /// A record and a plaintext file both: an interrupted move. `secret`:
    /// a secret (finished by `key protect --all`), not a key.
    #[error("{}", inconsistent_text(key, *secret))]
    Inconsistent { key: String, secret: bool },
    /// A record, and no keeper in this process.
    #[error(
        "{key} is kept in the OS keychain, which this program cannot reach: open this PIB with \
         a program that can (ndn-fwd built with OS keychain support)"
    )]
    NotBuilt { key: String },
    /// The PIB records `os-keyring` for new keys, and no keeper in this
    /// process.
    #[error(
        "the PIB {pib} keeps its keys in the OS keychain, which this program cannot reach: open \
         it with a program that can (ndn-fwd built with OS keychain support), or record \
         `ndn-fwd key store file --pib {pib}` for new keys"
    )]
    PibNotBuilt { pib: String },
    /// A record of a kind this process's keeper does not keep.
    #[error(
        "{key} is kept by a key store of kind {kind:?}, which this build does not know: open \
         this PIB with the build that made it"
    )]
    Unknown { key: String, kind: String },
    /// The keeper refused for the key or secret `key`.
    #[error("{}", keeper_text(key, error))]
    Keeper { key: String, error: KeeperError },
    /// The keeper refused what the whole PIB `pib` needs (its policy for
    /// new keys, `protect --all`).
    #[error("{}", keeper_text(&format!("the PIB {pib}"), error))]
    PibKeeper { pib: String, error: KeeperError },
    /// No recorded policy for new keys and no reachable keychain.
    #[error(
        "the PIB {pib} records no store for new keys and no OS keychain is reachable \
         ({reason}): record one with `ndn-fwd key store file --pib {pib}` (or `--key-store \
         file` on init/recover) — keys readable by every program of this user — or start a \
         keychain"
    )]
    NoDefault { pib: String, reason: String },
    /// The opened key is not the one the record names.
    #[error(
        "{key} opened through the keychain is not the key its record names: the sealed file \
         or the keychain entry was replaced; enroll this device again"
    )]
    WrongKey { key: String },
}

/// Where new keys of the PIB `pib` go when it records no store: the OS
/// keychain when `keeper` reaches one; else refused `NoDefault` (no keeper,
/// or none reachable), or the keeper's own refusal (locked, denied).
pub fn default_store(
    pib: &str,
    keeper: Option<&dyn SecretKeeper>,
) -> Result<KeyStore, KeyStoreRefusal> {
    let no_default = |reason: String| KeyStoreRefusal::NoDefault {
        pib: pib.to_owned(),
        reason,
    };
    let Some(keeper) = keeper else {
        return Err(no_default("this build has no OS keychain support".into()));
    };
    match keeper.probe() {
        Ok(()) => Ok(KeyStore::OsKeyring),
        Err(KeeperError::Unreachable { reason }) => Err(no_default(reason)),
        Err(error) => Err(KeyStoreRefusal::PibKeeper {
            pib: pib.to_owned(),
            error,
        }),
    }
}

/// The words of [`KeyStoreRefusal::Inconsistent`], naming the verb that
/// finishes the move.
pub fn inconsistent_text(key: &str, secret: bool) -> String {
    let verb = if secret {
        "key protect --all".to_owned()
    } else {
        format!("key protect {key}")
    };
    format!(
        "{key} was being moved into the keychain and the move did not finish: run `{verb}` to \
         finish it"
    )
}

/// The words of a keeper refusal for `subject` (a key or secret, or "the
/// PIB …"), with what to do (SHAPES-R8 §3.4). On Android the keeper is the
/// Android Keystore and the ways out are the phone's (SHAPES-R56 §6.4).
pub fn keeper_text(subject: &str, error: &KeeperError) -> String {
    if cfg!(target_os = "android") {
        return android_keeper_text(subject, error);
    }
    match error {
        KeeperError::Locked { reason } => format!(
            "{subject} needs the OS keychain, which is locked ({reason}): unlock it (log in to \
             the desktop session, or unlock the login keyring), then start again"
        ),
        KeeperError::Unreachable { reason } => format!(
            "no OS keychain is reachable ({reason}) for {subject}; on Linux start a Secret \
             Service (gnome-keyring, KeePassXC) on the session D-Bus. A device that runs without \
             a login session keeps its keys in files (`ndn-fwd key store file --pib <dir>`)"
        ),
        KeeperError::Denied { reason } => format!(
            "the keychain refused this program access to {subject} ({reason}): allow this \
             program in the keychain's access list"
        ),
        KeeperError::Missing { at } => format!(
            "the keychain holds no entry {}/{} for {subject}: the keychain was reset, or this \
             PIB was moved or copied from another user or machine. It cannot be opened; enroll \
             this device again (and revoke the old key from an admin device)",
            at.service, at.account
        ),
        KeeperError::Malformed { at, reason } => format!(
            "the keychain entry {}/{} for {subject} is not one this PIB wrote ({reason}): \
             remove or repair that entry in the keychain, or enroll this device again",
            at.service, at.account
        ),
    }
}

/// [`keeper_text`] on Android. `Malformed`'s `reason` names the sealed file
/// (the Android keeper's contract), so the words need not.
fn android_keeper_text(subject: &str, error: &KeeperError) -> String {
    match error {
        KeeperError::Unreachable { reason } => format!(
            "the Android Keystore is not reachable ({reason}) for {subject}: restart the phone \
             and try again; if it stays, this phone cannot open your identity: recover with your \
             recovery kit, or pair this phone again from another of your devices"
        ),
        KeeperError::Locked { reason } => format!(
            "{subject} needs the Android Keystore, which is locked ({reason}): unlock the phone, \
             then try again"
        ),
        KeeperError::Denied { reason } => format!(
            "the Android Keystore refused this app {subject} ({reason}): this is a fault in the \
             app or the phone; clear the app's storage and pair this phone again"
        ),
        KeeperError::Missing { .. } => format!(
            "the key that sealed {subject} is gone from this phone's Keystore (the Keystore was \
             reset, or the app's files came from a backup or another phone): this phone cannot \
             open your identity; pair it again, or recover with your recovery kit, and remove \
             the old copy of this phone from another of your devices"
        ),
        KeeperError::Malformed { reason, .. } => format!(
            "the sealed copy of {subject} is damaged or belongs to another entry ({reason}): \
             pair this phone again, or recover with your recovery kit"
        ),
    }
}

// ── custody.toml ───────────────────────────────────────────────────────────

/// A key's or secret's custody record (`custody.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyRecord {
    pub kind: String,
    pub entry: KeeperEntry,
    /// Base64 (standard) of the public key the opened key carries; empty
    /// for a secret.
    pub public_key: String,
}

impl CustodyRecord {
    pub fn encode(&self) -> String {
        let mut out = format!(
            "kind = {}\nservice = {}\naccount = {}\n",
            quote(&self.kind),
            quote(&self.entry.service),
            quote(&self.entry.account)
        );
        if !self.public_key.is_empty() {
            out.push_str(&format!("public_key = {}\n", quote(&self.public_key)));
        }
        out
    }

    pub fn decode(text: &str) -> Result<Self, String> {
        let fields = parse_flat(text)?;
        let get = |k: &str| fields.get(k).cloned();
        let need = |k: &str| get(k).ok_or_else(|| format!("no {k}"));
        Ok(Self {
            kind: need("kind")?,
            entry: KeeperEntry {
                service: need("service")?,
                account: need("account")?,
            },
            public_key: get("public_key").unwrap_or_default(),
        })
    }
}

/// `<pib>/custody.toml`: `new_keys = "<store>"`.
pub(crate) fn encode_policy(store: KeyStore) -> String {
    format!(
        "# Where this PIB keeps new keys and secrets; changed only by an operator.\n\
         new_keys = {}\n",
        quote(store.as_str())
    )
}

pub(crate) fn decode_policy(text: &str) -> Result<Option<KeyStore>, String> {
    parse_flat(text)?
        .get("new_keys")
        .map(|s| s.parse())
        .transpose()
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `key = "string"` lines of a flat TOML document (comments and blank
/// lines skipped); anything else is refused.
fn parse_flat(text: &str) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {}: not `key = \"value\"`", i + 1))?;
        let value = unquote(value.trim()).ok_or_else(|| format!("line {}: bad string", i + 1))?;
        if out.insert(key.trim().to_owned(), value).is_some() {
            return Err(format!("line {}: {} given twice", i + 1, key.trim()));
        }
    }
    Ok(out)
}

fn unquote(s: &str) -> Option<String> {
    let body = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                _ => return None,
            },
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

// ── sealing ────────────────────────────────────────────────────────────────

const SEALED_MAGIC: &[u8; 8] = b"NDNSEAL1";

/// `plain` sealed under `key`, bound to `name` (the item's NDN URI).
pub(crate) fn seal(key: &[u8; 32], name: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| "system RNG unavailable".to_owned())?;
    let mut body = Zeroizing::new(plain.to_vec());
    let tag = ndn_crypto_core::seal_in_place(key, &nonce, name.as_bytes(), &mut body)
        .ok_or_else(|| "seal failed".to_owned())?;
    let mut out = Vec::with_capacity(8 + 12 + 16 + body.len());
    out.extend_from_slice(SEALED_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&body);
    Ok(out)
}

/// The plaintext of a [`seal`]ed file, `None` when `key` or `name` does not
/// open it (or it is not a sealed file).
pub(crate) fn open(key: &[u8; 32], name: &str, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let rest = sealed.strip_prefix(SEALED_MAGIC.as_slice())?;
    if rest.len() < 28 {
        return None;
    }
    let nonce: [u8; 12] = rest[..12].try_into().ok()?;
    let tag: [u8; 16] = rest[12..28].try_into().ok()?;
    let mut body = Zeroizing::new(rest[28..].to_vec());
    ndn_crypto_core::open_in_place(key, &nonce, name.as_bytes(), &mut body, &tag).then_some(body)
}

/// A fresh random sealing secret.
pub(crate) fn new_secret() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut s = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut s[..]).map_err(|_| "system RNG unavailable".to_owned())?;
    Ok(s)
}

// ── MemoryKeeper ───────────────────────────────────────────────────────────

/// An in-process [`SecretKeeper`] for tests: a map that can be locked, made
/// unreachable, made to deny, and emptied. Kind `"os-keyring"` (it stands in
/// for the OS keychain). Not a backend: it forgets everything at exit.
#[cfg(any(test, feature = "memory-keeper"))]
#[derive(Default)]
pub struct MemoryKeeper {
    entries: Mutex<HashMap<KeeperEntry, Zeroizing<[u8; 32]>>>,
    refusal: Mutex<Option<KeeperError>>,
}

#[cfg(any(test, feature = "memory-keeper"))]
impl MemoryKeeper {
    pub fn new() -> Self {
        Self::default()
    }

    fn refuse_with(&self, e: Option<KeeperError>) {
        *self.refusal.lock().unwrap() = e;
    }

    /// Every call refuses [`KeeperError::Locked`] until [`unlock`](Self::unlock).
    pub fn lock(&self) {
        self.refuse_with(Some(KeeperError::Locked {
            reason: "the test keeper is locked".into(),
        }));
    }

    /// Every call refuses [`KeeperError::Unreachable`] until [`unlock`](Self::unlock).
    pub fn make_unreachable(&self) {
        self.refuse_with(Some(KeeperError::Unreachable {
            reason: "the test keeper is unreachable".into(),
        }));
    }

    /// Every call refuses [`KeeperError::Denied`] until [`unlock`](Self::unlock).
    pub fn deny(&self) {
        self.refuse_with(Some(KeeperError::Denied {
            reason: "the test keeper denies this program".into(),
        }));
    }

    /// Serve again.
    pub fn unlock(&self) {
        self.refuse_with(None);
    }

    /// Forget every entry (a reset keychain).
    pub fn empty(&self) {
        self.entries.lock().unwrap().clear();
    }

    /// How many entries are kept.
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn check(&self) -> Result<(), KeeperError> {
        match &*self.refusal.lock().unwrap() {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }
}

#[cfg(any(test, feature = "memory-keeper"))]
impl SecretKeeper for MemoryKeeper {
    fn kind(&self) -> &'static str {
        "os-keyring"
    }

    fn probe(&self) -> Result<(), KeeperError> {
        self.check()
    }

    fn put(&self, at: &KeeperEntry, secret: &Zeroizing<[u8; 32]>) -> Result<(), KeeperError> {
        self.check()?;
        self.entries
            .lock()
            .unwrap()
            .insert(at.clone(), secret.clone());
        Ok(())
    }

    fn get(&self, at: &KeeperEntry) -> Result<Zeroizing<[u8; 32]>, KeeperError> {
        self.check()?;
        self.entries
            .lock()
            .unwrap()
            .get(at)
            .cloned()
            .ok_or_else(|| KeeperError::Missing { at: at.clone() })
    }

    fn delete(&self, at: &KeeperEntry) -> Result<(), KeeperError> {
        self.check()?;
        self.entries.lock().unwrap().remove(at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_round_trips_any_account_text() {
        let r = CustodyRecord {
            kind: "os-keyring".into(),
            entry: KeeperEntry {
                service: KEY_SERVICE.into(),
                account: "/a/\"b\"\\c\n @ /tmp/x y".into(),
            },
            public_key: "AAAA".into(),
        };
        assert_eq!(CustodyRecord::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            decode_policy(&encode_policy(KeyStore::OsKeyring)).unwrap(),
            Some(KeyStore::OsKeyring)
        );
    }

    #[test]
    fn a_sealed_item_opens_only_under_its_key_and_name() {
        let key = [1u8; 32];
        let sealed = seal(&key, "/a", b"secret").unwrap();
        assert_eq!(open(&key, "/a", &sealed).unwrap().as_slice(), b"secret");
        assert!(open(&[2u8; 32], "/a", &sealed).is_none());
        assert!(open(&key, "/b", &sealed).is_none());
    }

    /// On Android every keeper refusal names the Android Keystore and the
    /// phone's ways out, never the desktop's keyring (SHAPES-R56 §6.4).
    #[test]
    fn android_keeper_words_name_the_keystore() {
        let at = KeeperEntry {
            service: KEY_SERVICE.into(),
            account: "/a/KEY/1 @ /files/person/pib".into(),
        };
        let reason = || "why".to_owned();
        let cases = [
            (
                KeeperError::Unreachable { reason: reason() },
                "the Android Keystore is not reachable (why) for the key: restart the phone and \
                 try again; if it stays, this phone cannot open your identity: recover with your \
                 recovery kit, or pair this phone again from another of your devices",
            ),
            (
                KeeperError::Locked { reason: reason() },
                "the key needs the Android Keystore, which is locked (why): unlock the phone, \
                 then try again",
            ),
            (
                KeeperError::Denied { reason: reason() },
                "the Android Keystore refused this app the key (why): this is a fault in the app \
                 or the phone; clear the app's storage and pair this phone again",
            ),
            (
                KeeperError::Missing { at: at.clone() },
                "the key that sealed the key is gone from this phone's Keystore (the Keystore was \
                 reset, or the app's files came from a backup or another phone): this phone cannot \
                 open your identity; pair it again, or recover with your recovery kit, and remove \
                 the old copy of this phone from another of your devices",
            ),
            (
                KeeperError::Malformed {
                    at,
                    reason: "/files/person-keeper/ab.ndnk: bad tag".into(),
                },
                "the sealed copy of the key is damaged or belongs to another entry \
                 (/files/person-keeper/ab.ndnk: bad tag): pair this phone again, or recover with \
                 your recovery kit",
            ),
        ];
        for (error, words) in cases {
            assert_eq!(android_keeper_text("the key", &error), words);
        }
    }
}
