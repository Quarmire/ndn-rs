//! Taking part in personal NDN namespaces, as a library any forwarder or
//! app links: the same rules wherever they run.
//!
//! A device in a namespace `/<ns>` holds the namespace's trust context
//! (signed by its root, versioned), a device key `/<ns>/<role>/<device>/KEY/<id>`
//! certified by the namespace's CA, and follows the namespace as it changes.
//! This crate composes the protocol steps of `ndn-cert` and `ndn-identity`
//! into what such a device does:
//!
//! - [`keep`]: keep a version adopted into the keyring — the namespace's CA
//!   on this device follows its revocations, it is stored, published and
//!   handed to the namespace's sync group; take a version made on this
//!   device (`apply_update`); adopt a namespace from its anchor link; and
//!   undo all of it for good (`forget`).
//! - [`refresh`]: check held contexts for newer versions (continuity rule,
//!   the "behind" rule against versions verified over sync), periodically.
//! - [`enroll`]: enroll with an invite, or ask for an admin's approval
//!   (durable request, verification code), and install the certificate.
//! - [`approval_wait`]: wait for an admin's decision on a request, with a
//!   held status Interest at the CA, and finish the enrollment.
//! - [`approver`]: as an admin device, list and decide pending requests.
//! - [`ca_host`]: run the namespace's CA on the device that holds it, on
//!   any engine (prepare, start, stop).
//! - [`renewal`]: renew the device's certificates before they expire.
//! - [`older`]: the person's earlier encryption keys for a device paired later.
//! - [`enc_device`]: the person encryption key on a device — keep and serve
//!   each namespace's encryption packets, and open this device's grant of
//!   the current key.
//! - [`publish`]: serve held trust contexts by name (RDR) and the device's
//!   own certificates.
//! - [`sync`]: the namespaces' trust-context sync groups, which push each
//!   new version.
//! - [`sync_group`]: each held namespace's data-layer sync group
//!   (`<ns>/32=sync`), run with the multicast strategy from the moment the
//!   namespace is held ([`Participant::new`] sets it up).
//! - [`admin`]: the root device's side — hand a version made offline to the
//!   running device (retry / undo rule), and the anti-fork check before a
//!   recovery.
//! - [`root`]: root-device operations — make a namespace, revoke, recovery
//!   kits, recover, move the root key, update the schema — with the host's
//!   secret entry and running device behind traits, typed outcomes and
//!   coded refusals.
//! - [`pair`]: the pairing code — ndn-pair-code's short code naming the
//!   namespace's CA `/<ns>/CA`, its derivations (hint token, enrolment
//!   token) and the CA's signed records ([`pair::wire`]).
//!
//! # What a host provides
//!
//! A host — a forwarder daemon, an app embedding an engine — builds one
//! [`Participant`] from:
//!
//! - an [`ndn_engine::ForwarderEngine`] with routes toward the namespaces
//!   (every exchange goes out through it on an in-process face);
//! - the [`ndn_security::Keyring`] the engine's validator dispatches on
//!   (the trust contexts held);
//! - a [`ContextStore`]: where held context versions are kept
//!   ([`PibContextStore`] keeps them beside a PIB);
//! - optionally a running [`publish::PublishedContexts`] and
//!   [`publish::OwnCertificates`] (serving by name), a [`sync::ContextSync`],
//!   and the [`ndn_cert::CaState`] of each namespace CA the device runs;
//! - its [`HostWords`] for its own log lines: how the person at the device
//!   does what a log line asks of them, in the host's own terms — its
//!   commands or app actions, its configuration, where it keeps keys.
//!   [`HostWords::default`] is neutral.
//!
//! and passes a [`KeyVault`] — where device keys and certificates are kept,
//! and how the running device switches to a new key — to each operation
//! that touches keys. Every operation answers with the plain report types of
//! [`ndn_cert::report`] or a [`TrustRefusal`]: a stable code with its
//! parameters (catalogued in [`ndn_cert::report::code`] and
//! `ndn-rs/docs/specs/mgmt-trust.md`) and a neutral sentence, and prose
//! inside an outcome is a [`Detail`] the same way. Nothing the library
//! answers names a host's commands, configuration or storage: a client
//! words its own message from the code — [`HostWords::render`] and
//! [`HostWords::render_detail`] rebuild the library's sentences with the
//! client's phrases.
//!
//! The host keeps its process lifecycle: it spawns the periodic tasks
//! ([`refresh::spawn_periodic`], [`renewal::spawn_periodic`],
//! [`approval_wait::spawn_status_watch`]) with a cancellation token, on a
//! `TaskTracker` it closes and waits on after the cancel.

pub mod admin;
pub mod another_line;
pub mod approval_wait;
pub mod approver;
pub mod ca_host;
#[cfg(test)]
mod certified_again_tests;
pub mod cut_manifests;
pub mod devices;
pub mod enc_device;
pub mod enroll;
mod events;
pub mod host;
pub mod keep;
mod lines;
pub mod membership;
pub mod older;
pub mod pair;
pub mod publish;
pub mod refresh;
pub mod renewal;
pub mod root;
mod stood_list;
pub mod suspect_store;
pub mod sync;
pub mod sync_group;
#[cfg(test)]
mod task_tests;
mod turns;
mod words;

use std::sync::Arc;

use ndn_cert::CaState;
use ndn_engine::ForwarderEngine;
use ndn_security::{Keyring, SignedTrustContext};

pub use host::{Activation, ContextStore, KeyVault, PibContextStore, StoredContext};
pub use ndn_cert::report::{
    AdoptedContextInfo, ContextRefreshInfo, Detail, EnrollOutcome, EnrollRequest, EnrolledInfo,
    MembershipChange, MembershipEvent, MembershipInfo, MembershipRelation, PendingEnrollInfo,
    RefreshState, RenewalInfo, RenewalState, TrustEvent, TrustRefusal, code, detail_code,
};
pub use suspect_store::PibSuspectStore;
pub use words::HostWords;

/// What a [`Participant`] is built from: see the [crate docs](crate).
pub struct ParticipantParts {
    pub engine: ForwarderEngine,
    /// The keyring the engine's validator dispatches against.
    pub keyring: Arc<Keyring>,
    pub store: Arc<dyn ContextStore>,
    /// Publishes every version kept; `None`: nothing is published.
    pub publisher: Option<publish::PublishedContexts>,
    /// Serves the device's certificates; an enrolled or renewed one is
    /// added to it.
    pub own_certs: Option<Arc<publish::OwnCertificates>>,
    /// The namespaces' sync groups: every version kept is handed to them.
    pub sync: Option<sync::ContextSync>,
    /// The namespace CAs this device runs (one per namespace whose root it
    /// holds and serves a CA of): each follows every version of its
    /// namespace's trust context this device keeps.
    pub cas: Vec<Arc<CaState>>,
    /// How the person at the device does what the host's log lines ask of
    /// them, in the host's terms (only logs quote them: refusals and
    /// details are neutral, worded by each client).
    pub words: HostWords,
}

/// A device taking part in personal namespaces: the engine and keyring it
/// works through, what it keeps and serves, and the locks that order its
/// trust changes.
pub struct Participant {
    engine: ForwarderEngine,
    keyring: Arc<Keyring>,
    store: Arc<dyn ContextStore>,
    publisher: Option<publish::PublishedContexts>,
    own_certs: Option<Arc<publish::OwnCertificates>>,
    sync: Option<sync::ContextSync>,
    cas: Vec<Arc<CaState>>,
    words: HostWords,
    /// The namespaces whose data-layer sync group is carried
    /// ([`sync_group`]).
    pub(crate) carried: sync_group::Carried,
    /// One enrollment at a time per namespace: enrolling in one namespace
    /// (or an approval in it landing) never waits on, nor changes, another.
    enroll_locks: parking_lot::Mutex<std::collections::HashMap<ndn_packet::Name, EnrollLock>>,
    /// Held while an installed identity is recorded as the vault's default
    /// and handed to the host, so of two installs in different namespaces
    /// only the first of a device without an identity becomes its node
    /// identity.
    pub(crate) installing: parking_lot::Mutex<()>,
    /// Trust changes, as they happen ([`events`](Self::events)).
    events: tokio::sync::broadcast::Sender<TrustEvent>,
    /// What the device last saw of each namespace it holds, to tell an
    /// adoption, a revocation of its certificate and a root change apart.
    pub(crate) seen:
        parking_lot::Mutex<std::collections::HashMap<ndn_packet::Name, membership::Seen>>,
    /// Held while a context is stored and published, so of two concurrent
    /// adoptions of one namespace the store and the publisher end up with
    /// the version the keyring holds, never an older one.
    pub(crate) keeping: std::sync::Mutex<()>,
    /// One context change made on this device at a time
    /// ([`keep::apply_update`]), so none works from a version another is
    /// replacing. A refresh takes no lock: it adopts only if the version it
    /// fetched against is still held.
    pub(crate) context_change: tokio::sync::Mutex<()>,
    /// What is asked for goes before the looks for newer versions this device
    /// makes by itself.
    pub(crate) turns: turns::Turns,
    /// Asked and told by the keyring's adoptions, which hold it weakly.
    pub(crate) lines: Arc<lines::Lines>,
    /// One certificate renewal at a time.
    pub(crate) renewing: tokio::sync::Mutex<()>,
    /// Per key, the last renewal of it that failed: of which certificate,
    /// and the detail code ([`events::renewal_failed`]).
    pub(crate) renewal_failures:
        parking_lot::Mutex<std::collections::HashMap<ndn_packet::Name, RenewalFailed>>,
    /// Woken whenever the device's certificates change (an enrollment, a
    /// renewal), so the renewal timer reads them again.
    pub(crate) certificates_changed: tokio::sync::Notify,
    /// Woken when the device records a new request for an admin's
    /// approval, so the status watch waits on it at once.
    pub(crate) requests_changed: tokio::sync::Notify,
    /// The person, escrow and delivery keys, once the host hands them over
    /// ([`Participant::hold_enc_keys`]).
    pub(crate) enc: Arc<enc_device::EncHeld>,
}

impl Participant {
    /// The participant `parts` make. Every namespace the keyring holds, now
    /// and once adopted, gets its sync group run on the engine
    /// ([`sync_group`]). What a [`keep::forget`] interrupted after its
    /// commit point left in the store is forgotten now
    /// ([`ContextStore::unfinished_forgets`]), and an offline mark of a
    /// namespace not stored (guarding nothing) is removed.
    pub fn new(parts: ParticipantParts) -> Self {
        let ParticipantParts {
            engine,
            keyring,
            store,
            publisher,
            own_certs,
            sync,
            cas,
            words,
        } = parts;
        keep::finish_forgets(store.as_ref());
        keep::settle_marks(store.as_ref());
        let carried = sync_group::carry_held(&engine, &keyring);
        let events = tokio::sync::broadcast::channel(EVENTS_CAP).0;
        let lines = Arc::new(lines::Lines::new(
            engine.clone(),
            publisher.as_ref().map(|publisher| publisher.face()),
            Arc::clone(&store),
            events.clone(),
        ));
        for ctx in keyring.contexts() {
            let publisher = publisher.as_ref();
            let (ns, list) = (ctx.namespace(), ctx.stood_before());
            stood_list::keep(&engine, &store, publisher, ns, list);
        }
        let watch: std::sync::Weak<lines::Lines> = Arc::downgrade(&lines);
        keyring.set_line_watch(watch);
        Self {
            engine,
            keyring: Arc::clone(&keyring),
            store,
            publisher,
            own_certs,
            sync,
            cas,
            words,
            carried,
            enroll_locks: parking_lot::Mutex::new(std::collections::HashMap::new()),
            installing: parking_lot::Mutex::new(()),
            events,
            seen: parking_lot::Mutex::new(membership::seen_now(&keyring)),
            keeping: std::sync::Mutex::new(()),
            context_change: tokio::sync::Mutex::new(()),
            turns: Default::default(),
            lines,
            renewing: tokio::sync::Mutex::new(()),
            renewal_failures: parking_lot::Mutex::new(std::collections::HashMap::new()),
            certificates_changed: tokio::sync::Notify::new(),
            requests_changed: tokio::sync::Notify::new(),
            enc: Arc::default(),
        }
    }

    pub fn engine(&self) -> &ForwarderEngine {
        &self.engine
    }

    pub fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }

    pub fn store(&self) -> &dyn ContextStore {
        self.store.as_ref()
    }

    pub fn publisher(&self) -> Option<&publish::PublishedContexts> {
        self.publisher.as_ref()
    }

    pub fn own_certs(&self) -> Option<&Arc<publish::OwnCertificates>> {
        self.own_certs.as_ref()
    }

    pub fn sync(&self) -> Option<&sync::ContextSync> {
        self.sync.as_ref()
    }

    /// The CA this device runs for `namespace` (identity `<namespace>/CA`).
    pub fn ca_for(&self, namespace: &ndn_packet::Name) -> Option<&Arc<CaState>> {
        self.cas.iter().find(|ca| ca.is_ca_of(namespace))
    }

    /// Every CA this device runs.
    pub fn cas(&self) -> &[Arc<CaState>] {
        &self.cas
    }

    /// The host's words, for its own log lines.
    pub fn words(&self) -> &HostWords {
        &self.words
    }

    /// A receiver of every [`TrustEvent`] this device makes from now on: a
    /// trust-context version kept, an enrollment finished, a certificate
    /// renewed or not, its membership in a namespace changed — for the
    /// host's change notifications (a forwarder serves them on
    /// `/localhost/nfd/security/notifications`). A receiver that falls more
    /// than a few hundred events behind loses the oldest
    /// (`RecvError::Lagged`); the listing verbs have the state
    /// ([`membership::memberships`] for memberships).
    pub fn events(&self) -> tokio::sync::broadcast::Receiver<TrustEvent> {
        self.events.subscribe()
    }

    /// Tell every [`events`](Self::events) receiver of `event` (none:
    /// dropped).
    pub(crate) fn emit(&self, event: TrustEvent) {
        let _ = self.events.send(event);
    }

    /// The trust context this device holds for `namespace`.
    pub fn held_context(&self, namespace: &ndn_packet::Name) -> Option<Arc<SignedTrustContext>> {
        self.keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == namespace)
    }

    /// The enrollment lock of `namespace`: one enrollment at a time in it.
    pub(crate) fn enroll_lock(&self, namespace: &ndn_packet::Name) -> EnrollLock {
        Arc::clone(
            self.enroll_locks
                .lock()
                .entry(namespace.clone())
                .or_default(),
        )
    }

    /// Tell the host of a membership change ([`TrustEvent::MembershipChanged`]).
    pub(crate) fn publish_membership(&self, event: MembershipEvent) {
        tracing::info!(
            target: "security",
            namespace = %event.namespace,
            relation = %event.relation,
            change = ?event.change,
            "membership changed"
        );
        self.emit(TrustEvent::MembershipChanged(event));
    }

    /// The detail code of the last failed renewal of `key`'s certificate
    /// `certificate`; `None` when none failed since it was issued (a failure
    /// of an older certificate of the key does not count).
    pub fn renewal_failure(
        &self,
        key: &ndn_packet::Name,
        certificate: &ndn_packet::Name,
    ) -> Option<String> {
        self.renewal_failures
            .lock()
            .get(key)
            .filter(|f| &f.certificate == certificate)
            .map(|f| f.code.clone())
    }
}

/// One namespace's enrollment lock ([`Participant::enroll_lock`]).
pub(crate) type EnrollLock = Arc<tokio::sync::Mutex<()>>;

/// That lock, held: this enrollment is the one that runs in its namespace.
pub(crate) type EnrollTurn<'a> = tokio::sync::MutexGuard<'a, ()>;

/// A failed renewal of one key ([`Participant::renewal_failure`]).
pub(crate) struct RenewalFailed {
    /// The certificate the renewal was of.
    pub(crate) certificate: ndn_packet::Name,
    /// Its detail code.
    pub(crate) code: String,
}

/// How many trust events a slow receiver may fall behind.
const EVENTS_CAP: usize = 256;

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `ns` (nanoseconds since the Unix epoch) as ISO 8601 basic, UTC.
pub fn iso(ns: u64) -> String {
    let basic = ndn_security::iso8601::format_iso_basic(ns);
    format!("{}Z", String::from_utf8_lossy(&basic))
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
