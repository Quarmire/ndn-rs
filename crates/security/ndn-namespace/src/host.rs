//! What a host provides: where trust contexts are kept ([`ContextStore`])
//! and where device keys and their certificates are kept ([`KeyVault`]).
//!
//! Both are narrow and synchronous: each method is one local storage step,
//! and every protocol rule — which version wins, when a key is deleted,
//! which certificate is renewed — stays in this crate. A method that fails
//! says why (a fact: what failed, where) in text that ends up in a
//! [`TrustRefusal`](ndn_cert::report::TrustRefusal) parameter or a log line.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::{RequestStore, RootStore};
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, FilePib, KeyUnavailable, SignedTrustContext, Signer};

/// How many device keys a store records per namespace
/// ([`ContextStore::record_device_cert`]): a bound on what the certificates
/// met can make it keep. At the bound, expired certificates make room;
/// still full, a new key is refused, saying why.
pub const MAX_RECORDED_DEVICES: usize = 1024;

/// One stored trust-context version, read back and re-verified, or why it
/// could not be.
pub struct StoredContext {
    /// Where it is kept, for a log line (a file path, a database key).
    pub location: String,
    pub read: Result<(SignedTrustContext, Data), String>,
}

/// Where the trust contexts a device holds are kept, so it holds them again
/// after a restart and serves every version it went through.
///
/// [`PibContextStore`] keeps them beside a PIB (`<pib>/contexts/`) and reads
/// the PIB's root store. A host that persists elsewhere (an app handing each
/// version to its platform storage) implements this itself.
pub trait ContextStore: Send + Sync {
    /// Where the store is, as a fact for a refusal's `location` (a
    /// directory: `/var/lib/ndn/pib`).
    fn location(&self) -> String;

    /// Keep version `ctx` (signed Data `data`, byte for byte) as a version
    /// of its namespace, and as the namespace's newest unless a newer one is
    /// kept: storing versions in any order never moves the newest back.
    /// Returns where it is kept.
    fn persist(&self, ctx: &SignedTrustContext, data: &Data) -> Result<String, String>;

    /// Say, durably, that the history of `namespace` starts anew with its
    /// version `data` ([`ndn_cert::start_history`]), before that is taken. A
    /// store that can't takes no version whose roots the person changed by hand.
    fn start_history(&self, namespace: &Name, data: &Data) -> Result<(), String> {
        let _ = data;
        Err(format!(
            "{} keeps no history of {namespace}",
            self.location()
        ))
    }

    /// Keep `versions`, oldest first, in the place of every version of `namespace`, in one
    /// step that nothing can interrupt halfway ([`ndn_cert::replace_stored_context`]). `Err`:
    /// nothing changed. A text: it stands, and what is left to do for it. A store that can't
    /// replaces none.
    fn replace(&self, namespace: &Name, versions: &[Data]) -> Result<Option<String>, String> {
        let _ = versions;
        Err(format!(
            "{} can't put another line of {namespace} in the place of the one it keeps",
            self.location()
        ))
    }

    /// The newest stored version of every namespace.
    fn stored_contexts(&self) -> Result<Vec<StoredContext>, String>;

    /// Every stored version of `namespace`, oldest first.
    fn stored_versions(&self, namespace: &Name) -> Result<Vec<StoredContext>, String>;

    /// The newest stored version of `namespace` alone, read back and
    /// re-verified, or why it could not be; `None` when none is stored. One
    /// read, for a lookup that runs per packet (a pairing hint answer). By
    /// default the last of [`stored_versions`](Self::stored_versions).
    fn newest_stored(&self, namespace: &Name) -> Result<Option<StoredContext>, String> {
        Ok(self.stored_versions(namespace)?.pop())
    }

    /// Whether this device holds the root key of `ctx`'s namespace (the key
    /// of one of its anchors): it is the namespace's root device, where new
    /// versions are made. Public keys only; the root key stays locked.
    fn holds_root_key(&self, ctx: &SignedTrustContext) -> bool;

    /// Whether this device holds an active (non-revoked) delegated admin key
    /// of `ctx`'s namespace: like the root device, it can author revocation-only
    /// versions and announces them in the trust-context sync group.
    fn holds_delegated_admin_key(&self, _ctx: &SignedTrustContext) -> bool {
        false
    }

    /// Keep the cut manifest packet `wire` (a Data wire, self-certifying:
    /// fetched by its full name) of `namespace`'s revocation cuts, so the
    /// device serves it with the versions it keeps. Storing it again
    /// changes nothing. Returns where it is kept.
    fn persist_cut_manifest(&self, namespace: &Name, wire: &Bytes) -> Result<String, String>;

    /// Every cut manifest packet kept for `namespace` (Data wires).
    fn stored_cut_manifests(&self, namespace: &Name) -> Result<Vec<Bytes>, String>;

    /// A list of what stood before that no version names yet: a recovery was
    /// to carry it on and couldn't read it here
    /// ([`ndn_cert::persist_unfinished_list`]). The device fetches it, for
    /// the next version it makes. None for a store without root operations.
    fn unfinished_list(&self, _namespace: &Name) -> Option<Name> {
        None
    }

    /// Keep the person encryption packet `wire` (a Data wire: a certificate,
    /// grant set or grant under `<ns>/32=enc`, or this device's own
    /// delivery key) of `namespace`, durably, so the device serves it again
    /// after a restart ([`crate::publish::PublishedContexts::publish_enc`]).
    /// Storing it again changes nothing. Returns where it is kept. A store
    /// that keeps none refuses.
    fn persist_enc_packet(&self, namespace: &Name, wire: &Bytes) -> Result<String, String> {
        let _ = (namespace, wire);
        Err("this store keeps no person encryption packets".to_owned())
    }

    /// Every person encryption packet kept for `namespace` (Data wires).
    fn stored_enc_packets(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let _ = namespace;
        Ok(Vec::new())
    }

    /// Keep the person encryption packet named `name` of `namespace` no
    /// longer (one replaced or no longer valid). Forgetting one not kept
    /// changes nothing.
    fn forget_enc_packet(&self, namespace: &Name, name: &Name) -> Result<(), String> {
        let _ = (namespace, name);
        Ok(())
    }

    /// Record the certificate `wire` of an admin or member device of
    /// `namespace` this node vouched for, durably: the devices a root device
    /// recovered here grants the person key to ([`crate::root::enc`]'s
    /// catch-up pass). One certificate per key, the newest valid now (by
    /// NotBefore, then name): a renewal replaces the one recorded. Whether
    /// it was newly recorded; an older, equal or expired one is not. At
    /// [`MAX_RECORDED_DEVICES`] keys, expired certificates go first; still
    /// full, a new key is refused with why. A store that keeps none records
    /// nothing.
    fn record_device_cert(&self, namespace: &Name, wire: &Bytes) -> Result<bool, String> {
        let _ = (namespace, wire);
        Ok(false)
    }

    /// Every device certificate recorded for `namespace` (Data wires).
    fn recorded_device_certs(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let _ = namespace;
        Ok(Vec::new())
    }

    /// Record the device key `key` of `namespace` no longer (a version this
    /// node adopted revokes it). Forgetting one not recorded changes
    /// nothing.
    fn forget_device_key(&self, namespace: &Name, key: &Name) -> Result<(), String> {
        let _ = (namespace, key);
        Ok(())
    }

    /// Keep `paired`, what this device knows of its pairings in `namespace`
    /// ([`crate::older`]), in place of what is kept, durably before this
    /// returns. A store that keeps none refuses.
    fn keep_paired(&self, namespace: &Name, paired: &crate::older::Paired) -> Result<(), String> {
        let _ = (namespace, paired);
        Err("this store doesn't keep which root device it was paired with".into())
    }

    /// What is kept so.
    fn paired(&self, namespace: &Name) -> Result<crate::older::Paired, String> {
        let _ = namespace;
        Ok(crate::older::Paired::default())
    }

    /// On the root device: the packets a root operation signed for
    /// `namespace` while this device was not running them (the encryption
    /// outbox, `root::enc`), moved to the packets kept
    /// ([`persist_enc_packet`](Self::persist_enc_packet)) and returned for
    /// serving. A store a root operation never writes into keeps none.
    fn take_enc_outbox(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let _ = namespace;
        Ok(Vec::new())
    }

    /// Keep `mark`, its namespace's offline mark ([`ndn_cert::OfflineMark`]:
    /// the versions taken offline from an introduction's lineage, and
    /// whether another line was found), replacing the one kept, durably before
    /// this returns: it is written before the adoption it guards, and every
    /// start sees it until [`crate::refresh`] confirms those versions by
    /// name. A host that cannot keep marks refuses (the offline adoption is
    /// then refused: fail closed). Returns where it is kept.
    /// [`forget`](Self::forget) does not touch it.
    fn mark_offline(&self, mark: &ndn_cert::OfflineMark) -> Result<String, String>;

    /// Every offline mark kept. One that cannot be read is an error, never
    /// taken as none.
    fn offline_marks(&self) -> Result<Vec<ndn_cert::OfflineMark>, String>;

    /// Remove `mark`, only if the mark kept for its namespace is exactly it
    /// (another, or none, is left alone); whether it was removed. The
    /// caller serializes the changes of a namespace.
    fn clear_offline_mark(&self, mark: &ndn_cert::OfflineMark) -> Result<bool, String>;

    /// Every kit-alone mark kept ([`ndn_cert::KitAloneMark`]: a recovery
    /// from a kit's own copy made here), which a refresh checks the
    /// namespace's line against. One that cannot be read is an error. A
    /// store a recovery never writes into (an app's) keeps none.
    fn kit_alone_marks(&self) -> Result<Vec<ndn_cert::KitAloneMark>, String> {
        Ok(Vec::new())
    }

    /// Remove the kit-alone mark of `namespace` (another node serves this
    /// device's line); whether one was kept.
    fn clear_kit_alone_mark(&self, namespace: &Name) -> Result<bool, String> {
        let _ = namespace;
        Ok(false)
    }

    /// Forget everything kept for `namespace` (every version, its cut
    /// manifest packets, anything else kept beside them but its offline
    /// mark), durably, its newest version first: once that is durably gone,
    /// the namespace is no longer held at the next start, whatever is left.
    /// `Err`: nothing counts as forgotten (why; the newest version may be
    /// loaded at the next start). `Ok(Some(why))`: the newest version is
    /// durably gone, but some of the rest is left (why), for
    /// [`unfinished_forgets`](Self::unfinished_forgets) to name at the next
    /// start. Forgetting a namespace nothing is kept of changes nothing.
    fn forget(&self, namespace: &Name) -> Result<Option<String>, String>;

    /// The namespaces a [`forget`](Self::forget) left something of: what
    /// [`Participant::new`](crate::Participant::new) finishes forgetting.
    fn unfinished_forgets(&self) -> Result<Vec<Name>, String>;
}

/// A [`ContextStore`] beside a PIB: `<pib>/contexts/`
/// ([`ndn_cert::context_store`]) and the PIB's root stores, one per
/// namespace whose root it holds ([`ndn_cert::RootStore::open_all`]). Its
/// location is the PIB directory.
#[derive(Debug, Clone)]
pub struct PibContextStore {
    root: PathBuf,
}

impl PibContextStore {
    pub fn new(pib_root: impl Into<PathBuf>) -> Self {
        Self {
            root: pib_root.into(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// One stored context file as [`ndn_cert::read_stored_contexts`] reads it.
type StoredRead = (
    PathBuf,
    Result<(SignedTrustContext, Data), ndn_cert::ContextStoreError>,
);

fn stored(list: Vec<StoredRead>) -> Vec<StoredContext> {
    list.into_iter()
        .map(|(path, read)| StoredContext {
            location: path.display().to_string(),
            read: read.map_err(|e| e.to_string()),
        })
        .collect()
}

impl PibContextStore {
    /// Remove the encryption packets served of `namespace` (an outbox a root operation filled
    /// stays: the root device publishes it). What is left of them, if any.
    fn forget_served(&self, namespace: &Name) -> Option<String> {
        let paired =
            crate::publish::enc::ns_dir(&self.root, crate::publish::enc::PAIRED, namespace);
        let _ = std::fs::remove_dir_all(paired);
        let served =
            crate::publish::enc::ns_dir(&self.root, crate::publish::enc::SERVED, namespace);
        match std::fs::remove_dir_all(&served) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Some(format!(
                "its encryption packets at {}: {e}",
                served.display()
            )),
            _ => None,
        }
    }
}

impl ContextStore for PibContextStore {
    fn location(&self) -> String {
        self.root.display().to_string()
    }

    fn persist(&self, ctx: &SignedTrustContext, data: &Data) -> Result<String, String> {
        ndn_cert::persist_context(&self.root, ctx, data)
            .map(|path| path.display().to_string())
            .map_err(|e| e.to_string())
    }

    fn start_history(&self, namespace: &Name, data: &Data) -> Result<(), String> {
        ndn_cert::start_history(&self.root, namespace, data).map_err(|e| e.to_string())
    }

    fn replace(&self, namespace: &Name, versions: &[Data]) -> Result<Option<String>, String> {
        let left = ndn_cert::replace_stored_context(&self.root, namespace, versions)
            .map_err(|e| e.to_string())?;
        let left = left.map(|e| e.to_string());
        // Those of the old line go with it, as when it is forgotten.
        Ok(self.forget_served(namespace).or(left))
    }

    fn stored_contexts(&self) -> Result<Vec<StoredContext>, String> {
        ndn_cert::read_stored_contexts(&self.root)
            .map(stored)
            .map_err(|e| e.to_string())
    }

    fn stored_versions(&self, namespace: &Name) -> Result<Vec<StoredContext>, String> {
        ndn_cert::read_stored_versions(&self.root, namespace)
            .map(stored)
            .map_err(|e| {
                format!(
                    "{} ({e})",
                    ndn_cert::context_versions_dir(&self.root, namespace).display()
                )
            })
    }

    fn newest_stored(&self, namespace: &Name) -> Result<Option<StoredContext>, String> {
        let location = ndn_cert::context_file_path(&self.root, namespace)
            .display()
            .to_string();
        Ok(match ndn_cert::read_stored_context(&self.root, namespace) {
            Ok(None) => None,
            Ok(Some(read)) => Some(StoredContext {
                location,
                read: Ok(read),
            }),
            Err(e) => Some(StoredContext {
                location,
                read: Err(e.to_string()),
            }),
        })
    }

    fn holds_root_key(&self, ctx: &SignedTrustContext) -> bool {
        let Ok(pib) = FilePib::open(&self.root, None) else {
            return false;
        };
        RootStore::any_holds_anchor_of(&pib, ctx).unwrap_or(false)
    }

    fn holds_delegated_admin_key(&self, ctx: &SignedTrustContext) -> bool {
        let Ok(pib) = FilePib::open(&self.root, None) else {
            return false;
        };
        ctx.delegated_admins().iter().any(|da| {
            !ctx.is_revoked(&da.name)
                && !ctx.is_revoked(&da.key_name())
                && pib.has_private_key(&da.key_name())
        })
    }

    fn persist_cut_manifest(&self, namespace: &Name, wire: &Bytes) -> Result<String, String> {
        ndn_cert::persist_cut_manifest_packet(&self.root, namespace, wire)
            .map(|path| path.display().to_string())
            .map_err(|e| e.to_string())
    }

    fn unfinished_list(&self, namespace: &Name) -> Option<Name> {
        ndn_cert::read_unfinished_list(&self.root, namespace)
    }

    fn stored_cut_manifests(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let read = ndn_cert::read_cut_manifest_packets(&self.root, namespace)
            .map_err(|e| e.to_string())?;
        Ok(read
            .into_iter()
            .filter_map(|(path, packet)| match packet {
                Ok(wire) => Some(wire),
                Err(e) => {
                    tracing::warn!(
                        target: "security",
                        path = %path.display(),
                        error = %e,
                        "not serving stored cut manifest packet"
                    );
                    None
                }
            })
            .collect())
    }

    fn persist_enc_packet(&self, namespace: &Name, wire: &Bytes) -> Result<String, String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::SERVED, namespace);
        crate::publish::enc::write_packet(&dir, wire)
            .map(|path| path.display().to_string())
            .map_err(|e| e.to_string())
    }

    fn stored_enc_packets(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::SERVED, namespace);
        crate::publish::enc::read_packets(&dir)
            .map(|read| read.into_iter().map(|(_, wire)| wire).collect())
            .map_err(|e| e.to_string())
    }

    fn forget_enc_packet(&self, namespace: &Name, name: &Name) -> Result<(), String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::SERVED, namespace);
        let path = crate::publish::enc::packet_path(&dir, name);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn record_device_cert(&self, namespace: &Name, wire: &Bytes) -> Result<bool, String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::DEVICES, namespace);
        let data = Data::decode(wire.clone()).map_err(|e| e.to_string())?;
        let cert = Certificate::decode(&data).map_err(|e| e.to_string())?;
        let now = now_ns();
        if !cert.is_valid_at(now) {
            return Ok(false);
        }
        let order = |c: &Certificate| (c.valid_from, Arc::clone(&c.name));
        let path = crate::publish::enc::packet_path(&dir, &cert.key_name());
        match std::fs::read(&path) {
            Ok(held) => {
                let held = Data::decode(Bytes::from(held))
                    .ok()
                    .and_then(|d| Certificate::decode(&d).ok());
                if let Some(h) = &held
                    && h.public_key != cert.public_key
                {
                    tracing::warn!(
                        target: "security",
                        recorded = %h.name,
                        offered = %cert.name,
                        "a certificate for a recorded device key certifies other key bits; the record keeps the one it holds"
                    );
                    return Ok(false);
                }
                if held.is_some_and(|h| h.is_valid_at(now) && order(&h) >= order(&cert)) {
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if recorded_keys(&dir)? >= MAX_RECORDED_DEVICES {
                    drop_expired(&dir, now)?;
                }
                if recorded_keys(&dir)? >= MAX_RECORDED_DEVICES {
                    return Err(format!(
                        "the record of {namespace}'s devices is full ({MAX_RECORDED_DEVICES} keys, none expired), so {} is not recorded; a root device recovered here grants it the person key only once it meets the device again",
                        data.name
                    ));
                }
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
        ndn_security::secure_fs::create_private_dir_all(&dir)
            .and_then(|()| ndn_security::secure_fs::write_private(&path, wire))
            .map(|_| true)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn recorded_device_certs(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::DEVICES, namespace);
        crate::publish::enc::read_packets(&dir)
            .map(|read| read.into_iter().map(|(_, wire)| wire).collect())
            .map_err(|e| e.to_string())
    }

    fn forget_device_key(&self, namespace: &Name, key: &Name) -> Result<(), String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::DEVICES, namespace);
        let path = crate::publish::enc::packet_path(&dir, key);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn keep_paired(&self, namespace: &Name, paired: &crate::older::Paired) -> Result<(), String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::PAIRED, namespace);
        ndn_security::secure_fs::create_private_dir_all(&dir)
            .and_then(|()| {
                ndn_security::secure_fs::write_private(&dir.join("root"), paired.encode())
            })
            .map_err(|e| format!("{}: {e}", dir.display()))
    }

    fn paired(&self, namespace: &Name) -> Result<crate::older::Paired, String> {
        let dir = crate::publish::enc::ns_dir(&self.root, crate::publish::enc::PAIRED, namespace);
        match std::fs::read_to_string(dir.join("root")) {
            Ok(text) => crate::older::Paired::decode(&text)
                .ok_or_else(|| format!("{} is damaged", dir.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
            Err(e) => Err(format!("{}: {e}", dir.display())),
        }
    }

    fn take_enc_outbox(&self, namespace: &Name) -> Result<Vec<Bytes>, String> {
        let outbox =
            crate::publish::enc::ns_dir(&self.root, crate::publish::enc::OUTBOX, namespace);
        let mut taken = Vec::new();
        for (path, wire) in crate::publish::enc::read_packets(&outbox).map_err(|e| e.to_string())? {
            // Kept for serving first: a crash between the two leaves it in
            // both, never in neither.
            self.persist_enc_packet(namespace, &wire)?;
            std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            taken.push(wire);
        }
        Ok(taken)
    }

    fn mark_offline(&self, mark: &ndn_cert::OfflineMark) -> Result<String, String> {
        ndn_cert::persist_offline_mark(&self.root, mark)
            .map(|path| path.display().to_string())
            .map_err(|e| e.to_string())
    }

    fn offline_marks(&self) -> Result<Vec<ndn_cert::OfflineMark>, String> {
        ndn_cert::read_offline_marks(&self.root).map_err(|e| e.to_string())
    }

    fn clear_offline_mark(&self, mark: &ndn_cert::OfflineMark) -> Result<bool, String> {
        ndn_cert::remove_offline_mark(&self.root, mark).map_err(|e| e.to_string())
    }

    fn kit_alone_marks(&self) -> Result<Vec<ndn_cert::KitAloneMark>, String> {
        ndn_cert::read_kit_alone_marks(&self.root).map_err(|e| e.to_string())
    }

    fn clear_kit_alone_mark(&self, namespace: &Name) -> Result<bool, String> {
        ndn_cert::remove_kit_alone_mark(&self.root, namespace).map_err(|e| e.to_string())
    }

    fn forget(&self, namespace: &Name) -> Result<Option<String>, String> {
        let left = match ndn_cert::remove_stored_context(&self.root, namespace) {
            Ok(()) => None,
            Err(ndn_cert::RemoveError::Leftover(e)) => Some(e.to_string()),
            Err(ndn_cert::RemoveError::NotCommitted(e)) => return Err(e.to_string()),
        };
        Ok(left.or_else(|| self.forget_served(namespace)))
    }

    fn unfinished_forgets(&self) -> Result<Vec<Name>, String> {
        ndn_cert::unfinished_removals(&self.root).map_err(|e| e.to_string())
    }
}

/// What a newly installed identity changes on the running device, as its
/// host decides ([`KeyVault::activate`]). Per namespace: the device's
/// identities in other namespaces are never touched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Activation {
    /// Whether the device signs the namespace's Data with the new key from
    /// now on.
    pub signing_now: bool,
    /// Whether the new identity became the node identity (the device had no
    /// persistent identity before).
    pub node_identity: bool,
    /// What changes only at the next start, and why (empty: nothing).
    pub at_next_start: Vec<ndn_cert::report::Detail>,
}

/// Where a device's keys and their certificates are kept.
///
/// Every key this crate generates is a device key
/// `/<ns>/<role>/<device>/KEY/<id>`; the private key never leaves the
/// vault (a [`Signer`] signs with it). A forwarder implements it over its
/// PIB; an app over its sealed key storage.
pub trait KeyVault: Send + Sync {
    /// Where the keys are, as a fact for messages (a PIB path, a storage
    /// directory).
    fn location(&self) -> String;

    /// The identity the device loads by default — its node identity, when
    /// its configuration names none — if any. Err: the vault cannot be
    /// opened (why).
    fn default_identity(&self) -> Result<Option<Name>, String>;

    /// The node identity the running device signs its own traffic as
    /// (management, discovery, links), if it has a persistent one. A host
    /// whose configuration can name another than the vault's default
    /// overrides this.
    fn node_identity(&self) -> Option<Name> {
        self.default_identity().ok().flatten()
    }

    /// The records of the device's requests for an admin's approval
    /// ([`ndn_cert::RequestStore`]), kept beside the keys they were made
    /// with. Err: why they cannot be opened.
    fn request_store(&self) -> Result<RequestStore, String>;

    /// Generate a new key named `key` and keep it.
    fn generate(&self, key: &Name) -> Result<Arc<dyn Signer>, String>;

    /// Make sure `key`, generated for a request now pending at a CA, is
    /// kept until the request ends: it is called before the request's
    /// record is saved (a record whose key is missing could never finish).
    /// A vault whose [`generate`](Self::generate) already keeps the key
    /// does nothing.
    fn keep_pending(&self, key: &Name) -> Result<(), String>;

    /// The signer of a key the vault keeps. [`KeyUnavailable::Gone`] says
    /// where it is gone from (`gone from the PIB (…)`).
    fn signer(&self, key: &Name) -> Result<Arc<dyn Signer>, KeyUnavailable>;

    /// Delete `key` and whatever is kept for it.
    fn discard(&self, key: &Name) -> Result<(), String>;

    /// Keep the certificate `cert` (a certificate Data) the CA issued for
    /// `key`, beside the certificates kept for it before.
    fn store_certificate(&self, key: &Name, cert: &Data) -> Result<(), String>;

    /// Make `identity` the one the device loads by default: its node
    /// identity. An enrollment calls it only when the vault has no default
    /// identity (the device's first identity); otherwise only an operator
    /// changes it.
    fn make_default(&self, identity: &Name) -> Result<(), String>;

    /// Keep the issuer certificates of a certificate's chain: they are
    /// served with the device's certificates and sent with a renewal.
    fn keep_issuers(&self, issuers: &[Data]) -> Result<(), String>;

    /// The issuer certificates kept ([`keep_issuers`](Self::keep_issuers)).
    fn issuers(&self) -> Vec<Bytes>;

    /// The keys the vault holds. A vault that does not exist yet holds none.
    fn keys(&self) -> Result<Vec<Name>, String>;

    /// The current certificate of `key`, if one is kept.
    fn certificate(&self, key: &Name) -> Option<Certificate>;

    /// The newest certificate a CA issued for `key` (a certificate Data),
    /// if one is kept.
    fn issued_certificate(&self, key: &Name) -> Result<Option<Bytes>, String>;

    /// Have the running device sign `identity`'s Data with `key` (its
    /// `signer`) from now on, beside its other identities, as the host
    /// allows, once its certificate is installed — and, when
    /// `first_identity` (the vault had no default identity before this
    /// enrollment), sign the device's own traffic as it too.
    fn activate(
        &self,
        identity: &Name,
        key: &Name,
        signer: Arc<dyn Signer>,
        first_identity: bool,
    ) -> Activation;
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// How many device keys the record `dir` holds (one file each).
fn recorded_keys(dir: &Path) -> Result<usize, String> {
    match std::fs::read_dir(dir) {
        Ok(entries) => Ok(entries.count()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

/// Drop from the record `dir` every certificate expired at `now` (or no
/// longer readable as one).
fn drop_expired(dir: &Path, now: u64) -> Result<(), String> {
    let held =
        crate::publish::enc::read_packets(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (path, wire) in held {
        let live = Data::decode(wire)
            .ok()
            .and_then(|d| Certificate::decode(&d).ok())
            .is_some_and(|c| c.is_valid_at(now));
        if !live {
            std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    const HOUR: u64 = 3_600_000_000_000;

    async fn cert(name: &str, from: u64, until: u64) -> Bytes {
        let signer = ndn_security::Ed25519Signer::from_seed(&[3; 32], n("/home/bob/CA/KEY/ca"));
        ndn_security::encode_cert_data(&n(name), &[7; 32], &signer, from, until)
            .await
            .unwrap()
    }

    fn recorded(store: &PibContextStore) -> Vec<Name> {
        let mut names: Vec<Name> = store
            .recorded_device_certs(&n("/home/bob"))
            .unwrap()
            .into_iter()
            .map(|w| (*Data::decode(w).unwrap().name).clone())
            .collect();
        names.sort();
        names
    }

    /// Review D3: the record keeps one certificate per device key, the
    /// newest valid one: a renewal replaces the copy recorded, an older or
    /// expired copy is never recorded, and a key forgotten (revoked) goes.
    #[tokio::test]
    async fn the_record_keeps_the_newest_valid_certificate_of_each_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = PibContextStore::new(dir.path());
        let ns = n("/home/bob");
        let key = "/home/bob/member/phone/KEY/k";
        let (t, old_name, new_name) = (
            now(),
            format!("{key}/NDNCERT/v=1"),
            format!("{key}/NDNCERT/v=2"),
        );
        let old = cert(&old_name, t - 2 * HOUR, t + HOUR).await;
        let new = cert(&new_name, t - HOUR, t + 2 * HOUR).await;
        assert_eq!(store.record_device_cert(&ns, &old), Ok(true));
        assert_eq!(store.record_device_cert(&ns, &new), Ok(true), "a renewal");
        assert_eq!(recorded(&store), [n(&new_name)], "the renewal replaces");
        assert_eq!(store.record_device_cert(&ns, &old), Ok(false));
        assert_eq!(recorded(&store), [n(&new_name)], "never an older copy");

        let expired = cert(
            "/home/bob/member/tv/KEY/k/NDNCERT/v=1",
            t - 2 * HOUR,
            t - HOUR,
        )
        .await;
        assert_eq!(store.record_device_cert(&ns, &expired), Ok(false));
        assert_eq!(recorded(&store), [n(&new_name)], "never an expired one");

        store.forget_device_key(&ns, &n(key)).unwrap();
        assert!(recorded(&store).is_empty(), "a forgotten key goes");
    }

    /// Review F1: a certificate for a recorded key name that certifies a
    /// different public key is never a renewal: the record keeps the one
    /// it holds, so the delivery key the real key signed still validates.
    #[tokio::test]
    async fn a_certificate_with_other_key_bits_never_replaces_the_record() {
        use ndn_security::{Ed25519Verifier, Signer as _, VerifyOutcome};
        let dir = tempfile::tempdir().unwrap();
        let store = PibContextStore::new(dir.path());
        let ns = n("/home/bob");
        let key = "/home/bob/member/phone/KEY/k";
        let device = ndn_security::Ed25519Signer::from_seed(&[5; 32], n(key));
        let ca = ndn_security::Ed25519Signer::from_seed(&[3; 32], n("/home/bob/CA/KEY/ca"));
        let t = now();
        let real = ndn_security::encode_cert_data(
            &n(&format!("{key}/NDNCERT/v=1")),
            &device.public_key_bytes(),
            &ca,
            t - 2 * HOUR,
            t + HOUR,
        )
        .await
        .unwrap();
        let forged = ndn_security::encode_cert_data(
            &n(&format!("{key}/NDNCERT/v=2")),
            &[9; 32],
            &ca,
            t - HOUR,
            t + 2 * HOUR,
        )
        .await
        .unwrap();
        assert_eq!(store.record_device_cert(&ns, &real), Ok(true));
        assert_eq!(store.record_device_cert(&ns, &forged), Ok(false));
        assert_eq!(recorded(&store), [n(&format!("{key}/NDNCERT/v=1"))]);

        let held = store.recorded_device_certs(&ns).unwrap();
        let held = Certificate::decode(&Data::decode(held[0].clone()).unwrap()).unwrap();
        let delivery = b"the delivery key's signed region";
        let sig = device.sign_sync(delivery).unwrap();
        assert_eq!(
            Ed25519Verifier.verify_sync(delivery, &sig, &held.public_key),
            VerifyOutcome::Valid,
            "the delivery key still validates against the record"
        );
    }

    /// Review D3: at the bound (counted in keys) the record makes room by
    /// dropping expired certificates first; still full, it refuses, saying
    /// why, never silently.
    #[tokio::test]
    async fn a_full_record_drops_expired_keys_first_then_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let store = PibContextStore::new(dir.path());
        let ns = n("/home/bob");
        let t = now();
        // Valid when recorded even on a loaded machine; expired once the
        // record is full, waited for below by the clock, not a fixed sleep.
        let short_until = t + 2_000_000_000;
        let short = cert(
            "/home/bob/member/old/KEY/k/NDNCERT/v=1",
            t - HOUR,
            short_until,
        )
        .await;
        assert_eq!(store.record_device_cert(&ns, &short), Ok(true));
        for i in 1..MAX_RECORDED_DEVICES {
            let wire = cert(
                &format!("/home/bob/member/d{i}/KEY/k/NDNCERT/v=1"),
                t - HOUR,
                t + HOUR,
            )
            .await;
            assert_eq!(store.record_device_cert(&ns, &wire), Ok(true));
        }
        while now() <= short_until {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let one = cert("/home/bob/member/one/KEY/k/NDNCERT/v=1", t - HOUR, t + HOUR).await;
        assert_eq!(
            store.record_device_cert(&ns, &one),
            Ok(true),
            "the expired key makes room"
        );
        let names = recorded(&store);
        assert_eq!(names.len(), MAX_RECORDED_DEVICES);
        assert!(!names.contains(&n("/home/bob/member/old/KEY/k/NDNCERT/v=1")));
        let two = cert("/home/bob/member/two/KEY/k/NDNCERT/v=1", t - HOUR, t + HOUR).await;
        let refused = store.record_device_cert(&ns, &two).unwrap_err();
        assert!(refused.contains("full"), "{refused}");
    }
}
