//! The trust contexts that released programs left on real devices
//! (`corpus/older-stores.json`), opened by this one: a device that was paired
//! by an older program and updated since follows the person's recovery. Add a
//! store of each release.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ndn_cert::{context_file_path, context_version_path, context_versions_dir};
use ndn_packet::{Data, Name};
use ndn_security::{KeyRole, Keyring, SignedTrustContext};
use serde::Deserialize;

#[derive(Deserialize)]
struct Stores {
    releases: Vec<Release>,
    packets: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Release {
    program: String,
    recovery: Vec<String>,
    stores: Vec<Store>,
}

#[derive(Deserialize)]
struct Store {
    device: String,
    person: String,
    versions: Vec<String>,
    starts: Option<String>,
}

impl Stores {
    fn read() -> Self {
        serde_json::from_str(include_str!("corpus/older-stores.json")).unwrap()
    }

    fn data(&self, id: &str) -> Data {
        let hex = self.packets[id].as_bytes().chunks(2);
        let octet = |two: &[u8]| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16);
        let wire: Vec<u8> = hex.map(|two| octet(two).unwrap()).collect();
        Data::decode(wire.into()).unwrap()
    }

    fn lay_out(&self, pib: &Path, store: &Store) {
        let person: Name = store.person.parse().unwrap();
        let dir = context_versions_dir(pib, &person);
        std::fs::create_dir_all(&dir).unwrap();
        for id in &store.versions {
            let data = self.data(id);
            let (ctx, _) = ndn_cert::open_signed_context(&data).unwrap();
            let own = context_version_path(pib, &person, ctx.version());
            std::fs::write(own, data.raw()).unwrap();
            std::fs::write(context_file_path(pib, &person), data.raw()).unwrap();
        }
        if let Some(starts) = &store.starts {
            std::fs::write(dir.join("starts"), starts).unwrap();
        }
    }
}

/// What a start of a device loads of the only person stored.
fn start(pib: &Path, person: &Name) -> Arc<SignedTrustContext> {
    let keyring = Keyring::new();
    let loaded = ndn_cert::load_persisted_contexts(pib, &keyring).unwrap();
    assert!(loaded.iter().all(|(_, read)| read.is_ok()), "{loaded:?}");
    keyring.held(person).unwrap()
}

#[tokio::test]
async fn a_device_an_older_program_paired_follows_a_recovery() {
    let all = Stores::read();
    let mut recovered = 0;
    for release in &all.releases {
        for store in &release.stores {
            let what = format!("{}, {}", release.program, store.device);
            let person: Name = store.person.parse().unwrap();
            let pib = tempfile::tempdir().unwrap();
            all.lay_out(pib.path(), store);
            let held = start(pib.path(), &person);
            // Nobody slipped a kit in here.
            let kits = held.kits();
            for anchor in held.anchors().iter() {
                let cert = anchor.value();
                if held.has_key_role(&cert.key_name(), KeyRole::RECOVERY_ANCHOR) {
                    assert!(kits.counts(&cert.public_key), "{what}: her kit counts");
                }
            }
            for id in &release.recovery {
                let data = all.data(id);
                let (next, _) = ndn_cert::open_signed_context(&data).unwrap();
                let held = start(pib.path(), &person);
                if next.namespace() != &person || next.version() <= held.version() {
                    continue;
                }
                let taken = ndn_cert::open_context_update(&held, &data).await;
                let (next, _) = taken.unwrap_or_else(|e| panic!("{what}: {e}"));
                ndn_cert::persist_context(pib.path(), &next, &data).unwrap();
                assert_eq!(start(pib.path(), &person).version(), next.version());
                recovered += 1;
            }
        }
    }
    assert!(recovered > 0);
}
