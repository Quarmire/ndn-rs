//! A line cut short still tells how its recovery kits came: a kit counts only where the version
//! before the one that lists it is there too (trust-context.md §1, §5.2).

use std::sync::Arc;

use ndn_cert::{KeysToEnd, RecoverySeed, add_recovery_anchor, kit_lineage, shortest_lineage};
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, Ed25519Signer, Keyring, SignedTrustContext, Signer};

struct Line {
    ns: Name,
    root: Arc<dyn Signer>,
    kits: Vec<Arc<dyn Signer>>,
    versions: Vec<Data>,
}

impl Line {
    async fn new() -> Self {
        let public = Ed25519Signer::from_seed(&[7; 32], Name::root()).public_key_bytes();
        let ns = ndn_security::self_certifying::self_certifying_name(&public);
        let key = ns.clone().append("KEY").append("r");
        let root: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(&[7; 32], key));
        let first = SignedTrustContext::hierarchical(ns.clone()).with_version(1);
        assert!(first.add_anchor(anchor(&root).await));
        let versions = vec![first.sign_into_data_async(root.as_ref()).await.unwrap()];
        Self {
            ns,
            root,
            kits: Vec::new(),
            versions,
        }
    }

    /// The root signs a version that changes nothing.
    async fn step(&mut self) {
        let last = self.versions.last().unwrap();
        let next = ndn_cert::reissue_version(self.root.as_ref(), last).await;
        self.versions.push(next.unwrap().data);
    }

    /// A version that lists a new kit, signed by the last one, the first by the root.
    async fn kit(&mut self) {
        let seed = RecoverySeed::generate().unwrap();
        let kit: Arc<dyn Signer> = Arc::new(seed.signer(&self.ns));
        let by = self.kits.last().unwrap_or(&self.root);
        let (last, none) = (self.versions.last().unwrap(), KeysToEnd::default());
        let listed = anchor(&kit).await;
        let next = add_recovery_anchor(by.as_ref(), last, &listed, None, &none, None);
        self.versions.push(next.await.unwrap().data);
        self.kits.push(kit);
    }

    /// Who has nothing but the newest version and `lineage` before it, and nobody who says where the
    /// history starts, takes the line: how many of the kits count there.
    async fn counting(&self, lineage: &[Data]) -> usize {
        let newest = self.versions.last().unwrap();
        let (ctx, by) = ndn_cert::open_signed_context(newest).unwrap();
        let link = ndn_cert::AnchorLink {
            namespace: self.ns.clone(),
            expected_fingerprint: ndn_cert::anchor_fingerprint(&by),
            min_version: Some(ctx.version()),
            context_data: Some(Data::decode(newest.raw().clone()).unwrap()),
        };
        let nothing = Keyring::new();
        let reached = ndn_cert::lineage_reaches(&nothing, &link, lineage);
        reached.await.unwrap();
        let line: Vec<&Data> = lineage.iter().chain([newest]).collect();
        let opened: Vec<_> = (line.iter())
            .map(|d| ndn_cert::open_signed_context(d).unwrap().0)
            .collect();
        ndn_cert::judge_in_order(None, opened.iter().zip(line), None);
        let kits = opened.last().unwrap().kits();
        let counts = |kit: &&Arc<dyn Signer>| kits.counts(&kit.public_key().unwrap());
        self.kits.iter().filter(counts).count()
    }
}

async fn anchor(key: &Arc<dyn Signer>) -> Certificate {
    ndn_cert::recovery_anchor(Arc::clone(key)).await.unwrap()
}

fn numbers(versions: &[Data]) -> Vec<u64> {
    let version = |d: &Data| d.name.components().last().unwrap().as_version().unwrap();
    versions.iter().map(version).collect()
}

#[tokio::test]
async fn a_kit_and_the_version_before_it_are_kept_together() {
    let mut line = Line::new().await;
    line.step().await;
    line.step().await;
    line.kit().await;
    // The kit's own version is the newest: a file made with it.
    assert_eq!(numbers(&kit_lineage(&line.versions)), [1, 3, 4]);
    line.step().await;
    line.step().await;
    line.kit().await;
    line.step().await;
    let short = shortest_lineage(&line.versions);
    assert_eq!(numbers(&short), [1, 3, 4, 6, 7]);
    assert_eq!(numbers(&kit_lineage(&line.versions)), [1, 3, 4, 6, 7, 8]);
    assert_eq!(line.counting(&short).await, 2);
    assert_eq!(line.counting(&short[..1]).await, 0);
}

/// Where not all fit, those of the first kits are there: the later count by them. The line leads
/// to the newest version all the same.
#[tokio::test]
async fn of_more_kits_than_fit_the_first_are_told() {
    let mut line = Line::new().await;
    for _ in 0..9 {
        line.step().await;
        line.kit().await;
    }
    line.step().await;
    let short = shortest_lineage(&line.versions);
    // And version 18, whose kit signed the next.
    assert_eq!(numbers(&short), (1..=15).chain([18]).collect::<Vec<_>>());
    assert_eq!(line.counting(&short).await, 7);
    assert_eq!(kit_lineage(&line.versions).len(), 16);
}
