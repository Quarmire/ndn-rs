//! jr1: the records.

use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_pair_code::hint_token;
use ndn_policy::PolicyId;
use ndn_refusal::NextStep;
use ndn_sync::{DataStore, MemoryStore, StoreOp};

use super::assert_reason;
use super::people::n;
use crate::Role;
use crate::records::{Back, Claim, CodeRecord, JoinedRecord, Records};

fn policy(id: &str) -> PolicyId {
    PolicyId {
        owner: n("/alice"),
        pid: Name::root().append([1; 16]).append(id),
    }
}

fn code(i: u8) -> CodeRecord {
    CodeRecord {
        token: hint_token(&[i; 16]),
        collection: policy("photos"),
        role: Role::Write,
        until_ms: 5_000,
        secret: [i; 16].into(),
        claim: None,
        used: None,
        let_go_ms: None,
        closed_ms: None,
        readmit: None,
    }
}

fn joined(id: &str) -> JoinedRecord {
    JoinedRecord {
        token: [4; 16],
        collection: policy(id),
        role: Role::Read,
        inviter: n("/alice/admin/laptop"),
        inviter_key: [5; 32],
        version: n("/alice/32=pol/x"),
    }
}

/// A store that can't sync.
struct Broken(MemoryStore);

impl DataStore for Broken {
    fn insert(&self, name: Name, wire: Bytes) {
        self.0.insert(name, wire);
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.0.get(name)
    }
    fn remove(&self, name: &Name) {
        self.0.remove(name);
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.0.apply(ops);
    }
    fn sync(&self) -> std::io::Result<()> {
        Err(std::io::Error::other("the disk is gone"))
    }
}

#[tokio::test]
async fn jr1_a_damaged_record_is_named_and_the_others_work() {
    let store = Arc::new(MemoryStore::new());
    let records = Records(store.clone());
    let claim = Claim {
        key: n("/bob/member/phone/KEY/1"),
        digest: [9; 32],
        person: n("/bob"),
        held: true,
        proved: false,
    };
    let mut codes = vec![
        code(1),
        CodeRecord {
            role: Role::Read,
            closed_ms: Some(77),
            readmit: Some(Back {
                person: n("/bob"),
                rids: vec![[1; 16], [2; 16]],
            }),
            ..code(2)
        },
        CodeRecord {
            claim: Some(claim.clone()),
            ..code(3)
        },
        CodeRecord {
            claim: Some(Claim {
                held: false,
                proved: true,
                ..claim
            }),
            used: Some(n("/alice/32=pol/v")),
            let_go_ms: Some(88),
            ..code(4)
        },
    ];
    for c in &codes {
        records.put_code(c).await.unwrap();
        assert!(!format!("{c:?}").contains("secret"));
    }
    records.put_joined(&joined("photos")).await.unwrap();
    records.put_joined(&joined("notes")).await.unwrap();
    codes.sort_by_key(|c| c.token);
    let sorted = |mut v: Vec<CodeRecord>| {
        v.sort_by_key(|c| c.token);
        v
    };
    let all = records.load();
    assert_eq!(sorted(all.codes), codes);
    assert_eq!(all.joined.len(), 2);
    assert!(all.joined.contains(&joined("notes")));
    assert!(all.bad.is_empty() && all.bad_codes.is_empty());

    // Every way to damage the first: cut short, one octet more, another version, the token of
    // another code, a role nobody has.
    let at = |c: &CodeRecord| n("/localhost/ndn-join/code").append(c.token);
    let good = store.get(&at(&codes[0])).unwrap();
    let mut other = good.to_vec();
    other[0] = 2;
    let more = [&good[..], &[1]].concat();
    let swapped = store.get(&at(&codes[1])).unwrap();
    for bad in [
        good.slice(..good.len() - 1),
        other.into(),
        more.into(),
        swapped,
        Bytes::new(),
    ] {
        store.insert(at(&codes[0]), bad);
        let all = records.load();
        assert_eq!(sorted(all.codes), codes[1..]);
        assert_eq!((all.joined.len(), all.bad.len()), (2, 0));
        let [(token, why)] = &all.bad_codes[..] else {
            panic!("{:?}", all.bad_codes);
        };
        assert_eq!(*token, codes[0].token);
        let e = assert_reason::<()>(Err(why.clone()), NextStep::FixLocal, 160);
        assert!(e.why.contains(&at(&codes[0]).to_string()), "{}", e.why);
    }
    for (name, _) in store.scan_under(&n("/localhost/ndn-join/in"), 1) {
        store.insert(name.clone(), Bytes::from_static(&[1, 2, 3]));
        let all = records.load();
        assert_eq!((all.codes.len(), all.joined.len()), (3, 1));
        assert!(all.bad[0].why.contains(&name.to_string()));
    }
    records.drop_joined(&policy("photos")).await.unwrap();
    records.drop_joined(&policy("notes")).await.unwrap();
    records.forget_code(&codes[0].token);
    let all = records.load();
    assert_eq!((all.codes.len(), all.joined.len()), (3, 0));
    assert!(all.bad.is_empty() && all.bad_codes.is_empty());

    let broken = Records(Arc::new(Broken(MemoryStore::new())));
    let e = assert_reason(broken.put_code(&code(1)).await, NextStep::FixLocal, 160);
    assert!(e.why.contains(&at(&code(1)).to_string()), "{}", e.why);
}
