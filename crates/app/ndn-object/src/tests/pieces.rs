//! pc1: split and join.

use std::cell::Cell;
use std::collections::HashMap;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name};

use super::n;
use crate::pieces::{CHUNK, PieceError, join, split};
use crate::wire::{VERSION_DIGEST, sha256};

fn stored(prefix: &Name, payload: &[u8]) -> (crate::wire::Blob, HashMap<Name, Bytes>) {
    let p = split(prefix, payload);
    let map = p
        .packets
        .iter()
        .map(|q| {
            let name = (*Data::decode(q.wire.clone()).unwrap().name).clone();
            (name.append_implicit_digest(sha256(&q.wire)), q.wire.clone())
        })
        .collect();
    (p.blob, map)
}

fn is_chunk(name: &Name) -> bool {
    !name
        .components()
        .iter()
        .any(|c| c.value.as_ref() == b"manifest")
}

#[test]
fn pc1_split_join_verify_and_lazy_reads() {
    let prefix = n("/alice/laptop/obj/root");
    for size in [1025, CHUNK, CHUNK + 1, 128 * CHUNK + 1] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let (blob, map) = stored(&prefix, &payload);
        assert_eq!(blob.size, size as u64);
        assert_eq!(blob.payload, sha256(&payload));
        for name in map.keys() {
            assert!(
                name.components().iter().all(|c| c.typ != VERSION_DIGEST),
                "piece names do not contain vd"
            );
        }
        let got = join(
            &prefix,
            &blob,
            |nm, d| map.get(&nm.clone().append_implicit_digest(*d)).cloned(),
            |nm, d| map.contains_key(&nm.clone().append_implicit_digest(*d)),
        );
        assert_eq!(got.unwrap(), payload, "size {size} joins back");

        // A tampered chunk and a tampered node are refused.
        for chunk in [true, false] {
            let (victim, wire) = map.iter().find(|(k, _)| is_chunk(k) == chunk).unwrap();
            let data = Data::decode(wire.clone()).unwrap();
            let forged = DataBuilder::new((*data.name).clone(), b"forged").sign_digest_sha256();
            let mut bad = map.clone();
            bad.insert(victim.clone(), forged);
            let e = join(
                &prefix,
                &blob,
                |nm, d| bad.get(&nm.clone().append_implicit_digest(*d)).cloned(),
                |nm, d| bad.contains_key(&nm.clone().append_implicit_digest(*d)),
            )
            .unwrap_err();
            assert!(
                matches!(e, PieceError::Wrong { .. }),
                "a tampered {} is refused: {e:?}",
                if chunk { "chunk" } else { "node" }
            );
        }

        // A missing chunk: Incomplete, and no chunk was read.
        let (victim, _) = map.iter().find(|(k, _)| is_chunk(k)).unwrap();
        let mut gone = map.clone();
        gone.remove(victim);
        let chunk_reads = Cell::new(0);
        let e = join(
            &prefix,
            &blob,
            |nm, d| {
                if is_chunk(nm) {
                    chunk_reads.set(chunk_reads.get() + 1);
                }
                gone.get(&nm.clone().append_implicit_digest(*d)).cloned()
            },
            |nm, d| gone.contains_key(&nm.clone().append_implicit_digest(*d)),
        )
        .unwrap_err();
        assert!(
            matches!(e, PieceError::Incomplete { .. }),
            "a missing chunk is Incomplete: {e:?}"
        );
        assert_eq!(
            chunk_reads.get(),
            0,
            "an incomplete value costs no chunk reads"
        );
    }
}
