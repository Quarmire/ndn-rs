//! The suspect marks and the first-verified records in the service's store:
//! `/localhost/ndn-data/marks`, and `/localhost/ndn-data/seen/<number>` with the key's Name TLV
//! before the record.

use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_security::suspect_codec::{
    decode_marks, encode_marks, encode_record, take_name, take_record,
};
use ndn_security::{FirstVerified, MarkEntry, Stored, SuspectMarks, SuspectStore};
use ndn_sync::DataStore;

use crate::refusal;
use crate::store::record;

pub(crate) struct Suspects(pub(crate) Arc<dyn DataStore>);

fn sync(store: &dyn DataStore) -> Result<(), Refused> {
    store
        .sync()
        .map_err(|e| refusal::store_failed("the suspect marks cannot be written to the disk", e))
}

impl SuspectStore for Suspects {
    fn load(&self) -> Result<Stored, Refused> {
        let marks = match self.0.get(&record("marks")) {
            None => Vec::new(),
            Some(kept) => decode_marks(&kept).ok_or_else(|| {
                refusal::store_failed(
                    "which keys are suspected cannot be read from the store",
                    "the record is damaged",
                )
            })?,
        };
        let seen = (self.0).scan_under(&record("seen"), SuspectMarks::RECORDS_MAX);
        let mut records: Vec<(Name, FirstVerified)> = Vec::with_capacity(seen.len());
        for (at, kept) in seen {
            let whole = take_name(&kept).and_then(|(key, n)| {
                let (rec, _) = take_record(&kept[n..])?;
                Some((key, rec))
            });
            match whole {
                Some(r) => records.push(r),
                None => tracing::warn!(%at, "a damaged first-verified record is passed over"),
            }
        }
        records.sort_by_key(|(_, r)| r.seq);
        Ok(Stored { marks, records })
    }

    fn put_marks(&self, marks: &[MarkEntry]) -> Result<(), Refused> {
        self.0
            .insert(record("marks"), Bytes::from(encode_marks(marks)));
        sync(&*self.0)
    }

    fn put_record(&self, key: &Name, rec: &FirstVerified) -> Result<(), Refused> {
        let mut kept = key.encode_to_tlv().to_vec();
        kept.extend_from_slice(&encode_record(rec));
        let at = record("seen").append(rec.seq.to_be_bytes());
        self.0.insert(at, Bytes::from(kept));
        Ok(())
    }

    fn sync_records(&self) -> Result<(), Refused> {
        sync(&*self.0)
    }
}
