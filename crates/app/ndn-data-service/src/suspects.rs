//! The suspect marks and the first-verified records in the service's store:
//! `/localhost/ndn-data/marks`, and `/localhost/ndn-data/seen/<number>` with the key's Name TLV
//! before the record, and an octet 1 behind it if this device signed the version itself.

use std::collections::HashSet;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_security::suspect_codec::{
    decode_marks, encode_marks, encode_record, take_name, take_record,
};
use ndn_security::{FirstVerified, MarkEntry, Stored, SuspectMarks, SuspectStore};
use ndn_sync::{DataStore, StoreOp};

use crate::recovering::Signed;
use crate::refusal;
use crate::service::Parts;
use crate::store::record;

const DAY_MS: u64 = 24 * 3_600_000;
/// After how many days the record of a replaced version may go, and how full (percent) it has to
/// be for that.
const AFTER_DAYS: [(u64, usize); 4] = [(90, 0), (30, 50), (7, 60), (1, 75)];

pub(crate) struct Suspects(pub(crate) Arc<dyn DataStore>, pub(crate) Arc<Signed>);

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
        if self.1.take(&rec.implicit_digest) {
            kept.push(1);
        }
        let at = record("seen").append(rec.seq.to_be_bytes());
        self.0.insert(at, Bytes::from(kept));
        Ok(())
    }

    fn sync_records(&self) -> Result<(), Refused> {
        sync(&*self.0)
    }

    fn remove_records(&self, gone: &[(Name, FirstVerified)]) -> Result<(), Refused> {
        let at = |r: &FirstVerified| record("seen").append(r.seq.to_be_bytes());
        let ops = gone.iter().map(|(_, r)| StoreOp::Remove(at(r))).collect();
        self.0.apply(ops);
        Ok(())
    }
}

impl Parts {
    /// The full names of the versions this device signed itself, with whatever key, of which the
    /// record is kept.
    pub(crate) fn signed_here(&self) -> HashSet<Name> {
        let seen = (self.ds).scan_under(&record("seen"), SuspectMarks::RECORDS_MAX);
        let own = seen.into_iter().filter_map(|(_, kept)| {
            let (_, n) = take_name(&kept)?;
            let (rec, m) = take_record(&kept[n..])?;
            let own = kept[n + m..] == [1];
            own.then(|| rec.name.append_implicit_digest(rec.implicit_digest))
        });
        own.collect()
    }

    /// Drop the records that no removal asks for any more: of versions replaced so long ago, by
    /// one noted then, that nobody will say a device was lost before that. The fuller it is, the
    /// less long ago; if it is full all the same, a person is told.
    pub(crate) fn drop_old_records(&self) {
        let Some(marks) = self.validator.suspect_marks() else {
            return;
        };
        let now = (self.clock)();
        for (days, fill) in AFTER_DAYS {
            if marks.data_fill() < fill {
                break;
            }
            let old = marks.data_before(now.saturating_sub(days * DAY_MS));
            if old.is_empty() {
                continue;
            }
            let (mut held, mut gone) = (HashSet::new(), HashSet::new());
            for p in self.policy.policies() {
                gone.extend(self.policy.replaced(&p, &old));
                let all = self.policy.versions(&p, None).into_iter();
                held.extend(all.map(|(v, _)| v.name().clone()));
            }
            let nowhere = |n: &Name| gone.contains(n) || old.contains(n) && !held.contains(n);
            if let Err(e) = marks.forget_data(|_, r| nowhere(&r.name)) {
                tracing::warn!(why = %e.why, "old first-verified records are not removed yet");
            }
        }
        match marks.record_full() {
            true => self.alerts.unrecorded(),
            false => self.alerts.recorded_again(),
        }
    }

    /// Whether there are so many records that they are looked at in each round.
    pub(crate) fn records_fill(&self) -> bool {
        let marks = self.validator.suspect_marks();
        marks.is_some_and(|m| m.data_fill() >= AFTER_DAYS[1].1)
    }

    /// Nothing asks for the records of `keys` any more: what their loss tore is mended.
    pub(crate) fn drop_records_of(&self, keys: &[Name]) {
        if let Some(marks) = self.validator.suspect_marks()
            && let Err(e) = marks.forget_data(|key, _| keys.contains(key))
        {
            tracing::warn!(why = %e.why, "a removed device's first-verified records stay");
        }
    }
}
