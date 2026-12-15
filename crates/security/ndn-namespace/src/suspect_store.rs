//! [`PibSuspectStore`]: the suspect marks and the first-verified record
//! (`ndn_security::SuspectMarks`, trust-context.md §6.7) in files under
//! `<pib>/suspect/`. Local files, never on the wire, using no TLV number of
//! their own:
//!
//! - `marks`: rewritten whole (temp file, fsync, rename, directory fsync),
//!   repeated `Name TLV ‖ since_ms u64 ‖ seq u64 ‖ count u8 ‖ 32·count`;
//! - `verified/<hex sha256(key Name TLV)>`: the key's `Name TLV`, then
//!   appended records `Name TLV ‖ implicit 32 ‖ signed 32 ‖ key_digest 32 ‖
//!   at_ms u64 ‖ seq u64`.
//!
//! Integers are big-endian. Records are appended without fsync
//! ([`SuspectStore::sync_records`] makes them durable); a records file is
//! cut at its first undecodable record (a torn append), with a log line, and
//! never makes [`SuspectStore::load`] refuse. An unreadable marks file does
//! (`FixLocal` 3): the host must then not run Data validation.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::secure_fs;
use ndn_security::{FirstVerified, MarkEntry, Stored, SuspectMarks, SuspectStore};
use sha2::{Digest, Sha256};

/// Octets of a record after its name.
const RECORD_TAIL: usize = 32 * 3 + 8 + 8;

/// A [`SuspectStore`] over files under `<pib>/suspect/`.
pub struct PibSuspectStore {
    dir: PathBuf,
    /// Records files opened for appending, by path; `new_files`: one was
    /// created since the last sync (its directory entry is not durable yet).
    appending: Mutex<Appending>,
}

#[derive(Default)]
struct Appending {
    files: HashMap<PathBuf, File>,
    new_files: bool,
}

/// `FixLocal` 3: the suspect store failed.
fn failed(why: String) -> Refused {
    Refused {
        reason: Reason::new(NextStep::FixLocal, 3),
        why,
        retry_after_ms: None,
    }
}

fn io_failed(what: &str, path: &Path, e: &io::Error) -> Refused {
    failed(format!(
        "the suspect store could not {what} {}: {e}; check the PIB directory's disk and \
         permissions",
        path.display()
    ))
}

/// The length of the TLV at the start of `buf` (type, length and value),
/// if it is whole.
fn tlv_len(buf: &[u8]) -> Option<usize> {
    fn var(buf: &[u8], at: usize) -> Option<(u64, usize)> {
        let first = *buf.get(at)?;
        let width = match first {
            0..=252 => return Some((u64::from(first), 1)),
            253 => 2,
            254 => 4,
            255 => 8,
        };
        let bytes = buf.get(at + 1..at + 1 + width)?;
        let v = bytes.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
        Some((v, 1 + width))
    }
    let (_, t) = var(buf, 0)?;
    let (len, l) = var(buf, t)?;
    let total = (t + l).checked_add(usize::try_from(len).ok()?)?;
    (total <= buf.len()).then_some(total)
}

/// The Name TLV at the start of `buf` and its length.
fn take_name(buf: &[u8]) -> Option<(Name, usize)> {
    let len = tlv_len(buf)?;
    let name = Name::decode_from_tlv(Bytes::copy_from_slice(&buf[..len])).ok()?;
    Some((name, len))
}

fn u64_at(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_be_bytes(b)
}

fn arr32(buf: &[u8], at: usize) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&buf[at..at + 32]);
    a
}

fn encode_marks(marks: &[MarkEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in marks {
        out.extend_from_slice(&m.key.encode_to_tlv());
        out.extend_from_slice(&m.since_ms.to_be_bytes());
        out.extend_from_slice(&m.seq.to_be_bytes());
        // A key has a handful of certificates; past 255 the rest are not kept.
        let keys = &m.public_keys[..m.public_keys.len().min(255)];
        out.push(keys.len() as u8);
        for k in keys {
            out.extend_from_slice(k);
        }
    }
    out
}

fn decode_marks(mut buf: &[u8]) -> Option<Vec<MarkEntry>> {
    let mut marks = Vec::new();
    while !buf.is_empty() {
        let (key, n) = take_name(buf)?;
        let rest = &buf[n..];
        if rest.len() < 17 {
            return None;
        }
        let count = usize::from(rest[16]);
        let end = 17 + 32 * count;
        if rest.len() < end {
            return None;
        }
        marks.push(MarkEntry {
            key,
            since_ms: u64_at(rest, 0),
            seq: u64_at(rest, 8),
            public_keys: (0..count).map(|i| arr32(rest, 17 + 32 * i)).collect(),
        });
        buf = &rest[end..];
    }
    Some(marks)
}

fn encode_record(rec: &FirstVerified) -> Vec<u8> {
    let mut out = rec.name.encode_to_tlv().to_vec();
    out.extend_from_slice(&rec.implicit_digest);
    out.extend_from_slice(&rec.signed_digest);
    out.extend_from_slice(&rec.key_digest);
    out.extend_from_slice(&rec.at_ms.to_be_bytes());
    out.extend_from_slice(&rec.seq.to_be_bytes());
    out
}

/// The record at the start of `buf` and its length.
fn take_record(buf: &[u8]) -> Option<(FirstVerified, usize)> {
    let (name, n) = take_name(buf)?;
    let rest = buf.get(n..n + RECORD_TAIL)?;
    Some((
        FirstVerified {
            name,
            implicit_digest: arr32(rest, 0),
            signed_digest: arr32(rest, 32),
            key_digest: arr32(rest, 64),
            at_ms: u64_at(rest, 96),
            seq: u64_at(rest, 104),
        },
        n + RECORD_TAIL,
    ))
}

impl PibSuspectStore {
    /// The store of the PIB at `pib_root` (files under `<pib_root>/suspect/`,
    /// created when first written).
    pub fn new(pib_root: impl Into<PathBuf>) -> Self {
        Self {
            dir: pib_root.into().join("suspect"),
            appending: Mutex::default(),
        }
    }

    fn marks_path(&self) -> PathBuf {
        self.dir.join("marks")
    }

    fn verified_dir(&self) -> PathBuf {
        self.dir.join("verified")
    }

    fn records_path(&self, key: &Name) -> PathBuf {
        let hex: String = Sha256::digest(key.encode_to_tlv())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        self.verified_dir().join(hex)
    }

    /// The records of one file, cutting it at its first undecodable record.
    /// Reading stops past the per-key caps and once `budget` (records and
    /// octets left in all, [`SuspectMarks`]' caps) is spent: what lies past
    /// them would not be kept, and is never read whole into memory.
    fn load_records(
        path: &Path,
        out: &mut Vec<(Name, FirstVerified)>,
        budget: &mut (usize, usize),
    ) {
        use std::io::Read;
        // The key's name, then its records up to the per-key byte cap.
        let limit = (SuspectMarks::RECORD_BYTES_PER_KEY + (64 << 10)).min(budget.1 + (64 << 10));
        let mut buf = Vec::new();
        let read = File::open(path).and_then(|f| {
            let len = f.metadata()?.len();
            f.take(limit as u64).read_to_end(&mut buf)?;
            Ok(len)
        });
        let len = match read {
            Ok(len) => len,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e,
                    "first-verified records unreadable: skipped (their packets may be refused later)");
                return;
            }
        };
        let whole = len as usize == buf.len();
        let (key, mut at) = match take_name(&buf) {
            Some(header) => header,
            None => (Name::root(), 0),
        };
        let (mut count, mut bytes) = (0usize, 0usize);
        let mut capped = false;
        // Whether the bytes at `at` cannot be a record: undecodable within
        // what was read, not merely cut off by the read limit.
        let corrupt = |rest: &[u8]| {
            let ran_out = match tlv_len(rest) {
                None => true,
                Some(l) => take_name(rest).is_some() && rest.len() < l + RECORD_TAIL,
            };
            whole || !ran_out
        };
        let mut torn = at == 0 && !buf.is_empty() && corrupt(&buf);
        if at > 0 {
            while at < buf.len() {
                let Some((rec, n)) = take_record(&buf[at..]) else {
                    torn = corrupt(&buf[at..]);
                    break;
                };
                if count >= SuspectMarks::RECORDS_PER_KEY
                    || bytes + n > SuspectMarks::RECORD_BYTES_PER_KEY
                    || budget.0 == 0
                    || n > budget.1
                {
                    capped = true;
                    break;
                }
                out.push((key.clone(), rec));
                at += n;
                count += 1;
                bytes += n;
                budget.0 -= 1;
                budget.1 -= n;
            }
        }
        if !torn {
            if capped || at < buf.len() || !whole {
                tracing::warn!(path = %path.display(), kept = count,
                    "first-verified records past the caps not loaded (nothing new of the key is recorded)");
            }
            return;
        }
        {
            tracing::warn!(path = %path.display(), offset = at, len = buf.len(),
                "first-verified records file cut at its first undecodable record (a torn append)");
            if let Err(e) = OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|f| f.set_len(at as u64))
            {
                tracing::warn!(path = %path.display(), error = %e,
                    "could not cut the first-verified records file");
            }
        }
    }

    /// Create `dir` (private) if missing; a new directory's entry is made
    /// durable in its parent.
    fn ensure_dir(dir: &Path) -> io::Result<()> {
        if dir.is_dir() {
            return Ok(());
        }
        secure_fs::create_private_dir_all(dir)?;
        match dir.parent() {
            Some(parent) => secure_fs::sync_dir(parent),
            None => Ok(()),
        }
    }

    fn open_append(&self, path: &Path, key: &Name) -> io::Result<(File, bool)> {
        Self::ensure_dir(&self.dir)?;
        Self::ensure_dir(&self.verified_dir())?;
        let mut opts = OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(secure_fs::PRIVATE_FILE_MODE);
        }
        let mut file = opts.open(path)?;
        let created = file.metadata()?.len() == 0;
        if created {
            file.write_all(&key.encode_to_tlv())?;
        }
        Ok((file, created))
    }
}

impl SuspectStore for PibSuspectStore {
    fn load(&self) -> Result<Stored, Refused> {
        let marks_path = self.marks_path();
        let marks = match std::fs::read(&marks_path) {
            Ok(buf) => decode_marks(&buf).ok_or_else(|| {
                failed(format!(
                    "the suspect marks file {} is corrupt; restore it from a backup, or remove \
                     it and mark the lost devices' keys again",
                    marks_path.display()
                ))
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(io_failed("read the suspect marks file", &marks_path, &e)),
        };
        let mut records = Vec::new();
        let dir = self.verified_dir();
        let mut budget = (SuspectMarks::RECORDS_MAX, SuspectMarks::RECORD_BYTES_MAX);
        match std::fs::read_dir(&dir) {
            Ok(entries) => {
                let mut paths: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_file())
                    .collect();
                paths.sort();
                for path in paths.iter().take(SuspectMarks::RECORD_KEYS_MAX) {
                    Self::load_records(path, &mut records, &mut budget);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(dir = %dir.display(), error = %e,
                    "first-verified records unreadable: none loaded (their packets may be refused later)");
            }
        }
        records.sort_by_key(|(_, r)| r.seq);
        Ok(Stored { marks, records })
    }

    fn put_marks(&self, marks: &[MarkEntry]) -> Result<(), Refused> {
        Self::ensure_dir(&self.dir).map_err(|e| io_failed("create", &self.dir, &e))?;
        let path = self.marks_path();
        secure_fs::write_private(&path, encode_marks(marks))
            .map_err(|e| io_failed("write the suspect marks file", &path, &e))
    }

    fn put_record(&self, key: &Name, rec: &FirstVerified) -> Result<(), Refused> {
        let path = self.records_path(key);
        let mut appending = self
            .appending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !appending.files.contains_key(&path) {
            let (file, created) = self
                .open_append(&path, key)
                .map_err(|e| io_failed("open the first-verified records file", &path, &e))?;
            appending.new_files |= created;
            appending.files.insert(path.clone(), file);
        }
        let file = appending.files.get_mut(&path).expect("inserted above");
        let before = file.metadata().map(|m| m.len());
        if let Err(e) = file.write_all(&encode_record(rec)) {
            // A short write: cut back to the last whole record and reopen
            // next time, so no later record follows the torn one.
            if let Ok(before) = before {
                let _ = file.set_len(before);
            }
            // The records appended before it are made durable now: the
            // dropped handle would leave them out of the next sync.
            if let Err(e) = file.sync_data() {
                tracing::warn!(path = %path.display(), error = %e,
                    "could not sync the first-verified records file after a short write");
            }
            appending.files.remove(&path);
            return Err(io_failed(
                "append to the first-verified records file",
                &path,
                &e,
            ));
        }
        Ok(())
    }

    fn sync_records(&self) -> Result<(), Refused> {
        let mut appending = self
            .appending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (path, file) in &appending.files {
            file.sync_data()
                .map_err(|e| io_failed("sync the first-verified records file", path, &e))?;
        }
        if appending.new_files {
            let dir = self.verified_dir();
            secure_fs::sync_dir(&dir)
                .map_err(|e| io_failed("sync the first-verified records directory", &dir, &e))?;
            appending.new_files = false;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_tlv_split_anywhere_is_not_whole() {
        let wire = "/a/b".parse::<Name>().unwrap().encode_to_tlv();
        assert_eq!(tlv_len(&wire), Some(wire.len()));
        for cut in 0..wire.len() {
            assert_eq!(tlv_len(&wire[..cut]), None);
        }
    }
}
