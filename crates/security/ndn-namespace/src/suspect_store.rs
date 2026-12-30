//! [`PibSuspectStore`]: the suspect marks and the first-verified record
//! (`ndn_security::SuspectMarks`, trust-context.md §6.7) in files under
//! `<pib>/suspect/`, in the octets of [`ndn_security::suspect_codec`]:
//!
//! - `marks`: rewritten whole (temp file, fsync, rename, directory fsync);
//! - `verified/<hex sha256(key Name TLV)>`: the key's `Name TLV`, then
//!   appended records; rewritten whole when some are removed.
//!
//! Records are appended without fsync
//! ([`SuspectStore::sync_records`] makes them durable); a records file is
//! cut at its first undecodable record (a torn append), with a log line, and
//! never makes [`SuspectStore::load`] refuse. An unreadable marks file does
//! (`FixLocal` 3): the host must then not run Data validation.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::secure_fs;
use ndn_security::suspect_codec::{
    RECORD_TAIL, decode_marks, encode_marks, encode_record, take_name, take_record, tlv_len,
};
use ndn_security::{FirstVerified, MarkEntry, Stored, SuspectMarks, SuspectStore};
use sha2::{Digest, Sha256};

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

    /// Every record, each with its signer's key name, and nothing changed: also while another
    /// process appends to them.
    pub fn records(&self) -> Vec<(Name, FirstVerified)> {
        self.read_all(false)
    }

    /// The keys marked as a lost device's, read alike.
    pub fn marks(&self) -> Result<Vec<MarkEntry>, Refused> {
        let path = self.marks_path();
        match std::fs::read(&path) {
            Ok(buf) => decode_marks(&buf).ok_or_else(|| {
                failed(format!(
                    "the suspect marks file {} is corrupt; restore it from a backup, or remove \
                     it and mark the lost devices' keys again",
                    path.display()
                ))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(io_failed("read the suspect marks file", &path, &e)),
        }
    }

    fn read_all(&self, cut: bool) -> Vec<(Name, FirstVerified)> {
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
                    Self::load_records(path, &mut records, &mut budget, cut);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(dir = %dir.display(), error = %e,
                    "first-verified records unreadable: none loaded (their packets may be refused later)");
            }
        }
        records.sort_by_key(|(_, r)| r.seq);
        records
    }

    /// The records of one file, with `cut` cutting it at its first undecodable record.
    /// Reading stops past the per-key caps and once `budget` (records and
    /// octets left in all, [`SuspectMarks`]' caps) is spent: what lies past
    /// them would not be kept, and is never read whole into memory.
    fn load_records(
        path: &Path,
        out: &mut Vec<(Name, FirstVerified)>,
        budget: &mut (usize, usize),
        cut: bool,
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
        if cut {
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
        let marks = self.marks()?;
        let records = self.read_all(true);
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

    /// Each key's file is written anew without them.
    fn remove_records(&self, gone: &[(Name, FirstVerified)]) -> Result<(), Refused> {
        let mut by: HashMap<&Name, HashSet<u64>> = HashMap::new();
        for (key, rec) in gone {
            by.entry(key).or_default().insert(rec.seq);
        }
        let mut appending = self
            .appending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (key, seqs) in by {
            let path = self.records_path(key);
            let mut records = Vec::new();
            let mut budget = (SuspectMarks::RECORDS_MAX, SuspectMarks::RECORD_BYTES_MAX);
            Self::load_records(&path, &mut records, &mut budget, true);
            let mut kept = key.encode_to_tlv().to_vec();
            for (_, rec) in records.iter().filter(|(_, r)| !seqs.contains(&r.seq)) {
                kept.extend_from_slice(&encode_record(rec));
            }
            appending.files.remove(&path);
            secure_fs::write_private(&path, kept)
                .map_err(|e| io_failed("write the first-verified records file", &path, &e))?;
        }
        Ok(())
    }
}
