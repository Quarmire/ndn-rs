//! The durable record of a self-certifying namespace adopted offline from an
//! introduction's lineage ([`crate::adopt_introduced`]): which versions were
//! taken without the network (each by the SHA-256 of its signed Data's wire),
//! and whether the confirmation by name ([`crate::confirm_lineage`]) found
//! another line.
//!
//! A mark is written, durably, right before the adoption it guards
//! (`adopt_introduced` calls its sink before the keyring takes the
//! namespace), so the namespace is never held offline without one. It is
//! removed only by comparing it first ([`crate::remove_offline_mark`]): a
//! confirmation of one adoption never clears the mark of a later one. A
//! contested mark stays while the namespace is held, until the person says
//! which line is theirs.

use ndn_packet::{Data, Name};

/// What one offline adoption took, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineMark {
    pub namespace: Name,
    /// The versions taken offline, version 1 first, strictly increasing
    /// (versions between may be absent, as a shortest lineage skips them):
    /// `(version, SHA-256 of the signed Data's wire)`. Never empty.
    pub taken: Vec<(u64, [u8; 32])>,
    /// Another line of the namespace was served, signed validly from the same
    /// versions before it, or from another version 1. Whoever holds an old root
    /// can make one, so what was taken stays in force; the person is told.
    pub contested: bool,
}

/// The first line of a mark file, naming its format.
const HEADER: &str = "ndn-offline-mark 1";

impl OfflineMark {
    /// The mark of taking `versions` (version 1 first) of `namespace`
    /// offline, not contested.
    pub fn taking<'a>(namespace: &Name, versions: impl IntoIterator<Item = &'a Data>) -> Self {
        Self {
            namespace: namespace.clone(),
            taken: versions
                .into_iter()
                .map(|d| (crate::context_update::version_of(d).unwrap_or(0), digest(d)))
                .collect(),
            contested: false,
        }
    }

    /// Whether `data` is the version this mark took at its version.
    pub fn took(&self, data: &Data) -> bool {
        let version = crate::context_update::version_of(data);
        self.taken
            .iter()
            .any(|(v, d)| Some(*v) == version && *d == digest(data))
    }

    /// This mark, recording that another line was found.
    pub fn contested(&self) -> Self {
        Self {
            contested: true,
            ..self.clone()
        }
    }

    /// The text kept on disk: a header, the namespace, the state, and one
    /// `v <version> <hex digest>` line per version taken.
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{HEADER}\nnamespace {}\nstate {}\n",
            self.namespace,
            if self.contested {
                "contested"
            } else {
                "unconfirmed"
            }
        );
        for (version, digest) in &self.taken {
            out.push_str(&format!("v {version} {}\n", hex(digest)));
        }
        out
    }

    /// Read [`encode`](Self::encode)'s text back; why not, when it is not
    /// one (a damaged mark is never taken as none: the caller fails closed).
    pub fn decode(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(format!(
                "not an offline mark (its first line is not {HEADER:?})"
            ));
        }
        let namespace = lines
            .next()
            .and_then(|l| l.strip_prefix("namespace "))
            .ok_or("no namespace line")?
            .parse::<Name>()
            .map_err(|e| format!("its namespace is no name: {e}"))?;
        let contested = match lines.next().and_then(|l| l.strip_prefix("state ")) {
            Some("unconfirmed") => false,
            // By older builds, which dropped the namespace then.
            Some("contested" | "forked") => true,
            other => return Err(format!("unknown state {other:?}")),
        };
        let mut taken = Vec::new();
        for line in lines {
            let mut parts = line.split(' ');
            let (Some("v"), Some(version), Some(digest), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(format!("unreadable version line {line:?}"));
            };
            let version: u64 = version
                .parse()
                .map_err(|e| format!("unreadable version in {line:?}: {e}"))?;
            let ordered = match taken.last() {
                None => version == 1,
                Some((before, _)) => version > *before,
            };
            if !ordered {
                return Err(format!(
                    "version {version} out of order: the versions taken are version 1 first, \
                     then strictly increasing"
                ));
            }
            taken.push((
                version,
                unhex(digest).ok_or_else(|| format!("unreadable digest in {line:?}"))?,
            ));
        }
        if taken.is_empty() {
            return Err("it names no version taken".into());
        }
        Ok(Self {
            namespace,
            taken,
            contested,
        })
    }
}

fn digest(data: &Data) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data.raw()).into()
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The durable record of a recovery from a file kit's own copy, nothing of
/// the namespace answering (recovery-kit.md §6.6): the kit's version
/// `v_kit` and the version the kit signed, `jumped_to` (`v_kit + 64`). On
/// the device that recovered, while it stands, a version of the namespace
/// fetched that is not of this line — one in `(v_kit, jumped_to)`, one past
/// the newest it holds, or one at a number it holds with other content — is
/// reported (`kit-line-diverged`, next step: recover again). It is removed
/// once another node serves this line's newest, or the person dismisses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitAloneMark {
    pub namespace: Name,
    pub v_kit: u64,
    pub jumped_to: u64,
}

/// The first line of a kit-alone mark file, naming its format.
const KIT_ALONE_HEADER: &str = "ndn-kit-alone-mark 1";

impl KitAloneMark {
    /// The text kept on disk: a header, the namespace, the two versions.
    pub fn encode(&self) -> String {
        format!(
            "{KIT_ALONE_HEADER}\nnamespace {}\nv_kit {}\njumped_to {}\n",
            self.namespace, self.v_kit, self.jumped_to
        )
    }

    /// Read [`encode`](Self::encode)'s text back; why not, when it is not
    /// one (a damaged mark is never taken as none).
    pub fn decode(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(KIT_ALONE_HEADER) {
            return Err(format!(
                "not a kit-alone mark (its first line is not {KIT_ALONE_HEADER:?})"
            ));
        }
        let mut field = |key: &str| {
            lines
                .next()
                .and_then(|l| l.strip_prefix(key))
                .and_then(|l| l.strip_prefix(' '))
                .map(str::to_owned)
                .ok_or_else(|| format!("no {key} line"))
        };
        let namespace = field("namespace")?
            .parse::<Name>()
            .map_err(|e| format!("its namespace is no name: {e}"))?;
        let number = |text: String, what: &str| {
            text.parse::<u64>()
                .map_err(|e| format!("unreadable {what}: {e}"))
        };
        let v_kit = number(field("v_kit")?, "v_kit")?;
        let jumped_to = number(field("jumped_to")?, "jumped_to")?;
        if jumped_to <= v_kit {
            return Err(format!("jumped_to {jumped_to} is not after v_kit {v_kit}"));
        }
        Ok(Self {
            namespace,
            v_kit,
            jumped_to,
        })
    }
}

pub(crate) fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_reads_back_as_written_and_a_damaged_one_is_refused() {
        let mark = OfflineMark {
            namespace: "/user/a".parse().unwrap(),
            taken: vec![(1, [1; 32]), (2, [2; 32])],
            contested: false,
        };
        assert_eq!(OfflineMark::decode(&mark.encode()).unwrap(), mark);
        let contested = mark.contested();
        assert_eq!(OfflineMark::decode(&contested.encode()).unwrap(), contested);
        let before = contested.encode().replace("contested", "forked");
        assert_eq!(OfflineMark::decode(&before).unwrap(), contested);
        assert!(OfflineMark::decode("/user/a").is_err());
        let gap = mark.encode().replace("v 2 ", "v 17 ");
        let read = OfflineMark::decode(&gap).unwrap();
        assert_eq!(read.taken.iter().map(|t| t.0).collect::<Vec<_>>(), [1, 17]);
        for (damaged, what) in [
            (mark.encode().replace("v 2 ", "v 1 "), "repeated"),
            (
                OfflineMark {
                    taken: vec![(1, [1; 32]), (17, [2; 32]), (5, [3; 32])],
                    ..mark.clone()
                }
                .encode(),
                "out of order",
            ),
            (mark.encode().replace("v 1 ", "v 0 "), "first not 1"),
        ] {
            assert!(OfflineMark::decode(&damaged).is_err(), "{what}");
        }
    }
}
