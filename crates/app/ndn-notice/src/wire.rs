//! M2's Names and wire (`0x087D`, `0x087F`; `docs/specs/notice.md`, Names and Wire).
//!
//! Odd types are critical, even ones reserved for additive skippable fields: an unknown even
//! field is skipped, and stays in the stored packet; an unknown odd one is `Upgrade` 96.
//! Every other fault of the shape is `FixRequest` 96, a Name the announcer may not list 97.

use std::collections::HashSet;

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};

use crate::refusal::{malformed, not_listable, upgrade};

/// `NOTICE`: a notice's whole Content.
pub const NOTICE: u64 = 0x087D;
/// `N_PREV`: the implicit digest of the device's notice before this one (32 octets).
pub const N_PREV: u64 = 0x087F;

/// The most Names one notice lists.
pub const NAMES_MAX: usize = 64;
/// The largest notice packet, in octets.
pub const NOTICE_MAX: usize = 8_000;
/// The longest device name, as a Name TLV, in octets.
pub const DEVICE_MAX: usize = 100;
/// The highest notice number.
pub const SEQ_MAX: u64 = 1 << 63;

const KW_NOTICE: &[u8] = b"ntc";
const KW_SYNC: &[u8] = b"sync";
const LISTED: [&[u8]; 4] = [b"obj", b"pol", b"acl", b"key"];

fn kw(w: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(w))
}

fn tlv_err(what: &str) -> impl Fn(ndn_tlv::TlvError) -> Refused + '_ {
    move |e| malformed(format_args!("{what} is not well-formed TLV ({e:?})"))
}

/// The id of `p`'s group.
pub fn gid_of(p: &PolicyId) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"ndn-notice/group/1");
    h.update(p.owner.encode_to_tlv());
    h.update(p.pid.encode_to_tlv());
    let mut gid = [0u8; 16];
    gid.copy_from_slice(&h.finalize()[..16]);
    gid
}

/// `p`'s sync group: `/<O>/32=sync/<gid>`.
pub fn group_of(p: &PolicyId) -> Name {
    p.owner
        .clone()
        .append_component(kw(KW_SYNC))
        .append(gid_of(p))
}

/// The version and the implicit digest a full name `…/162=<vd>/<digest>` names.
pub fn version_of(full: &Name) -> Option<(VersionName, [u8; 32])> {
    let (last, bare) = full.components().split_last()?;
    if last.typ != tlv_type::IMPLICIT_SHA256 {
        return None;
    }
    let digest = last.value.as_ref().try_into().ok()?;
    let v = VersionName::parse(Name::from_components(bare.iter().cloned())).ok()?;
    Some((v, digest))
}

/// One notice: number `seq` of `device` in the group `gid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub device: Name,
    pub gid: [u8; 16],
    pub seq: u64,
    /// The implicit digest of the device's notice `seq - 1`; `None` for the first.
    pub prev: Option<[u8; 32]>,
    /// The full names of the versions it announces, in order.
    pub names: Vec<Name>,
}

impl Notice {
    /// Where `device`'s notices of the group `gid` are: `/<D>/32=ntc/<gid>`.
    pub fn prefix_of(device: &Name, gid: &[u8; 16]) -> Name {
        device.clone().append_component(kw(KW_NOTICE)).append(gid)
    }

    /// The Name of `device`'s notice `seq` in the group `gid`.
    pub fn name_of(device: &Name, gid: &[u8; 16], seq: u64) -> Name {
        Self::prefix_of(device, gid).append_sequence_num(seq)
    }

    /// This notice's Name.
    pub fn name(&self) -> Name {
        Self::name_of(&self.device, &self.gid, self.seq)
    }

    /// The device, group and number a notice's Name gives.
    pub fn parse_name(name: &Name) -> Result<(Name, [u8; 16], u64), Refused> {
        let bad = |why: &str| malformed(format_args!("{name} is not a notice's Name: {why}"));
        let [device @ .., word, gid, seq] = name.components() else {
            return Err(bad("it is too short"));
        };
        if *word != kw(KW_NOTICE) {
            return Err(bad("it has no ntc keyword before its group and number"));
        }
        let gid = Some(gid)
            .filter(|g| g.typ == tlv_type::NAME_COMPONENT)
            .and_then(|g| g.value.as_ref().try_into().ok())
            .ok_or_else(|| bad("its group is not one generic component of 16 octets"))?;
        let n = seq
            .as_sequence_num()
            .filter(|n| (1..=SEQ_MAX).contains(n) && *seq == NameComponent::sequence_num(*n))
            .ok_or_else(|| bad("its last component is not a number from 1 to 2^63"))?;
        let device = Name::from_components(device.iter().cloned());
        check_device(&device).map_err(bad)?;
        Ok((device, gid, n))
    }

    /// The Content: one `NOTICE`.
    pub fn content(&self) -> Bytes {
        let mut v = TlvWriter::new();
        if let Some(d) = &self.prev {
            v.write_tlv(N_PREV, d);
        }
        for n in &self.names {
            v.write_raw(&n.encode_to_tlv());
        }
        let mut w = TlvWriter::new();
        w.write_tlv(NOTICE, &v.finish());
        w.finish()
    }

    /// Read a notice packet: its shape only. Who signed it, whether that device may announce,
    /// and what it may list ([`check_names`](Self::check_names)) are the caller's to check.
    pub fn decode(wire: &Bytes) -> Result<Notice, Refused> {
        if wire.len() > NOTICE_MAX {
            return Err(malformed(format_args!(
                "{} octets is over the {NOTICE_MAX} of a notice",
                wire.len()
            )));
        }
        let mut r = TlvReader::new(wire.clone());
        r.read_tlv().map_err(tlv_err("the packet"))?;
        if !r.is_empty() {
            return Err(malformed("octets follow the packet"));
        }
        let data = Data::decode(wire.clone())
            .map_err(|e| malformed(format_args!("the octets are not a Data packet ({e})")))?;
        let (device, gid, seq) = Self::parse_name(&data.name)?;

        let mut r = TlvReader::new(data.content().cloned().unwrap_or_default());
        let (t, v) = r.read_tlv().map_err(tlv_err("the Content"))?;
        if t != NOTICE || !r.is_empty() {
            return Err(malformed("the Content is not exactly one NOTICE"));
        }
        let (prev, names) = read_fields(v)?;
        if prev.is_some() == (seq == 1) {
            return Err(malformed(if seq == 1 {
                "the first notice of a device names one before it"
            } else {
                "a notice after the first does not name the one before it (N_PREV)"
            }));
        }
        Ok(Notice {
            device,
            gid,
            seq,
            prev,
            names,
        })
    }

    /// Whether a device of `person` may list these Names in the group of `owner`'s policy:
    /// full names of `obj`, `pol`, `acl` and `key` versions, never host-scoped; from anyone but
    /// `owner`, only `obj` versions of its own namespace.
    pub fn check_names(&self, person: &Name, owner: &Name) -> Result<(), Refused> {
        for n in &self.names {
            if n.is_host_scoped() {
                return Err(not_listable(n, "it is one host's own name"));
            }
            let Some((v, _)) = version_of(n) else {
                return Err(not_listable(n, "it is not a version's full name"));
            };
            if !LISTED.contains(&v.keyword()) {
                return Err(not_listable(
                    n,
                    "it is a capability, which nobody announces",
                ));
            }
            if person != owner && (v.keyword() != b"obj" || v.writer() != *person) {
                return Err(not_listable(
                    n,
                    format_args!("{person} announces only its own obj versions"),
                ));
            }
        }
        Ok(())
    }
}

/// Whether `d` may be a device name: a network name without keywords, of at most
/// [`DEVICE_MAX`] octets.
fn check_device(d: &Name) -> Result<(), &'static str> {
    if d.is_empty() {
        return Err("it names no device");
    }
    if d.is_host_scoped() {
        return Err("its device is one host's own name");
    }
    if d.components().iter().any(|c| c.typ == tlv_type::KEYWORD) {
        return Err("its device name has a keyword");
    }
    if d.encode_to_tlv().len() > DEVICE_MAX {
        return Err("its device name is over 100 octets");
    }
    Ok(())
}

/// `NOTICE`'s value: `N_PREV`, then the Names; even fields anywhere are skipped.
fn read_fields(v: Bytes) -> Result<(Option<[u8; 32]>, Vec<Name>), Refused> {
    let mut r = TlvReader::new(v);
    let mut prev = None;
    let mut names = Vec::new();
    while !r.is_empty() {
        let (t, v) = r.read_tlv().map_err(tlv_err("NOTICE"))?;
        match t {
            N_PREV if prev.is_none() && names.is_empty() => {
                prev = Some(
                    v.as_ref()
                        .try_into()
                        .map_err(|_| malformed("N_PREV is not 32 octets"))?,
                );
            }
            N_PREV => return Err(malformed("N_PREV is repeated, or follows a Name")),
            tlv_type::NAME => {
                if names.len() == NAMES_MAX {
                    return Err(malformed(format_args!(
                        "it lists more than {NAMES_MAX} Names"
                    )));
                }
                names.push(Name::decode(v).map_err(|_| malformed("a listed Name is not a Name"))?);
            }
            t if t & 1 == 0 => {}
            t => return Err(upgrade(t)),
        }
    }
    if names.is_empty() {
        return Err(malformed("it lists no Name"));
    }
    let mut seen = HashSet::with_capacity(names.len());
    if !names.iter().all(|n| seen.insert(n)) {
        return Err(malformed("it lists a Name twice"));
    }
    Ok((prev, names))
}
