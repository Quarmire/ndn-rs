//! NDNLPv2 PrefixAnnouncement — a **signed** object (a Data) by which a
//! producer announces a reachable name prefix, used by self-learning to install
//! a route.
//!
//! Wire format (NFD / ndn-cxx `PrefixAnnouncement` specification):
//! - Name: `/<announced-prefix>/32=PA/<version>[/<segment>]`
//! - `MetaInfo.ContentType`: `ContentType::PrefixAnn` (`5`)
//! - `Content`: mandatory `ExpirationPeriod` (TLV 109, NonNegativeInteger ms,
//!   must be `> 0`) and optional `ValidityPeriod` (TLV 0xFD containing
//!   `NotBefore` 0xFE and `NotAfter` 0xFF in 15-byte `YYYYMMDDTHHMMSS` UTC).
//!
//! The Data MUST be signature-/trust-validated before its route is acted on —
//! this type only parses and checks structural invariants; it does not verify.

use core::time::Duration;

use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter, varu64_size};

#[cfg(feature = "std")]
use crate::encode::DataBuilder;
use crate::meta_info::ContentType;
use crate::{Data, Name, NameComponent, PacketError, tlv_type};

/// NFD `ExpirationPeriod` TLV (`tlv-nfd.hpp` = 109), NonNegativeInteger ms.
const TLV_NFD_EXPIRATION_PERIOD: u64 = 109;
/// The `KeywordNameComponent` value identifying a PrefixAnnouncement
/// (ndn-cxx `PrefixAnnouncement::getKeywordComponent` = keyword `PA`).
const PA_KEYWORD: &[u8] = b"PA";
/// Length of canonical NDN ISO-8601 basic datetime (`YYYYMMDDTHHMMSS`).
const ISO_DATETIME_LEN: usize = 15;

/// A parsed PrefixAnnouncement. `data` is the signed object to validate.
pub struct PrefixAnnouncement {
    /// The announced (routable) prefix — the Data name minus the trailing
    /// `32=PA/<version>[/<segment>]` suffix.
    pub announced_prefix: Name,
    /// Mandatory non-zero route lifetime from `ExpirationPeriod` (TLV 109).
    pub expiration: Duration,
    /// Optional absolute `[not_before, not_after]` window in Unix seconds from
    /// `ValidityPeriod` (TLV 0xFD).
    pub validity: Option<(u64, u64)>,
    /// The signed announcement object; validate before installing the route.
    pub data: Data,
}

impl PrefixAnnouncement {
    /// Canonical Data name for an announcement of `prefix`:
    /// `/<prefix>/32=PA/v=<version>`.
    pub fn name_for(prefix: &Name, version: u64) -> Name {
        prefix
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(PA_KEYWORD)))
            .append_version(version)
    }

    /// Encode the Content payload carrying NFD's `ExpirationPeriod` TLV (109)
    /// in milliseconds.
    pub fn encode_content(expiration: Duration) -> Bytes {
        Self::encode_content_opt_validity(expiration, None)
    }

    /// Encode the Content payload carrying NFD's `ExpirationPeriod` (TLV 109)
    /// and an absolute `ValidityPeriod` (TLV 0xFD, Unix seconds
    /// `[not_before_secs, not_after_secs]`).
    pub fn encode_content_with_validity(
        expiration: Duration,
        not_before_secs: u64,
        not_after_secs: u64,
    ) -> Bytes {
        Self::encode_content_opt_validity(expiration, Some((not_before_secs, not_after_secs)))
    }

    fn encode_content_opt_validity(expiration: Duration, validity: Option<(u64, u64)>) -> Bytes {
        let ms = u64::try_from(expiration.as_millis()).unwrap_or(u64::MAX);
        let (buf, len) = encode_nni(ms);
        let exp_tlv = varu64_size(TLV_NFD_EXPIRATION_PERIOD) + varu64_size(len as u64) + len;
        let val_inner = if validity.is_some() {
            (varu64_size(tlv_type::NOT_BEFORE)
                + varu64_size(ISO_DATETIME_LEN as u64)
                + ISO_DATETIME_LEN)
                + (varu64_size(tlv_type::NOT_AFTER)
                    + varu64_size(ISO_DATETIME_LEN as u64)
                    + ISO_DATETIME_LEN)
        } else {
            0
        };
        let val_tlv = if validity.is_some() {
            varu64_size(tlv_type::VALIDITY_PERIOD) + varu64_size(val_inner as u64) + val_inner
        } else {
            0
        };
        let mut w = TlvWriter::with_capacity(exp_tlv + val_tlv);
        w.write_tlv(TLV_NFD_EXPIRATION_PERIOD, &buf[..len]);
        if let Some((nb, na)) = validity {
            let nb_iso = format_iso_secs(nb);
            let na_iso = format_iso_secs(na);
            w.write_varu64(tlv_type::VALIDITY_PERIOD);
            w.write_varu64(val_inner as u64);
            w.write_tlv(tlv_type::NOT_BEFORE, &nb_iso);
            w.write_tlv(tlv_type::NOT_AFTER, &na_iso);
        }
        w.finish()
    }

    /// Build an unsigned `DataBuilder` for `/<prefix>/32=PA/v=<version>` with
    /// `ContentType::PrefixAnn` (`5`) and `ExpirationPeriod = expiration`,
    /// ready for `SignWith::sign_with`.
    #[cfg(feature = "std")]
    pub fn data_builder(prefix: &Name, version: u64, expiration: Duration) -> DataBuilder {
        DataBuilder::new(
            Self::name_for(prefix, version),
            &Self::encode_content(expiration),
        )
        .content_type(ContentType::PrefixAnn)
    }

    /// Build an unsigned `DataBuilder` for `/<prefix>/32=PA/v=<version>` with
    /// `ContentType::PrefixAnn` (`5`), `ExpirationPeriod`, and an absolute
    /// `ValidityPeriod` (`[not_before_secs, not_after_secs]` in Unix seconds).
    #[cfg(feature = "std")]
    pub fn data_builder_with_validity(
        prefix: &Name,
        version: u64,
        expiration: Duration,
        not_before_secs: u64,
        not_after_secs: u64,
    ) -> DataBuilder {
        DataBuilder::new(
            Self::name_for(prefix, version),
            &Self::encode_content_with_validity(expiration, not_before_secs, not_after_secs),
        )
        .content_type(ContentType::PrefixAnn)
    }

    /// Parse PrefixAnnouncement wire bytes (a Data) and check structural NFD
    /// invariants (`ContentType::PrefixAnn`, trailing `32=PA/<version>[/<seg>]`,
    /// mandatory non-zero `ExpirationPeriod`, and well-formed `ValidityPeriod`
    /// if present). Does **not** verify the signature — the caller must
    /// validate `data` against its trust anchors before installing a route.
    pub fn decode(raw: Bytes) -> Result<Self, PacketError> {
        let data = Data::decode(raw)?;
        let content_type = data.meta_info().map(|m| m.content_type);
        if content_type != Some(ContentType::PrefixAnn) {
            return Err(PacketError::MalformedPacket(
                "PrefixAnnouncement: ContentType must be PrefixAnn (5)".into(),
            ));
        }

        let comps = data.name.components();
        // Match trailing `32=PA/<version>` or `32=PA/<version>/<segment>` (NFD spec).
        let pa_idx = comps
            .iter()
            .rposition(|c| c.typ == tlv_type::KEYWORD && c.value.as_ref() == PA_KEYWORD)
            .ok_or_else(|| {
                PacketError::MalformedPacket("PrefixAnnouncement: missing 'PA' keyword".into())
            })?;
        if pa_idx == 0 {
            return Err(PacketError::MalformedPacket(
                "PrefixAnnouncement: empty announced prefix".into(),
            ));
        }
        let trailing = comps.len() - pa_idx - 1;
        let shape_ok = match trailing {
            1 => comps[pa_idx + 1].typ == tlv_type::VERSION,
            2 => {
                comps[pa_idx + 1].typ == tlv_type::VERSION
                    && comps[pa_idx + 2].typ == tlv_type::SEGMENT
            }
            _ => false,
        };
        if !shape_ok {
            return Err(PacketError::MalformedPacket(
                "PrefixAnnouncement: name must end with 32=PA/<version>[/<segment>]".into(),
            ));
        }

        let announced_prefix = Name::from_components(comps[..pa_idx].iter().cloned());
        let content = data.content().ok_or_else(|| {
            PacketError::MalformedPacket("PrefixAnnouncement: missing Content".into())
        })?;
        let (expiration, validity) = parse_pa_content(content)?;
        Ok(Self {
            announced_prefix,
            expiration,
            validity,
            data,
        })
    }
}

fn encode_nni(val: u64) -> ([u8; 8], usize) {
    if val <= 0xFF {
        ([val as u8, 0, 0, 0, 0, 0, 0, 0], 1)
    } else if val <= 0xFFFF {
        let b = (val as u16).to_be_bytes();
        ([b[0], b[1], 0, 0, 0, 0, 0, 0], 2)
    } else if val <= 0xFFFF_FFFF {
        let b = (val as u32).to_be_bytes();
        ([b[0], b[1], b[2], b[3], 0, 0, 0, 0], 4)
    } else {
        (val.to_be_bytes(), 8)
    }
}

fn parse_pa_content(content: &Bytes) -> Result<(Duration, Option<(u64, u64)>), PacketError> {
    let mut r = TlvReader::new(content.clone());
    let mut expiration: Option<Duration> = None;
    let mut validity: Option<(u64, u64)> = None;
    while !r.is_empty() {
        let (typ, val) = r.read_tlv().map_err(|_| {
            PacketError::MalformedPacket("PrefixAnnouncement: truncated Content TLV".into())
        })?;
        match typ {
            TLV_NFD_EXPIRATION_PERIOD => {
                if expiration.is_some() {
                    return Err(PacketError::MalformedPacket(
                        "PrefixAnnouncement: duplicate ExpirationPeriod".into(),
                    ));
                }
                let ms = crate::decode_nni(&val)?;
                if ms == 0 {
                    return Err(PacketError::MalformedPacket(
                        "PrefixAnnouncement: ExpirationPeriod must be > 0".into(),
                    ));
                }
                expiration = Some(Duration::from_millis(ms));
            }
            t if t == tlv_type::VALIDITY_PERIOD => {
                if validity.is_some() {
                    return Err(PacketError::MalformedPacket(
                        "PrefixAnnouncement: duplicate ValidityPeriod".into(),
                    ));
                }
                validity = Some(parse_validity_period(val)?);
            }
            _ => {
                if crate::is_critical_tlv_type(typ) {
                    return Err(PacketError::MalformedPacket(
                        "PrefixAnnouncement: unknown critical TLV in Content".into(),
                    ));
                }
            }
        }
    }
    let expiration = expiration.ok_or_else(|| {
        PacketError::MalformedPacket("PrefixAnnouncement: missing ExpirationPeriod".into())
    })?;
    Ok((expiration, validity))
}

fn parse_validity_period(val: Bytes) -> Result<(u64, u64), PacketError> {
    let mut r = TlvReader::new(val);
    let mut not_before: Option<u64> = None;
    let mut not_after: Option<u64> = None;
    while !r.is_empty() {
        let (typ, v) = r.read_tlv().map_err(|_| {
            PacketError::MalformedPacket("PrefixAnnouncement: malformed ValidityPeriod".into())
        })?;
        match typ {
            t if t == tlv_type::NOT_BEFORE => {
                not_before = Some(parse_iso_secs(&v).ok_or_else(|| {
                    PacketError::MalformedPacket("PrefixAnnouncement: invalid NotBefore".into())
                })?);
            }
            t if t == tlv_type::NOT_AFTER => {
                not_after = Some(parse_iso_secs(&v).ok_or_else(|| {
                    PacketError::MalformedPacket("PrefixAnnouncement: invalid NotAfter".into())
                })?);
            }
            _ => {
                return Err(PacketError::MalformedPacket(
                    "PrefixAnnouncement: unexpected TLV inside ValidityPeriod".into(),
                ));
            }
        }
    }
    match (not_before, not_after) {
        (Some(nb), Some(na)) if nb <= na => Ok((nb, na)),
        _ => Err(PacketError::MalformedPacket(
            "PrefixAnnouncement: invalid ValidityPeriod bounds".into(),
        )),
    }
}

fn format_iso_secs(secs: u64) -> [u8; ISO_DATETIME_LEN] {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = (rem / 3600) as u32;
    let mi = ((rem % 3600) / 60) as u32;
    let s = (rem % 60) as u32;
    let (y, mo, d) = civil_from_days(days);
    let mut out = [b'0'; ISO_DATETIME_LEN];
    write_digits(&mut out[0..4], y);
    write_digits(&mut out[4..6], mo);
    write_digits(&mut out[6..8], d);
    out[8] = b'T';
    write_digits(&mut out[9..11], h);
    write_digits(&mut out[11..13], mi);
    write_digits(&mut out[13..15], s);
    out
}

fn parse_iso_secs(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != ISO_DATETIME_LEN || bytes[8] != b'T' {
        return None;
    }
    let y = read_digits(&bytes[0..4])?;
    let mo = read_digits(&bytes[4..6])?;
    let d = read_digits(&bytes[6..8])?;
    let h = read_digits(&bytes[9..11])?;
    let mi = read_digits(&bytes[11..13])?;
    let s = read_digits(&bytes[13..15])?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let days = days_from_civil(y as i64, mo as i64, d as i64);
    if days < 0 || civil_from_days(days) != (y, mo, d) {
        return None;
    }
    Some(days as u64 * 86_400 + h as u64 * 3600 + mi as u64 * 60 + s as u64)
}

fn write_digits(dst: &mut [u8], mut v: u32) {
    for b in dst.iter_mut().rev() {
        *b = b'0' + (v % 10) as u8;
        v /= 10;
    }
}

fn read_digits(src: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for &b in src {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
    }
    Some(v)
}

/// Howard Hinnant's civil-from-days algorithm (UTC, proleptic Gregorian).
fn civil_from_days(z: i64) -> (u32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) as u64 + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::NameComponent;
    use crate::encode::DataBuilder;

    #[test]
    fn decodes_announced_prefix_expiration_and_validity() {
        let announced: Name = "/home/bob/notes".parse().unwrap();
        let exp = Duration::from_secs(3600);
        let nb = 1_700_000_000u64;
        let na = nb + 3600;
        let wire = PrefixAnnouncement::data_builder_with_validity(&announced, 7, exp, nb, na)
            .sign_digest_sha256();
        let pa = PrefixAnnouncement::decode(wire).expect("decode");
        assert_eq!(pa.announced_prefix, announced);
        assert_eq!(pa.expiration, exp);
        assert_eq!(pa.validity, Some((nb, na)));
        assert_eq!(
            pa.data.meta_info().map(|m| m.content_type),
            Some(ContentType::PrefixAnn)
        );
        assert_eq!(*pa.data.name, PrefixAnnouncement::name_for(&announced, 7));
    }

    #[test]
    fn rejects_non_prefix_ann_content_type_missing_expiration_or_bad_shape() {
        let announced: Name = "/app/svc".parse().unwrap();
        // Wrong ContentType (Blob instead of PrefixAnn = 5)
        let blob = DataBuilder::new(
            PrefixAnnouncement::name_for(&announced, 1),
            &PrefixAnnouncement::encode_content(Duration::from_secs(60)),
        )
        .sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(blob).is_err());

        // Missing ExpirationPeriod (empty content)
        let empty = DataBuilder::new(PrefixAnnouncement::name_for(&announced, 1), b"")
            .content_type(ContentType::PrefixAnn)
            .sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(empty).is_err());

        // Zero ExpirationPeriod
        let zero =
            PrefixAnnouncement::data_builder(&announced, 1, Duration::ZERO).sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(zero).is_err());

        // Non-standard 3-byte NNI for ExpirationPeriod
        let mut bad_nni = TlvWriter::new();
        bad_nni.write_tlv(TLV_NFD_EXPIRATION_PERIOD, &[0x01, 0x02, 0x03]);
        let bad_nni_data = DataBuilder::new(
            PrefixAnnouncement::name_for(&announced, 1),
            &bad_nni.finish(),
        )
        .content_type(ContentType::PrefixAnn)
        .sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(bad_nni_data).is_err());

        // Bad trailing shape (/app/svc/32=PA/extra instead of 32=PA/<version>)
        let bad_name = announced
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(PA_KEYWORD)))
            .append("not-a-version");
        let bad_shape = DataBuilder::new(
            bad_name,
            &PrefixAnnouncement::encode_content(Duration::from_secs(60)),
        )
        .content_type(ContentType::PrefixAnn)
        .sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(bad_shape).is_err());

        // Invalid calendar rollover date (Feb 31) must be rejected
        assert!(parse_iso_secs(b"20270231T000000").is_none());

        // Inverted ValidityPeriod (not_before > not_after)
        let inverted = PrefixAnnouncement::data_builder_with_validity(
            &announced,
            1,
            Duration::from_secs(60),
            2_000_000_000,
            1_900_000_000,
        )
        .sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(inverted).is_err());

        // Missing PA keyword
        let no_kw = DataBuilder::new(crate::name!("/app/svc/data"), b"x")
            .content_type(ContentType::PrefixAnn)
            .sign_digest_sha256();
        assert!(PrefixAnnouncement::decode(no_kw).is_err());
    }
}
