use crate::hub::{HubCode, HubCodeError, HubContact, HubProof, HubSide};

fn code() -> HubCode {
    HubCode {
        key: std::array::from_fn(|i| i as u8),
        contacts: vec![
            HubContact::Address("203.0.113.7:4433".parse().unwrap()),
            HubContact::Host("hub.example.org".into(), 4433),
        ],
        secret: [0xA5; 16],
    }
}

/// Fields with a right checksum, whatever they are.
fn text(fields: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let sum = Sha256::new()
        .chain_update(b"ndn-hub/1 code")
        .chain_update(fields)
        .finalize();
    let all = [fields, &sum[..4]].concat();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(all);
    format!("ndn-hub:{b64}")
}

/// The fields of [`code`], octet for octet: what another implementation writes.
fn fields() -> Vec<u8> {
    let mut f = vec![0xFD, 0x05, 0xB0, 32];
    f.extend(0..32u8);
    f.extend([0xFD, 0x05, 0xB2, 7, 2, 203, 0, 113, 7, 0x11, 0x51]);
    f.extend([0xFD, 0x08, 0x57, 17, 0x11, 0x51]);
    f.extend(b"hub.example.org");
    f.extend([0xFD, 0x08, 0x55, 16]);
    f.extend([0xA5; 16]);
    f
}

#[test]
fn a_code_reads_as_it_was_written_also_where_a_terminal_broke_the_line() {
    let line = code().encode().unwrap();
    assert_eq!(*line, text(&fields()));
    assert_eq!(HubCode::parse(&line, false).unwrap(), code());
    let (a, b) = line.split_at(50);
    let broken = format!("  {a}\n   {b}\r\n");
    assert_eq!(HubCode::parse(&broken, false).unwrap(), code());
}

#[test]
fn a_changed_or_shortened_code_is_refused_and_not_repeated() {
    let line = code().encode().unwrap();
    for at in 8..line.len() {
        let cut = &line[..at];
        assert_eq!(HubCode::parse(cut, true), Err(HubCodeError::Damaged));
        let other = if line.as_bytes()[at] == b'A' {
            "B"
        } else {
            "A"
        };
        let mut changed = line.to_string();
        changed.replace_range(at..=at, other);
        let e = HubCode::parse(&changed, true).unwrap_err();
        assert_eq!(e, HubCodeError::Damaged);
        assert!(!e.to_string().contains(&changed[8..30]));
    }
    assert!(
        !format!("{:?}", code()).contains("165"),
        "the secret is not shown"
    );
}

/// It is no pairing code and no invitation, and they are none of it.
#[test]
fn it_reads_as_no_other_code() {
    use crate::{ShortCode, ShortError};
    let line = code().encode().unwrap();
    assert_eq!(ShortCode::parse(&line, true), Err(ShortError::Device));
    for other in [
        "",
        "/alice/CA 192.0.2.7:4433 abandon",
        "ndn-trust://invite/abc",
    ] {
        assert!(!HubCode::is_one(other));
        assert_eq!(HubCode::parse(other, true), Err(HubCodeError::Kind));
    }
}

#[test]
fn an_unknown_part_is_passed_over_or_says_to_update() {
    let mut even = fields();
    even.extend([0xFD, 0x08, 0x5E, 1, 0]);
    assert_eq!(HubCode::parse(&text(&even), false).unwrap(), code());
    let mut odd = fields();
    odd.extend([0xFD, 0x08, 0x5F, 1, 0]);
    let newer = HubCode::parse(&text(&odd), false);
    assert_eq!(newer, Err(HubCodeError::Newer));
}

/// A pasted code makes this device dial nothing of its own machine, and look up nothing that is
/// an address in disguise.
#[test]
fn only_what_may_be_dialled_is_kept() {
    let with = |c: &str| {
        let contacts = vec![c.parse::<HubContact>()?];
        HubCode { contacts, ..code() }.encode()
    };
    for bad in [
        "203.0.113.7",
        "203.0.113.7:0",
        "0.0.0.0:4433",
        "hub.example.org",
        "hub.example.org:0",
        "203.0.113:4433",
        "0x7f000001:4433",
        "2130706433:4433",
        "a b:4433",
        "-a.org:4433",
        "a..org:4433",
        ":4433",
        "/alice:4433",
    ] {
        assert_eq!(with(bad), Err(HubCodeError::Contact), "{bad}");
    }
    let own = with("127.0.0.1:4433").unwrap();
    assert_eq!(HubCode::parse(&own, false), Err(HubCodeError::Contact));
    assert!(HubCode::parse(&own, true).is_ok());
}

#[test]
fn a_proof_is_good_for_its_connection_and_side_alone() {
    let (s, a, b, c) = ([1; 16], [2; 32], [3; 32], [4; 32]);
    let here = HubProof::new(&s, &a, &b, &c);
    let mine = here.made_by(HubSide::Dials);
    assert!(here.is_by(HubSide::Dials, &mine));
    assert!(
        !here.is_by(HubSide::Waits, &mine),
        "sent back as the server's"
    );
    assert!(!here.is_by(HubSide::Dials, &mine[..31]) && !here.is_by(HubSide::Dials, &[]));
    for (s, a, b, c) in [
        ([9; 16], a, b, c),
        (s, [9; 32], b, c),
        (s, a, [9; 32], c),
        (s, a, b, [9; 32]),
        (s, b, a, c),
    ] {
        assert!(!HubProof::new(&s, &a, &b, &c).is_by(HubSide::Dials, &mine));
    }
}
