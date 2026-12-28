//! Every boundary of the message format: the iterator the tests read a frame with and
//! `parse_into`, which the receiver uses, must agree on the messages, their charges, what shares
//! the frame and the exact refusal, and each case states the outcome the format gives it.

use std::collections::BTreeSet;

use bytes::Bytes;

use super::*;
use crate::limits::MESSAGE_DEFAULT;

/// What a frame is given to the readers as: its plaintext, the sequence of its first message, the
/// count its header says and the limit of a payload.
#[derive(Clone, Debug)]
struct Input {
    plain: Vec<u8>,
    seq0: u64,
    count: usize,
    max_message: usize,
}

/// The reader through the iterator: the messages and the error it ended with. The
/// frame is the `Bytes` the payloads and names are slices of, or copies out of.
fn by_iterator(input: &Input, frame: &Bytes) -> (Vec<ReadMessage>, Option<MessageError>) {
    let mut got = Vec::new();
    for next in Messages::new(frame.clone(), input.seq0, input.count, input.max_message) {
        match next {
            Ok(m) => got.push(m),
            Err(e) => return (got, Some(e)),
        }
    }
    (got, None)
}

/// The reader as the receiver uses it: `parse_into`, then each message with its name.
fn by_parse_into(input: &Input, frame: &Bytes) -> (Vec<ReadMessage>, Option<MessageError>) {
    let (mut messages, mut names) = (Vec::new(), Vec::new());
    let result = Messages::new(frame.clone(), input.seq0, input.count, input.max_message)
        .parse_into(&mut messages, &mut names);
    let got = messages
        .iter()
        .map(|m| ReadMessage::of(m, &names))
        .collect();
    (got, result.err())
}

/// Whether `part` is a slice of `frame` (a copy is not): what a sharing rule decides. An empty
/// part has no octets to point at and is neither.
fn sharing(frame: &Bytes, part: &Bytes) -> bool {
    !part.is_empty() && frame.as_ptr_range().contains(&part.as_ptr())
}

/// The outcome of a frame as a label: `Ok`, the refusal's variant, and for a truncation the
/// field the frame ended in (`Truncated:payload length`).
fn label(error: Option<&MessageError>) -> String {
    let variant = match error {
        None => "Ok",
        Some(MessageError::Truncated { what }) => return format!("Truncated:{what}"),
        Some(MessageError::Flags { .. }) => "Flags",
        Some(MessageError::NameId { .. }) => "NameId",
        Some(MessageError::NameTooLong { .. }) => "NameTooLong",
        Some(MessageError::TooLarge { .. }) => "TooLarge",
        Some(MessageError::Overflow { .. }) => "Overflow",
        Some(MessageError::Count { .. }) => "Count",
        Some(MessageError::Trailing { .. }) => "Trailing",
        Some(MessageError::Padding { .. }) => "Padding",
        Some(MessageError::OriginalSequence { .. }) => "OriginalSequence",
        Some(MessageError::NamesNotEmpty { .. }) => "NamesNotEmpty",
        Some(MessageError::Fragment { .. }) => "Fragment",
    };
    variant.to_owned()
}

fn hex_octets(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A varint's value and the octets it is written in (1, 2, 4 or 8). The writer writes the
/// shortest; the reader accepts any (RFC 9000 §16).
#[derive(Clone, Copy)]
struct V(u64, usize);

/// `value` in the shortest form.
fn v(value: u64) -> V {
    V(value, varint::len(value).expect("a varint's value"))
}

/// `value` in exactly `width` octets (it must fit).
fn wide(value: u64, width: usize) -> V {
    assert!(
        varint::len(value).is_some_and(|shortest| shortest <= width),
        "{value} does not fit {width} octets"
    );
    V(value, width)
}

fn put(buf: &mut Vec<u8>, V(value, width): V) {
    match width {
        1 => buf.push(value as u8),
        2 => buf.extend_from_slice(&(0x4000 | value as u16).to_be_bytes()),
        4 => buf.extend_from_slice(&(0x8000_0000 | value as u32).to_be_bytes()),
        8 => buf.extend_from_slice(&(0xc000_0000_0000_0000 | value).to_be_bytes()),
        _ => unreachable!("a varint is 1, 2, 4 or 8 octets"),
    }
}

/// The fields of a message that are varints.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Original,
    NameId,
    NameLen,
    Len,
}

impl Field {
    /// What a truncation inside the field is called by the reader.
    fn what(self) -> &'static str {
        match self {
            Field::Original => "original sequence",
            Field::NameId => "name id",
            Field::NameLen => "name length",
            Field::Len => "payload length",
        }
    }
}

/// One message written field by field, each varint in the form the case names and each length as
/// the case says it, whether or not the octets are there: what a writer would not write and a key
/// holder or a bit error can.
#[derive(Clone)]
struct Raw {
    flags: u8,
    original: V,
    name_id: V,
    name_len: V,
    name: Vec<u8>,
    len: V,
    payload: Vec<u8>,
}

impl Raw {
    /// A valid bare message of name id 1 and an empty payload.
    fn new() -> Raw {
        Raw {
            flags: 0,
            original: v(0),
            name_id: v(1),
            name_len: v(0),
            name: Vec::new(),
            len: v(0),
            payload: Vec::new(),
        }
    }

    /// A payload of `n` octets, said and present.
    fn payload(mut self, n: usize) -> Raw {
        self.len = v(n as u64);
        self.payload = vec![0x5a; n];
        self
    }

    /// A payload of `n` octets said, none present.
    fn says(mut self, n: u64) -> Raw {
        self.len = v(n);
        self.payload = Vec::new();
        self
    }

    /// A name of `n` octets, said and present.
    fn named(mut self, n: usize) -> Raw {
        self.flags |= NAMED;
        self.name_len = v(n as u64);
        self.name = vec![0x41; n];
        self
    }

    fn replayed(mut self, original: V) -> Raw {
        self.flags |= REPLAYED;
        self.original = original;
        self
    }

    fn id(mut self, id: V) -> Raw {
        self.name_id = id;
        self
    }

    fn with_name_len(mut self, len: V) -> Raw {
        self.name_len = len;
        self
    }

    fn with_len(mut self, len: V) -> Raw {
        self.len = len;
        self
    }

    /// The message, in the wire order. With `cut` the message ends one octet short of the end of
    /// that field's varint (so the field is cut inside its own octets) and nothing follows.
    fn write_cut(&self, buf: &mut Vec<u8>, cut: Option<Field>) {
        buf.push(self.flags);
        let field = |buf: &mut Vec<u8>, which: Field, value: V| {
            put(buf, value);
            if cut == Some(which) {
                buf.pop();
                true
            } else {
                false
            }
        };
        if self.flags & REPLAYED != 0 && field(buf, Field::Original, self.original) {
            return;
        }
        if field(buf, Field::NameId, self.name_id) {
            return;
        }
        if self.flags & NAMED != 0 {
            if field(buf, Field::NameLen, self.name_len) {
                return;
            }
            buf.extend_from_slice(&self.name);
        }
        if field(buf, Field::Len, self.len) {
            return;
        }
        buf.extend_from_slice(&self.payload);
    }
}

fn frame(messages: &[Raw]) -> Vec<u8> {
    let mut buf = Vec::new();
    for m in messages {
        m.write_cut(&mut buf, None);
    }
    buf
}

/// `plain` padded with PAD and zeros to exactly `total` octets.
fn padded_to(mut plain: Vec<u8>, total: usize) -> Vec<u8> {
    assert!(
        plain.len() < total,
        "{} octets leave no room to pad to {total}",
        plain.len()
    );
    plain.push(PAD);
    plain.resize(total, 0);
    plain
}

/// The outcomes reached and the payloads and names seen as shared and as copied.
#[derive(Default, Debug)]
struct Table {
    labels: BTreeSet<String>,
    shared: usize,
    copied: usize,
    names_shared: usize,
    names_copied: usize,
}

const SEQ0: u64 = 10;

impl Table {
    fn case(&mut self, what: &str, plain: Vec<u8>, seq0: u64, count: usize, mm: usize, want: &str) {
        let input = Input {
            plain,
            seq0,
            count,
            max_message: mm,
        };
        let frame = Bytes::from(input.plain.clone());
        let (got, error) = by_parse_into(&input, &frame);
        assert_eq!(
            label(error.as_ref()),
            want,
            "{what}: {:02x?} (seq0 {seq0}, count {count}, limit {mm})",
            input.plain
        );
        let iterated = by_iterator(&input, &frame);
        assert_eq!(iterated, (got.clone(), error), "{what}: the two readers");
        for (m, i) in got.iter().zip(&iterated.0) {
            let shared = sharing(&frame, &m.payload);
            assert_eq!(shared, sharing(&frame, &i.payload), "{what}");
            if shared {
                self.shared += 1;
            } else if !m.payload.is_empty() {
                self.copied += 1;
            }
            if let Some(name) = m.name.as_ref().filter(|n| !n.is_empty()) {
                let shared = sharing(&frame, name);
                assert_eq!(shared, frame.len() <= SHARE_FRAME_MAX, "{what}: the name");
                if shared {
                    self.names_shared += 1;
                } else {
                    self.names_copied += 1;
                }
            }
        }
        self.labels.insert(want.to_owned());
    }

    /// `m` as one frame at `SEQ0`, one message counted, limit `mm`.
    fn one(&mut self, what: &str, m: Raw, mm: usize, want: &str) {
        self.case(what, frame(&[m]), SEQ0, 1, mm, want);
    }
}

/// Octet by octet, what the golden frame cut after `p` octets ends in. The first message is
/// `00 01 05 'hello'`, the second `01 02 03 <name of 3> 06 'world!'`.
fn golden_prefix_want(p: usize) -> &'static str {
    match p {
        0 | 8 => "Truncated:flags",
        1 | 9 => "Truncated:name id",
        2 | 14 => "Truncated:payload length",
        10 => "Truncated:name length",
        11..=13 => "Truncated:name",
        3..=7 | 15..=20 => "Truncated:payload",
        21 => "Ok",
        _ => unreachable!("the golden frame has 21 octets"),
    }
}

#[test]
fn every_boundary_of_the_format_reads_and_refuses_as_stated() {
    let mut t = Table::default();
    let mm = 64;

    // 1. Every prefix of each golden plaintext.
    let g1 = hex_octets("00010568656c6c6f01020308016106776f726c6421");
    assert_eq!(g1.len(), 21);
    for p in 0..=g1.len() {
        t.case(
            &format!("golden 1 cut at {p}"),
            g1[..p].to_vec(),
            0x1122_3344_5566_7788,
            2,
            MESSAGE_DEFAULT,
            golden_prefix_want(p),
        );
    }
    let g2 = [0, 1, 0, PAD, 0, 0, 0, 0, 0, 0];
    for p in 0..=g2.len() {
        let want = match p {
            0 => "Truncated:flags",
            1 => "Truncated:name id",
            2 => "Truncated:payload length",
            _ => "Ok",
        };
        let what = format!("golden 2 cut at {p}");
        t.case(&what, g2[..p].to_vec(), 7, 1, MESSAGE_DEFAULT, want);
    }

    // 2. The count of the header against the messages held: n - 1, n and n + 1, with and without
    //    padding after the last.
    let three = frame(&[
        Raw::new().payload(3),
        Raw::new().named(5).payload(0),
        Raw::new().id(v(9)).payload(60),
    ]);
    let with = |tail: &[u8]| [&three[..], tail].concat();
    let padded = with(&[PAD, 0, 0, 0, 0]);
    for (plain, count, want) in [
        (&three, 2, "Trailing"),
        (&three, 3, "Ok"),
        (&three, 4, "Truncated:flags"),
        (&padded, 2, "Trailing"),
        (&padded, 3, "Ok"),
        (&padded, 4, "Count"),
        (&padded, 5, "Count"),
    ] {
        let what = format!("{} octets, count {count}", plain.len());
        t.case(&what, plain.clone(), SEQ0, count, MESSAGE_DEFAULT, want);
    }
    for (what, plain, count, want) in [
        ("nothing, none counted", Vec::new(), 0, "Ok"),
        ("nothing, one counted", Vec::new(), 1, "Truncated:flags"),
        ("one, none counted", frame(&[Raw::new()]), 0, "Trailing"),
        ("non-zero padding", with(&[PAD, 0, 1, 0]), 3, "Padding"),
        ("PAD and a bit at the end", with(&[PAD | 1]), 3, "Trailing"),
        ("PAD and a bit for a message", with(&[PAD | 1]), 4, "Flags"),
    ] {
        t.case(what, plain, SEQ0, count, mm, want);
    }

    // 3. A payload at the limit, whether its octets are there or not (the limit is judged before
    //    the octets are looked for).
    for (len, want) in [
        (0, "Ok"),
        (63, "Ok"),
        (64, "Ok"),
        (65, "TooLarge"),
        (66, "TooLarge"),
    ] {
        t.one(&format!("payload {len}"), Raw::new().payload(len), mm, want);
    }
    t.one("65 said, none there", Raw::new().says(65), mm, "TooLarge");
    t.one(
        "64 said, 63 there",
        Raw::new().payload(63).with_len(v(64)),
        mm,
        "Truncated:payload",
    );
    t.one("0 limit, 0 payload", Raw::new(), 0, "Ok");
    t.one("0 limit, 1 payload", Raw::new().payload(1), 0, "TooLarge");
    // The limit is clamped to MESSAGE_MAX, whatever the caller gave.
    let max = MESSAGE_MAX as u64;
    for limit in [MESSAGE_MAX, MESSAGE_MAX + 1, usize::MAX] {
        t.one(
            "MESSAGE_MAX said, none there",
            Raw::new().says(max),
            limit,
            "Truncated:payload",
        );
        t.one(
            "MESSAGE_MAX + 1 said",
            Raw::new().says(max + 1),
            limit,
            "TooLarge",
        );
    }

    // 4. The name's length, and its octets cut.
    for (len, want) in [
        (0, "Ok"),
        (1, "Ok"),
        (254, "Ok"),
        (255, "Ok"),
        (256, "NameTooLong"),
        (257, "NameTooLong"),
    ] {
        t.one(
            &format!("name of {len}"),
            Raw::new().named(len).payload(2),
            mm,
            want,
        );
    }
    t.one(
        "256 said, 255 there",
        Raw::new().named(255).with_name_len(v(256)),
        mm,
        "NameTooLong",
    );
    let mut short_name = frame(&[Raw::new().named(255)]);
    short_name.truncate(short_name.len() - 2);
    t.case(
        "255 said, 254 there",
        short_name,
        SEQ0,
        1,
        mm,
        "Truncated:name",
    );

    // 5. Name ids; the id is judged before the name length is read.
    for (id, want) in [
        (0, "NameId"),
        (1, "Ok"),
        (4095, "Ok"),
        (4096, "Ok"),
        (4097, "NameId"),
        (varint::MAX, "NameId"),
    ] {
        t.one(
            &format!("name id {id}"),
            Raw::new().id(v(id)).payload(1),
            mm,
            want,
        );
    }
    t.case("id 0 at the end", vec![NAMED, 0], SEQ0, 1, mm, "NameId");
    t.case(
        "id 4097 at the end",
        vec![NAMED, 0x50, 0x01],
        SEQ0,
        1,
        mm,
        "NameId",
    );

    // 6. The original sequence against the message's own, in the first message of a frame and the
    //    second, and judged before what follows it is read.
    for (seq0, original, want) in [
        (SEQ0, SEQ0 - 1, "Ok"),
        (SEQ0, SEQ0, "OriginalSequence"),
        (SEQ0, SEQ0 + 1, "OriginalSequence"),
        (SEQ0, 0, "Ok"),
        (SEQ0, varint::MAX, "OriginalSequence"),
        (0, 0, "OriginalSequence"),
        (1, 0, "Ok"),
        (1, 1, "OriginalSequence"),
    ] {
        t.case(
            &format!("replayed {original} at seq {seq0}"),
            frame(&[Raw::new().payload(1).replayed(v(original))]),
            seq0,
            1,
            mm,
            want,
        );
    }
    for (original, want) in [
        (SEQ0 - 1, "Ok"),
        (SEQ0, "Ok"),
        (SEQ0 + 1, "OriginalSequence"),
        (SEQ0 + 2, "OriginalSequence"),
    ] {
        t.case(
            &format!("second message, replayed {original}"),
            frame(&[
                Raw::new().payload(1),
                Raw::new().payload(1).replayed(v(original)),
            ]),
            SEQ0,
            2,
            mm,
            want,
        );
    }
    for (original, id_zero, at_end) in [
        (SEQ0, "OriginalSequence", "OriginalSequence"),
        (SEQ0 - 1, "NameId", "Truncated:name id"),
    ] {
        t.one(
            &format!("replayed {original}, and name id 0"),
            Raw::new().id(v(0)).replayed(v(original)),
            mm,
            id_zero,
        );
        let mut cut = vec![REPLAYED];
        put(&mut cut, v(original));
        let what = format!("replayed {original}, the frame ends there");
        t.case(&what, cut, SEQ0, 1, mm, at_end);
    }

    // 7. Every flags octet, followed by the fields it says. (A fragment reads fields of its own.)
    for flags in (0..=255u8).filter(|f| f & FRAG == 0) {
        let want = if flags == PAD {
            "Count"
        } else if flags & (PAD | 0x66) != 0 {
            "Flags"
        } else {
            "Ok"
        };
        let raw = Raw {
            flags,
            original: v(SEQ0 - 1),
            name_len: v(2),
            name: vec![b'a', b'b'],
            ..Raw::new().payload(1)
        };
        t.one(&format!("flags {flags:#04x}"), raw, mm, want);
    }

    // 8. Non-minimal varints in every length field: read as the same value, with the same refusal
    //    at each boundary.
    for width in [1usize, 2, 4, 8] {
        let small = |value: u64| wide(value, width);
        let mut cases = vec![
            (Raw::new().replayed(small(3)).payload(1), "Ok"),
            (
                Raw::new().replayed(small(SEQ0)).payload(1),
                "OriginalSequence",
            ),
            (Raw::new().id(small(7)).payload(1), "Ok"),
            (Raw::new().named(3).payload(1).with_name_len(small(3)), "Ok"),
            (Raw::new().payload(4).with_len(small(4)), "Ok"),
            (Raw::new().payload(63).with_len(small(63)), "Ok"),
        ];
        if width >= 2 {
            cases.extend([
                (Raw::new().id(small(4096)).payload(1), "Ok"),
                (Raw::new().id(small(4097)).payload(1), "NameId"),
                (Raw::new().id(small(0)).payload(1), "NameId"),
                (Raw::new().named(255).with_name_len(small(255)), "Ok"),
                (
                    Raw::new().named(255).with_name_len(small(256)),
                    "NameTooLong",
                ),
                (Raw::new().payload(64).with_len(small(64)), "Ok"),
                (Raw::new().payload(65).with_len(small(65)), "TooLarge"),
            ]);
        }
        if width == 8 {
            let most = small(varint::MAX);
            cases.extend([
                (Raw::new().replayed(most), "OriginalSequence"),
                (Raw::new().id(most), "NameId"),
                (Raw::new().with_len(most), "TooLarge"),
                (Raw::new().named(3).with_name_len(most), "NameTooLong"),
            ]);
        }
        for (i, (raw, want)) in cases.into_iter().enumerate() {
            t.one(&format!("case {i} in {width} octets"), raw, mm, want);
        }
    }
    // Cut inside the varint itself: each field, each width, the frame ends one octet short.
    for width in [2usize, 4, 8] {
        for field in [Field::Original, Field::NameId, Field::NameLen, Field::Len] {
            let mut raw = Raw::new().named(3).replayed(v(1)).payload(2);
            match field {
                Field::Original => raw.original = wide(1, width),
                Field::NameId => raw.name_id = wide(1, width),
                Field::NameLen => raw.name_len = wide(3, width),
                Field::Len => raw.len = wide(2, width),
            }
            let mut plain = Vec::new();
            raw.write_cut(&mut plain, Some(field));
            t.case(
                &format!("{} cut inside {width} octets", field.what()),
                plain,
                SEQ0,
                1,
                mm,
                &format!("Truncated:{}", field.what()),
            );
        }
    }

    // 9. Lengths nested in the frame: a length that says more than the frame holds, one that
    //    swallows the next message, and the same in a frame over the share limit.
    for (said, want) in [
        (3u64, "Trailing"),
        (4, "Ok"),
        (5, "Truncated:payload"),
        (60, "Truncated:payload"),
    ] {
        let mut plain = frame(&[Raw::new().says(said)]);
        plain.extend_from_slice(&[7; 4]);
        t.case(&format!("{said} said, 4 there"), plain, SEQ0, 1, mm, want);
    }
    let swallowed = frame(&[Raw::new().says(4), Raw::new().payload(1)]);
    for (count, want) in [(2, "Truncated:flags"), (1, "Ok")] {
        t.case("swallowed", swallowed.clone(), SEQ0, count, mm, want);
    }
    for total in [SHARE_FRAME_MAX, SHARE_FRAME_MAX + 1] {
        let said = |n: u64| frame(&[Raw::new().named(40).with_len(wide(n, 2))]);
        let rest = (total - said(0).len()) as u64;
        for (n, want) in [
            (rest, "Ok"),
            (rest + 1, "Truncated:payload"),
            (rest - 1, "Trailing"),
            (16_000, "Truncated:payload"),
        ] {
            let mut plain = said(n);
            plain.resize(total, 7);
            t.case(
                &format!("{n} said, {rest} there, in a frame of {total}"),
                plain,
                SEQ0,
                1,
                MESSAGE_DEFAULT,
                want,
            );
        }
    }

    // 10. What is shared and what is copied, at the share limit and at half of the frame.
    for total in [
        SHARE_FRAME_MAX - 1,
        SHARE_FRAME_MAX,
        SHARE_FRAME_MAX + 1,
        SHARE_FRAME_MAX + 2,
    ] {
        for payload in [total / 2 - 1, total / 2, total / 2 + 1] {
            let plain = padded_to(frame(&[Raw::new().named(40).payload(payload)]), total);
            let before = (t.shared, t.copied);
            let what = format!("a payload of {payload} in {total}");
            t.case(&what, plain, SEQ0, 1, MESSAGE_DEFAULT, "Ok");
            let shared = total <= SHARE_FRAME_MAX || payload * 2 >= total;
            assert_eq!(
                (t.shared - before.0, t.copied - before.1),
                if shared { (1, 0) } else { (0, 1) },
                "{what}: shared or copied by the rule"
            );
        }
    }

    // Every refusal the reader has was reached, and every field a frame can end in.
    for want in [
        "Ok",
        "Flags",
        "NameId",
        "NameTooLong",
        "TooLarge",
        "Count",
        "Trailing",
        "Padding",
        "OriginalSequence",
        "Truncated:flags",
        "Truncated:original sequence",
        "Truncated:name id",
        "Truncated:name length",
        "Truncated:name",
        "Truncated:payload length",
        "Truncated:payload",
    ] {
        assert!(
            t.labels.contains(want),
            "the table never reached {want}: {t:?}"
        );
    }
    assert!(t.names_shared > 0 && t.names_copied > 0, "{t:?}");
}
