//! `cu1`: the frozen corpus. Every octet here is copied from `docs/specs/channel.md` (§11.7,
//! §15.12, §19.2, and §8 with the records' new fields), so a wire that drifts from the one other
//! devices speak fails here whatever the codec's own tests say.

use bytes::Bytes;
use ndn_transport::{SideClass, SideKind, UpOp, UpRecord};

use crate::aead::{Aead, FrameCipher};
use crate::checkpoint::{self, CheckpointKey, Record};
use crate::control::{Control, ControlError};
use crate::frame::{FrameError, Header, open, seal};
use crate::key::ChannelKey;
use crate::limits::MESSAGE_DEFAULT;
use crate::message::{MessageError, MessageWriter, Messages, OutMessage};
use crate::wire::tests::{announce, ask, refusal, session};
use crate::wire::{Announce, ChanAsk, RefusalRecord, SessionRecord};

const CHANNEL: u64 = 0x0102_0304_0506_0708;
const EPOCH: u32 = 0x0102;
const SEQ0: u64 = 0x1122_3344_5566_7788;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Bytes {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn key() -> ChannelKey {
    ChannelKey::from_bytes(std::array::from_fn(|i| i as u8))
}

fn cipher(aead: Aead) -> FrameCipher {
    FrameCipher::new(&key().frame_key(CHANNEL, EPOCH), aead)
}

/// §11.7: each frame, its AEAD, its header and its plaintext.
const FRAMES: [(Aead, SideClass, SideKind, u8, &str, &str); 6] = [
    (
        Aead::Aes256Gcm,
        SideClass::Datagram,
        SideKind::Data,
        2,
        "00010568656c6c6f01020308016106776f726c6421",
        "00200102030405060708021122334455667788027a717a4fb0a19e51de28cca72d34bb909c205895e5d097a1937e7ce5f579f4fd1c32a18e7f",
    ),
    (
        Aead::ChaCha20Poly1305,
        SideClass::Datagram,
        SideKind::Data,
        2,
        "00010568656c6c6f01020308016106776f726c6421",
        "002001020304050607080211223344556677880219081b0319ad28f01191a9adb047d8cf9edab2e3b08a19ea53d2b9e33b47704bf5da4b2cf6",
    ),
    (
        Aead::ChaCha20Poly1305,
        SideClass::Stream,
        SideKind::Data,
        1,
        "00010080000000000000",
        "003001020304050607080211223344556677880119081eeb7cc1449f10937cd4a971a420bf82233f87e8846faf36",
    ),
    (
        Aead::Aes256Gcm,
        SideClass::Stream,
        SideKind::Checkpoint,
        0,
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
        "00310102030405060708021122334455667788007b727c23d0cbf536d620c4a3215bb2f7e24027e5d13ac14f1f042a165ae413a2371eb6c94c4f120297429b26ee95",
    ),
    (
        Aead::ChaCha20Poly1305,
        SideClass::Stream,
        SideKind::Control,
        0,
        "03d12233445566778880",
        "00320102030405060708021122334455667788001ad83c58389422e898139cdf1fd88c4f66931d9a5f646184dfc6",
    ),
    // §15.12: the frame of the checkpoint record below.
    (
        Aead::Aes256Gcm,
        SideClass::Stream,
        SideKind::Checkpoint,
        0,
        CHECKPOINT,
        "00310102030405060708021122334455667788007f587c27c5dce02dcb3fd9b8344ca7fcef4f2aeec00cf775253a142c60d2f6041ecc423b0010cb806ef7bee93e3424843e6f4bdba790fd51c5e356718e6ea52a48b62e32ef535e8dca5142d0b55f30765ec9caceefe196969c401d5b9ba2d67f908216f4ba7c0147f0834f65b98700fe03b5927b24adc0d747f104795a4c82527091e4ed14e2",
    ),
];

/// §15.12: the record over `[5, 40)`, signed by the seed of 32 octets of `42`.
const CHECKPOINT: &str = "05280300101112131415161718191a1b1c1d1e1f04202122232425262728292a2b2c2d2e2f15303132333435363738393a3b3c3d3e3f1e4039039753d79a846efebc1432d95ca2e74c5144a0cfa066f4849aef5fa2f5ff672d55a3ecd789bd39d1fbefc80b8da11741956099501db2eefcc459776506";
const CHECKPOINT_PUBLIC: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

#[test]
fn cu1_the_key_schedule_and_every_frame_are_the_octets_of_channel_md() {
    assert_eq!(hex(&key().id()), "62939e166fa5dba1");
    assert_eq!(
        hex(key().frame_key(CHANNEL, EPOCH).expose()),
        "91de2d89433d466f77cb1018f68c9fdbba620980522e4ee557c168bbf1a8d196"
    );
    let header = Header::new(SideClass::Stream, SideKind::Data, CHANNEL, 0xab, SEQ0, 7).unwrap();
    assert_eq!(
        hex(&header.encode()),
        "00300102030405060708ab112233445566778807"
    );
    for (aead, class, kind, count, plaintext, frame) in FRAMES {
        let header = Header::new(class, kind, CHANNEL, EPOCH as u8, SEQ0, count).unwrap();
        let sealed = seal(&cipher(aead), &header, &unhex(plaintext)).unwrap();
        assert_eq!(hex(&sealed), frame, "{kind:?} {aead:?}");
        let opened = open(&cipher(aead), unhex(frame), 1_200).unwrap();
        assert_eq!(opened.header(), &header);
        assert_eq!(hex(opened.plaintext()), plaintext);
    }
}

#[test]
fn cu1_the_messages_a_replay_a_fragment_and_the_control_bodies_are_the_octets_of_channel_md() {
    // The two messages of the first frame, through the writer.
    let write = |aead, messages: &[OutMessage<'_>]| {
        let mut w = MessageWriter::new(
            SideClass::Datagram,
            CHANNEL,
            EPOCH as u8,
            SEQ0,
            1_200,
            1_200,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        for m in messages {
            w.push(m).unwrap();
        }
        let frame = w.seal(&cipher(aead)).unwrap();
        let opened = open(&cipher(aead), frame.clone(), 1_200).unwrap();
        (hex(&frame), hex(opened.plaintext()))
    };
    let named = OutMessage {
        name: Some(b"\x08\x01a"),
        ..OutMessage::new(2, b"world!")
    };
    for (aead, _, _, count, plaintext, frame) in &FRAMES[..2] {
        assert_eq!(*count, 2);
        let got = write(*aead, &[OutMessage::new(1, b"hello"), named]);
        assert_eq!(got, (frame.to_string(), plaintext.to_string()));
    }
    // §11.4: flags NAMED and REPLAYED, the original sequence, id, name, length, payload.
    let replay = OutMessage {
        origin: Some(9),
        ..named
    };
    assert_eq!(
        write(Aead::Aes256Gcm, &[replay]).1,
        "0909020308016106776f726c6421"
    );
    // §19.2: flags NAMED and FRAG, id, name, total 300,000, offset 262,144, length, payload.
    let piece = OutMessage {
        frag: Some((262_144, 300_000)),
        ..named
    };
    assert_eq!(
        write(Aead::Aes256Gcm, &[piece]).1,
        "110203080161800493e08004000006776f726c6421"
    );
    // §13.4: operations 1 to 4.
    for (control, body) in [
        (
            Control::Bind {
                id: 2,
                name: Bytes::from_static(b"\x08\x01a"),
            },
            "010203080161",
        ),
        (Control::Unbind { id: 2 }, "0202"),
        (Control::Hello { seq: SEQ0 }, "03d122334455667788"),
        (Control::End, "04"),
    ] {
        assert_eq!(hex(&control.encode().unwrap()), body);
        assert_eq!(Control::decode(&unhex(body)).unwrap(), control);
    }
    // The unsealed `UP` record: 11 octets of meaning, zeros to 46.
    for (op, octet) in [(UpOp::Keep, "01"), (UpOp::Unsub, "02")] {
        let up = UpRecord { id: CHANNEL, op };
        assert_eq!(
            hex(&up.encode()),
            format!("00240102030405060708{octet}{}", "00".repeat(35))
        );
    }
}

#[test]
fn cu1_the_checkpoint_record_is_the_octets_of_channel_md_whatever_key_signs_it() {
    let key = CheckpointKey::from_seed(&[0x42; 32]);
    assert_eq!(hex(&key.public()), CHECKPOINT_PUBLIC);
    let entries = [(5u64, 0x10u8), (9, 0x20), (30, 0x30)]
        .map(|(seq0, first)| (seq0, std::array::from_fn(|i| first + i as u8)));
    let record = checkpoint::sign(&key, CHANNEL, EPOCH, 5, 40, &entries).unwrap();
    assert_eq!(hex(&record), CHECKPOINT);
    // The signed message: label, channel, whole epoch, lo, hi, n, digest: 92 octets.
    let message = checkpoint::signed_message(CHANNEL, EPOCH, 5, 40, 3, &[0xdd; 32]);
    assert_eq!(
        hex(&message),
        format!(
            "{}010203040506070800000102000000000000000500000000000000280000000000000003{}",
            hex(b"ndn-channel/checkpoint/1"),
            "dd".repeat(32)
        )
    );
    assert_eq!(message.len(), 92);
    let read = Record::decode(&unhex(CHECKPOINT)).unwrap();
    assert_eq!((read.lo, read.hi), (5, 40));
    assert_eq!(read.entries, entries);
}

const ASK: &str = "fd066158fd0663130805616c6963652003706f6c08056e6f746573fd06670101fd0669201111111111111111111111111111111111111111111111111111111111111111fd066b020102fd066d020e10fd06710109fd063d03c0de01";
const SESSION: &str = concat!(
    "fd0673fd0109",
    "fd0675080102030405060708",
    "fd06771c0803626f62080570686f6e6520046368616e0808a1a2a3a4a5a6a7a8",
    "fd0679130805616c6963652003706f6c08056e6f746573",
    "fd067b0103",
    "fd067d0102",
    "fd067f08aaaaaaaaaaaaaaaa",
    "fd068128bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "fd06830101",
    "fd06b720cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "fd06850101fd06850102",
    "fd068718fd068914fd06a30101fd06a50b0806637572736f72080178",
    "fd068b0114",
    "fd068d14fd06a7020100fd06a90400100000fd06ab022710",
    "fd068f020e10",
    "fd06930204b0",
    "fd06950107",
    "fd069703c0de02",
);
const REFUSAL: &str = "fd069932fd069b0102fd069d2461736b20746865206f776e657220746f2061646420796f75206173206120726561646572fd069f0100";
const ANNOUNCE: &str =
    "fd06a12afd06771c0803626f62080570686f6e6520046368616e0808a1a2a3a4a5a6a7a8fd06670101fd06670103";
const WHO: &str = "fd06a100";

#[test]
fn cu1_the_setup_records_are_channel_mds_vectors_with_the_new_fields() {
    assert_eq!(hex(&ask().encode().unwrap()), ASK);
    assert_eq!(ChanAsk::decode(unhex(ASK)).unwrap(), ask());
    assert_eq!(hex(&session().encode().unwrap()), SESSION);
    assert_eq!(SessionRecord::decode(unhex(SESSION)).unwrap(), session());
    assert_eq!(hex(&refusal().encode()), REFUSAL);
    assert_eq!(RefusalRecord::decode(unhex(REFUSAL)).unwrap(), refusal());
    assert_eq!(hex(&announce().encode()), ANNOUNCE);
    assert_eq!(Announce::decode(unhex(ANNOUNCE)).unwrap(), announce());
    assert_eq!(hex(&Announce::Who.encode()), WHO);
    assert_eq!(Announce::decode(unhex(WHO)).unwrap(), Announce::Who);
}

#[test]
fn cu1_what_is_never_written_is_malformed_standing_flags_control_5_and_6_kinds_5_and_6() {
    // STAND 0x02 and STANDING 0x04, alone and with every other flag they were allowed with.
    for flags in [0x02, 0x04, 0x03, 0x05, 0x06, 0x0a, 0x12, 0x14] {
        // Every field the old layout could read is there.
        let plain = Bytes::from(vec![flags, 1, 1, 1, 1, 1, 1, 1]);
        let mut read = Messages::new(plain, 100, 1, 64);
        assert_eq!(
            read.next(),
            Some(Err(MessageError::Flags { flags })),
            "{flags:#04x}"
        );
    }
    for op in [5, 6] {
        assert_eq!(
            Control::decode(&Bytes::from(vec![op])),
            Err(ControlError::Unknown { op })
        );
    }
    // A QUERY datagram and an ANSWER on either class, long enough to be a frame.
    for (octet, kind) in [
        (0x25, SideKind::Query),
        (0x26, SideKind::Answer),
        (0x36, SideKind::Answer),
    ] {
        let mut frame = vec![0u8; 60];
        frame[1] = octet;
        let refused = open(&cipher(Aead::Aes256Gcm), Bytes::from(frame), 1_200).unwrap_err();
        assert_eq!(refused, FrameError::QueryLayer { kind });
    }
}
