use alloc::format;
use alloc::string::ToString;

use crate::{NextStep, Reason, Refused};

const ALL: [NextStep; 10] = [
    NextStep::None,
    NextStep::RetryLater,
    NextStep::FixRequest,
    NextStep::FixLocal,
    NextStep::AskOwner,
    NextStep::AskInviter,
    NextStep::UseOtherDevice,
    NextStep::Enroll,
    NextStep::ProvideSecret,
    NextStep::Upgrade,
];

/// r1: classes 0..=9 round-trip exactly; anything above is `Upgrade`.
#[test]
fn r1_class_round_trip() {
    for c in 0u8..=9 {
        assert_eq!(NextStep::from_class(c).class(), c);
        assert_eq!(ALL[c as usize].class(), c);
    }
    for c in 10u8..=255 {
        assert_eq!(NextStep::from_class(c), NextStep::Upgrade, "class {c}");
    }
}

/// r2: a wire reason is `class * 256 + n`; an unknown class reads as `Upgrade`.
#[test]
fn r2_reason_from_wire() {
    let r = Reason::from_wire(0x0403);
    assert_eq!(r.next(), NextStep::AskOwner);
    assert_eq!(r.n(), 3);
    assert_eq!(r.to_wire(), 0x0403);
    assert_eq!(Reason::from_wire(0xFF01).next(), NextStep::Upgrade);
    assert_eq!(Reason::from_wire(0xFF01).to_wire(), 0xFF01);
    assert_eq!(Reason::new(NextStep::FixLocal, 2).to_wire(), 0x0302);
    assert_eq!(
        Reason::new(NextStep::FixLocal, 2),
        Reason::from_wire(0x0302)
    );
}

/// r3: every class has its fixed text; `Refused` shows both why and what to do.
#[test]
fn r3_texts_and_display() {
    let expected = [
        "nothing to do",
        "try again later",
        "correct the request and try again",
        "repair this device's setup (storage, configuration, permissions)",
        "ask the owner to allow it",
        "contact the person who invited you, by another channel",
        "do this on a device that holds the right key",
        "enroll or renew this device",
        "give the secret (passphrase, PIN, recovery words)",
        "update this software; the other side is newer",
    ];
    for (step, text) in ALL.iter().zip(expected) {
        assert!(!step.text().is_empty());
        assert_eq!(step.text(), text);
    }
    let refused = Refused {
        reason: Reason::new(NextStep::AskOwner, 1),
        why: "this app may not write /alice/photos".to_string(),
        retry_after_ms: None,
    };
    assert_eq!(refused.next(), NextStep::AskOwner);
    let shown = format!("{refused}");
    assert!(
        shown.contains("this app may not write /alice/photos"),
        "{shown}"
    );
    assert!(shown.contains("ask the owner to allow it"), "{shown}");
    assert_eq!(
        shown,
        "this app may not write /alice/photos — ask the owner to allow it"
    );
    let _: &dyn core::error::Error = &refused;
}
