//! One taxonomy for "what to do next" after a refusal (`docs/specs/next-step.md`).
//!
//! A [`NextStep`] is one of ten classes, each with a fixed user text. A [`Reason`] is the wire
//! `u16` `class * 256 + n`: the class and a number the refusing module defines. A [`Refused`]
//! carries the reason, why it was refused, and an optional retry hint.

#![no_std]

extern crate alloc;

use alloc::string::String;
use core::fmt;

/// What the person or program should do after a refusal. Ten classes are the contract; an
/// eleventh is a breaking change, so this enum is deliberately exhaustive.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NextStep {
    None = 0,
    RetryLater = 1,
    FixRequest = 2,
    FixLocal = 3,
    AskOwner = 4,
    AskInviter = 5,
    UseOtherDevice = 6,
    Enroll = 7,
    ProvideSecret = 8,
    Upgrade = 9,
}

impl NextStep {
    /// The class with number `c`; any class above 9 is from newer software, so `Upgrade`.
    pub const fn from_class(c: u8) -> Self {
        match c {
            0 => Self::None,
            1 => Self::RetryLater,
            2 => Self::FixRequest,
            3 => Self::FixLocal,
            4 => Self::AskOwner,
            5 => Self::AskInviter,
            6 => Self::UseOtherDevice,
            7 => Self::Enroll,
            8 => Self::ProvideSecret,
            _ => Self::Upgrade,
        }
    }

    /// The class number, 0 to 9.
    pub const fn class(self) -> u8 {
        self as u8
    }

    /// The fixed user text for this class.
    pub const fn text(self) -> &'static str {
        match self {
            Self::None => "nothing to do",
            Self::RetryLater => "try again later",
            Self::FixRequest => "correct the request and try again",
            Self::FixLocal => "repair this device's setup (storage, configuration, permissions)",
            Self::AskOwner => "ask the owner to allow it",
            Self::AskInviter => "contact the person who invited you, by another channel",
            Self::UseOtherDevice => "do this on a device that holds the right key",
            Self::Enroll => "enroll or renew this device",
            Self::ProvideSecret => "give the secret (passphrase, PIN, recovery words)",
            Self::Upgrade => "update this software; the other side is newer",
        }
    }
}

/// A refusal reason on the wire: `class * 256 + n`, big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reason(u16);

impl Reason {
    /// Reason `n` of `class`.
    pub const fn new(class: NextStep, n: u8) -> Self {
        Self(((class.class() as u16) << 8) | n as u16)
    }

    /// Any `u16` is a reason; an unknown class reads as [`NextStep::Upgrade`].
    pub const fn from_wire(v: u16) -> Self {
        Self(v)
    }

    /// The wire value, unchanged from [`from_wire`](Self::from_wire).
    pub const fn to_wire(self) -> u16 {
        self.0
    }

    /// The class of this reason.
    pub const fn next(self) -> NextStep {
        NextStep::from_class((self.0 >> 8) as u8)
    }

    /// The number within the class.
    pub const fn n(self) -> u8 {
        self.0 as u8
    }
}

/// A refusal: its reason, why (for a person), and when a retry may succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub reason: Reason,
    pub why: String,
    pub retry_after_ms: Option<u32>,
}

impl Refused {
    /// What to do next.
    pub fn next(&self) -> NextStep {
        self.reason.next()
    }
}

/// `<why> — <class text>`.
impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} — {}", self.why, self.next().text())
    }
}

impl core::error::Error for Refused {}

#[cfg(test)]
mod tests;
