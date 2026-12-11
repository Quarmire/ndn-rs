//! The judgement of a record, before any heap method (`SHAPES-ATTACH.md` §5.1, §8).
//!
//! [`row`] is the table of §5.1: for every record the codec has, what it needs. It is an
//! **exhaustive `match` over [`Record`]**, with no wildcard arm, so a record type added to the
//! codec does not compile until it has a row here. [`judge`] puts the row and the app's grant
//! together and returns a [`Judgement`]: a [`Pass`] (which is the only way to reach a space: the
//! heap methods of the dispatcher take one), or a refusal.
//!
//! **A space the grant does not name is answered as one that does not exist**: the refusal is
//! built from the record, the grant and the space name the app sent, and from nothing the holder
//! knows about the space, so the same octets answer an app whether or not the space exists, and
//! no heap method has been called when it is made.

use ndn_foundation_types::Name;

use crate::attach::auth::{AppGrant, Right, refusal_words};
use crate::attach::error_map::AttachReason;
use crate::attach::wire::{Record, Refused};
use crate::error::{HeapError, NextStep};
use crate::query::ServeError;

/// What a record needs: one row of the table of §5.1.
#[derive(Debug)]
pub(crate) enum Row<'a> {
    /// The record is about `space` and needs `needs` on it.
    Space { space: &'a Name, needs: Right },
    /// The record needs no right: it names no space, or only the connection's own ids.
    Free,
    /// A record that only the holder sends (or `HELLO`, which is the connection code's): an app
    /// that sends it breaks the protocol.
    Misdirected,
    /// A record about a channel the holder issued, whose space is the channel's, not the
    /// record's (`CKPT_SIGN`): it needs `Right` on that space, which only the module that owns
    /// the channel's id can look up.
    Issued(Right),
}

/// The table of §5.1. Exhaustive: no wildcard, so a new record type has to say what it needs.
pub(crate) fn row(record: &Record) -> Row<'_> {
    match record {
        // Read: the space's data.
        Record::Open(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        Record::Kept(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        Record::KeptEntry(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        Record::Earlier(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        Record::Watch(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        Record::Verify(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        // Write: the device speaks for the person.
        Record::Put(r) => Row::Space {
            space: &r.space,
            needs: Right::Write,
        },
        Record::PutMany(r) => Row::Space {
            space: &r.space,
            needs: Right::Write,
        },
        // Write: what the holder keeps of the space's values is the person's to drop.
        Record::Forget(r) => Row::Space {
            space: &r.space,
            needs: Right::Write,
        },
        Record::Serve(r) => Row::Space {
            space: &r.space,
            needs: Right::Write,
        },
        // Own: the members and the invitations.
        Record::Change(r) => Row::Space {
            space: &r.space,
            needs: Right::Own,
        },
        Record::Invite(r) => Row::Space {
            space: &r.space,
            needs: Right::Own,
        },
        // No right: made or joined by this app (`AttachAuth::own` after), the grant's own list,
        // and the ids of this connection.
        Record::Create(_)
        | Record::Join(_)
        | Record::Spaces(_)
        | Record::Release(_)
        | Record::Unwatch(_)
        | Record::Unserve(_)
        | Record::Reply(_)
        | Record::Bye => Row::Free,
        // R9, the app's records (SHAPES-ATTACH §5.1): open a channel (write) and read a space
        // (read) name their space; a signature request needs write on the space the channel was
        // issued for; the rest name only this connection's own ids.
        Record::ChanOpen(r) => Row::Space {
            space: &r.space,
            needs: Right::Write,
        },
        Record::ReadOpen(r) => Row::Space {
            space: &r.space,
            needs: Right::Read,
        },
        Record::CkptSign(_) => Row::Issued(Right::Write),
        Record::ChanState(_)
        | Record::ChanClose(_)
        | Record::ReadClose(_)
        | Record::Evidence(_) => Row::Free,
        // R9, holder to app: never accepted from an app.
        Record::ChanOpened(_)
        | Record::ChanStateAsk(_)
        | Record::CkptSigned(_)
        | Record::CkptRefused(_)
        | Record::ReceiverAdded(_)
        | Record::Rekey(_)
        | Record::ChanEnd(_)
        | Record::ReadOpened(_)
        | Record::ReadRekey(_)
        | Record::ReadEnd(_) => Row::Misdirected,
        // Holder to app, and the connection's own `HELLO`: not what an app sends here.
        Record::Hello(_)
        | Record::Welcome(_)
        | Record::Refused(_)
        | Record::Done(_)
        | Record::GrantChanged(_)
        | Record::HolderLeaving
        | Record::KeptIs(_)
        | Record::Item(_)
        | Record::Notice(_)
        | Record::Question(_)
        | Record::SpaceIs(_)
        | Record::CodeIs(_)
        | Record::SpacesAre(_)
        | Record::SpaceState(_)
        | Record::Verified(_)
        | Record::Forgotten(_) => Row::Misdirected,
    }
}

/// What [`judge`] decided.
#[derive(Debug)]
pub(crate) enum Judgement {
    /// The grant gives what the record needs: go on.
    Go(Pass),
    /// The grant does not give it.
    Denied(Denial),
    /// Not a record an app sends.
    Misdirected,
    /// A record about a channel the holder issued: judged against the space it was issued for
    /// ([`Row::Issued`]).
    Issued(Right),
}

/// Proof that a record was judged, and for which space. Only [`judge`] makes one, and the
/// dispatcher reaches a space only with one.
#[derive(Debug)]
pub(crate) struct Pass {
    space: Option<Name>,
}

impl Pass {
    /// The space the record names, when it names one.
    pub(crate) fn space(&self) -> Option<&Name> {
        self.space.as_ref()
    }
}

/// A refusal of the grant: what the app asked, and what it has.
#[derive(Debug)]
pub(crate) struct Denial {
    /// The space the app named.
    pub(crate) space: Name,
    /// What the record needs.
    pub(crate) needs: Right,
    /// What the grant gives on the space: `None` when it does not name it.
    pub(crate) has: Option<Right>,
    /// The app, as the grant names it.
    pub(crate) app: String,
    /// The record is a `SERVE`, whose refusal is a [`ServeError`].
    pub(crate) serve: bool,
    /// The record is a `CHAN_OPEN`, whose refusal is `NotGranted` (129).
    pub(crate) open: bool,
}

impl Denial {
    /// Whether the panel is to be told: a read or a write asked for, never an own.
    pub(crate) fn asked(&self) -> Option<Right> {
        (self.needs != Right::Own).then_some(self.needs)
    }

    /// The `REFUSED` for request `req`. Built from the record, the grant and the name the app
    /// sent, and from nothing else: it is the answer for a space that does not exist too.
    pub(crate) fn refused(&self, req: u64) -> Refused {
        let space = &self.space;
        if self.open {
            // `CHAN_OPEN`'s own words (SHAPES-RING §9): the same decision as for a `PUT`, said
            // the way an app that opens a channel is told. They name the space the app sent and
            // nothing the holder knows of it.
            return Refused::attach(
                req,
                AttachReason::NotGranted,
                NextStep::AskOwner,
                format!(
                    "this app may not write {space}: the person's grant for it is read-only or \
                     absent; ask the owner to widen it"
                ),
                None,
            );
        }
        let why = refusal_words(&self.app, space, self.has, self.needs);
        if self.serve {
            Refused::from_serve(
                req,
                &ServeError::NotWriter {
                    space: space.clone(),
                    why,
                },
            )
        } else {
            Refused::from_heap(
                req,
                &HeapError::NotAllowed {
                    space: space.clone(),
                    refused: self.needs.into(),
                    why,
                },
            )
        }
    }
}

/// Judge `record` against `grant`: the right the record needs on the space it names, or the
/// refusal. No heap method has been called, and none is for a refusal.
pub(crate) fn judge(record: &Record, grant: &AppGrant) -> Judgement {
    match row(record) {
        Row::Space { space, needs } => {
            let has = grant.right(space);
            if has.is_some_and(|right| right.allows(needs)) {
                Judgement::Go(Pass {
                    space: Some(space.clone()),
                })
            } else {
                Judgement::Denied(Denial {
                    space: space.clone(),
                    needs,
                    has,
                    app: grant.app.clone(),
                    serve: matches!(record, Record::Serve(_)),
                    open: matches!(record, Record::ChanOpen(_)),
                })
            }
        }
        Row::Free => Judgement::Go(Pass { space: None }),
        Row::Misdirected => Judgement::Misdirected,
        Row::Issued(needs) => Judgement::Issued(needs),
    }
}

/// The refusal of a record that only the holder sends: the app broke the protocol.
pub(crate) fn misdirected(record: &Record, req: u64) -> Refused {
    Refused::attach(
        req,
        AttachReason::Malformed,
        NextStep::FixRequest,
        format!(
            "{} is a record the holder sends, or the connection's first (HELLO): an attached app \
             does not send it here; fix the app's use of the link",
            record.name()
        ),
        None,
    )
}

/// The refusal of an R9 record the dispatcher does not serve because R9 is not enabled on it
/// (`DispatcherLimits::delegate` is `None`). `needs` is the right a record judged by the
/// channel's issue would need.
pub(crate) fn r9_not_enabled(record: &Record, req: u64, needs: Option<Right>) -> Refused {
    let judged = match needs {
        Some(right) => format!(
            "; once enabled it is judged against the {right:?} right on the space the channel \
             was issued for"
        ),
        None => String::new(),
    };
    Refused::attach(
        req,
        AttachReason::NotAttached,
        NextStep::FixRequest,
        format!(
            "R9 (delegated channels and their reads) is not enabled on this dispatcher ({} \
             {:#06x}{judged}): write values with put and read them with get until the holder \
             enables channels",
            record.name(),
            record.record_type()
        ),
        None,
    )
}
