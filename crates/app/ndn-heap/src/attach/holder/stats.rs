//! The dispatcher's counters (`attach_link_lost{why}`, `attach_question_dropped`, ...): plain
//! atomics on the dispatcher, read as one snapshot by [`Dispatcher::stats`](super::Dispatcher).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::attach::link::{LinkLost, LostWhy};

macro_rules! counters {
    ($( $(#[$doc:meta])* $name:ident ),* $(,)?) => {
        /// What the dispatcher counts, live.
        #[derive(Default)]
        pub(crate) struct Counters {
            $( pub(crate) $name: AtomicU64, )*
        }

        /// A snapshot of the dispatcher's counters and gauges (`Dispatcher::stats`).
        ///
        /// The names after `attach_` are the metrics' own: `link_lost_*` is
        /// `attach_link_lost{why}`, `question_dropped` is `attach_question_dropped`.
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct DispatcherStats {
            $( $(#[$doc])* pub $name: u64, )*
        }

        impl Counters {
            pub(crate) fn snapshot(&self) -> DispatcherStats {
                DispatcherStats {
                    $( $name: self.$name.load(Ordering::Acquire), )*
                }
            }
        }
    };
}

counters! {
    /// Gauge: connections being served now.
    connections,
    /// Connections served since the dispatcher was made.
    connections_total,
    /// Records read, of any kind.
    records,
    /// Records the codec refused.
    records_malformed,
    /// Requests refused because the grant does not give the right (or does not name the space).
    refused_denied,
    /// Requests refused `Busy` (a rate, requests in flight, blob octets).
    refused_busy,
    /// Requests refused `TooMany` (a count limit).
    refused_too_many,
    /// R9 records refused: the record is one this dispatcher does not serve (delegated channels
    /// are not enabled).
    delegated_refused,
    /// `attach_question_dropped`: queries the proxy passed because a question limit was reached.
    question_dropped,
    /// Replies dropped: a late, unknown, repeated or foreign ticket (a `REPLY` or a `CHAN_STATE`).
    reply_dropped,
    /// Replies for a `SERVE`, or a `CHAN_STATE` for a request, that this connection never made.
    unknown_req_replies,
    /// `attach_link_lost{why="peer_closed"}`.
    link_lost_peer_closed,
    /// `attach_link_lost{why="silent"}`.
    link_lost_silent,
    /// `attach_link_lost{why="protocol"}`.
    link_lost_protocol,
    /// `attach_link_lost{why="closed"}`.
    link_lost_closed,
    /// Judged requests that reached a heap method or the holder's spaces: what the probe of the
    /// tests counts, and a record the judgement refused never adds to it.
    heap_reached,
    /// Gauge: `WATCH` streams open, all connections.
    watches,
    /// Gauge: `SERVE`s registered, all connections.
    serves,
    /// Gauge: spaces held open for `SPACE_STATE` by a connection, all connections.
    interests,
    /// Gauge: spaces the state hub runs a `get` for.
    hub_spaces,
    /// Gauge: blob octets of `PUT`s in flight, all connections.
    blob_octets,
    /// Gauge: `QUESTION`s awaiting a `REPLY`, all connections.
    questions,
    /// Items and answers a `WATCH` stream pulled and queued.
    items_sent,
    /// `SPACE_STATE` records pushed.
    state_pushes,
    /// Answers produced after their connection was lost and discarded.
    answers_discarded,
    /// Gauge: tasks of connections (writer, pusher, request tasks, streams) alive now.
    tasks,
    /// The most blob octets (puts in flight and values read for apps, reserved) held at once.
    blob_high_water,
    /// Gauge: paths held by the listings of open `WATCH` streams.
    watch_listing,
    /// Gauge: items a `WATCH` stream has read and not yet reserved against the octet budgets.
    pulled,
    /// The most items read and unreserved at once.
    pulled_high_water,
    /// The most octets the urgent queue held at once.
    urgent_high_water,
    /// The most octets the bulk queue held at once.
    bulk_high_water,
    /// Gauge: delegated channels open now (R9), all connections.
    channels,
    /// Delegated channels opened since the dispatcher was made.
    channels_opened,
    /// Checkpoints signed for apps (`CKPT_SIGNED`).
    ckpt_signed,
    /// Checkpoints refused (`CKPT_REFUSED`).
    ckpt_refused,
    /// Gauge: `READ_OPEN`s live now (listeners and named reads), all connections.
    reads,
    /// `READ_OPEN`s accepted since the dispatcher was made.
    reads_opened,
    /// `READ_OPENED` records sent (answers and pushes).
    read_opened_sent,
    /// `READ_END` records sent.
    read_end_sent,
    /// `READ_REKEY` records sent.
    read_rekeys_sent,
    /// Sessions or slots a read could not be given (the author did not answer its state in time,
    /// the host made no relay ring, no certificate gives the sender's key): each is told or
    /// logged with its cause.
    reads_unserved,
    /// Gauge: relay rings the holder holds for its readers (one for each channel).
    relay_rings,
    /// `EVIDENCE` records for a channel this connection does not read, or that disagree with the
    /// session it reads: counted and dropped.
    evidence_ignored,
    /// `EVIDENCE` records for a session this connection reads that the holder could not prove
    /// from the keys it holds (the frames do not open under the channel key, the checkpoint is
    /// not the sender's, the checkpoint lists the frame, a part is missing): counted and
    /// dropped, no alert and no bar.
    evidence_unproven,
    /// `EVIDENCE` records a reader sent that the holder proved (the frames open under the channel
    /// key and contradict the sender's signature): a holder of the key made the frame, and a
    /// reader holds the key, so the report is counted and warned of, and nothing is barred,
    /// alerted or kept in the node's evidence log on a reader's word.
    evidence_reported,
    /// Channels the holder ended because its witness read a frame from the app's ring inside a
    /// range it had signed (the app wrote what the checkpoint it had signed does not list).
    witness_lies,
    /// Records written straight into the link by the task that made them (both queues empty and
    /// the writer not sending): no hop through the writer task.
    records_sent_direct,
    /// Records the writer task sent from the queues.
    records_sent_queued,
    /// Records of the connection's extra block handed to its handler (`Dispatcher::run`'s
    /// `extra`): never judged, never counted malformed.
    extra_records,
}

impl Counters {
    pub(crate) fn add(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn sub(&self, counter: &AtomicU64, by: u64) {
        counter.fetch_sub(by, Ordering::AcqRel);
    }

    /// Count a loss by its cause.
    pub(crate) fn lost(&self, lost: &LinkLost) {
        self.add(match lost.why {
            LostWhy::PeerClosed => &self.link_lost_peer_closed,
            LostWhy::Silent => &self.link_lost_silent,
            LostWhy::Protocol(_) => &self.link_lost_protocol,
            LostWhy::Closed => &self.link_lost_closed,
        });
    }
}
