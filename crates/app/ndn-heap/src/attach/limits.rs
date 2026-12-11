//! What one app may cost the holder, as data (`SHAPES-ATTACH.md` §5.2): [`DispatcherLimits`].
//!
//! The values are the design's first ones, to be tuned by the owner after the dispatcher is
//! measured; a program that embeds the dispatcher passes its own. Every limit the dispatcher
//! meets is refused with a `REFUSED` that names it and says what to do, and the limits that
//! guard the link itself (a flood, a stalled app, an unreadable stream) close it.
//!
//! The rates are token buckets ([`Rate`]) on tokio's clock, so a paused clock moves them.

use std::time::Duration;

use tokio::time::Instant;

/// A rate: `per_second` units a second, with a bucket of `burst` units that may be spent at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Units added to the bucket each second.
    pub per_second: u32,
    /// The most units the bucket holds: what may be spent at once.
    pub burst: u32,
}

/// A rate too slow for [`Rate`]'s whole units a second: a bucket of `burst` units that earns one
/// unit every `refill`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlowRate {
    /// The most units the bucket holds: what may be spent at once.
    pub burst: u32,
    /// How long the bucket takes to earn one unit.
    pub refill: Duration,
}

/// The bounds of one holder and of each connection to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatcherLimits {
    /// Requests of one connection awaiting an answer (`PUT`, `KEPT`, `CHANGE`, ...) and records
    /// of its extra block whose `ReplyTo` lives, in one count: over it a request is refused
    /// `Busy` and an extra record goes to `ExtraRecords::busy`, and the app asks again after
    /// [`Self::request_retry`].
    pub requests_in_flight: usize,
    /// What the `H_RETRY` of that refusal says.
    pub request_retry: Duration,
    /// Released replies of one connection's extra block (`ReplyTo::release`'s `Notices`) alive
    /// at once: over it `release` is refused and the handler answers through the `ReplyTo` it
    /// keeps, which still holds its place in flight.
    pub notices_per_connection: usize,
    /// Spaces one connection holds open (`OPEN`, `CREATE`, `JOIN`): over it, `TooMany`.
    pub open_interests: usize,
    /// `WATCH` streams of one connection.
    pub watches_per_connection: usize,
    /// `WATCH` streams of all connections together.
    pub watches_per_holder: usize,
    /// Prefixes one connection serves (of the space's 64, shared by every app).
    pub serves_per_connection: usize,
    /// `QUESTION`s outstanding on one connection: over it the proxy passes.
    pub questions_per_connection: usize,
    /// `QUESTION`s outstanding for one `SERVE`.
    pub questions_per_serve: usize,
    /// `PUT`s of one connection: over it, `Busy` with the bucket's wait.
    pub put_rate: Rate,
    /// `PUT`s of all connections together.
    pub put_rate_holder: Rate,
    /// Records of one connection, read or not: over it, `Busy`.
    pub record_rate: Rate,
    /// A connection that reads more than `flood_factor` times [`Self::record_rate`] for
    /// [`Self::flood_for`] is closed.
    pub flood_factor: u32,
    /// How long such a rate lasts before the link is closed.
    pub flood_for: Duration,
    /// Blob octets of one connection's `PUT`s in flight (until `put` returns).
    pub blob_octets_per_connection: u64,
    /// Blob octets of all connections' `PUT`s in flight.
    pub blob_octets_per_holder: u64,
    /// The urgent queue, octets (replies, refusals, `GRANT_CHANGED`, `SPACE_STATE`): over it the
    /// link is closed, since an app that sends requests and reads no answer is hostile.
    pub urgent_queue: usize,
    /// The bulk queue, octets (`ITEM`, `QUESTION`, `NOTICE`, large replies): a stream pulls its
    /// next item only while it is under it.
    pub bulk_queue: usize,
    /// How long output may be pending with no progress before the link is closed (`Silent`).
    pub app_stall: Duration,
    /// Malformed records in a row that close the link.
    pub malformed_in_a_row: usize,
    /// Replies for a request the holder never made, in [`Self::unknown_replies_window`], that
    /// close the link.
    pub unknown_replies: usize,
    /// The window of [`Self::unknown_replies`].
    pub unknown_replies_window: Duration,
    /// The most often a connection is pushed one space's `SPACE_STATE`.
    pub state_push_window: Duration,
    /// The (space, right) pairs one connection has `AttachAuth::asked` of: the panel's list is
    /// the implementor's to bound, and this bounds what one connection can ask it.
    pub asks_per_connection: usize,
    /// `CREATE` and `JOIN`s of one connection: over it, `Busy`.
    pub create_rate: Rate,
    /// `CREATE` and `JOIN`s of all connections together.
    pub create_rate_holder: Rate,
    /// `SERVE`s of one connection (a serve and its `UNSERVE` each announce to the peers).
    pub serve_rate: Rate,
    /// `FORGET`s of one connection: each reads up to `FORGET_VISIT_MAX` entries and applies one
    /// store batch (spec §10.3).
    pub forget_rate: Rate,
    /// `WATCH` streams with an `ask` that one connection holds open: an ask takes slots of the
    /// node's small pool of outstanding queries, shared by every app.
    pub asks_in_flight: usize,
    /// Paths that the listings of all open `WATCH`es hold at once: a stream pins one slot for
    /// each path under it until it ends, so the sum is charged when a watch opens (the number of
    /// heads of the space, an upper bound), and over it a watch is refused `TooMany`.
    pub watch_listing_per_holder: u64,
    /// Items one connection's streams may have read and not yet reserved against the octet
    /// budgets: a stream polls its `Items` only while it holds one of these permits.
    pub pull_permits_per_connection: usize,
    /// The same for all connections together: at most this many items (each up to 64 MiB) are
    /// read and unreserved at once.
    pub pull_permits_per_holder: usize,
    /// What each connection keeps of the holder-wide put bucket: a `put` that the shared bucket
    /// refuses still goes through while this connection is within its own reserve, so that
    /// connections that use the bucket up cannot starve another.
    pub put_reserve: Rate,
    /// The shortest an invitation lives, seconds: a shorter request is raised to it.
    pub invite_for_s_min: u32,
    /// The longest an invitation lives, seconds: a longer request is cut to it.
    pub invite_for_s_max: u32,
    /// The most tries an invitation allows (the fewest is 1).
    pub invite_tries_max: u32,
    /// Octets of values one connection `PUT`s a second.
    pub put_bytes: ByteRate,
    /// Octets of values all connections `PUT` a second.
    pub put_bytes_holder: ByteRate,
    /// How long the teardown of a lost connection waits for the `put`s it had read.
    pub drain: Duration,
    /// R9, delegated channels: `Some` enables them on this dispatcher with these bounds; `None`
    /// (the default) refuses every R9 record as not enabled. The holder's node must also have a
    /// ring host (`attach_ring_host` on the node's `NodeHandle`) that binds
    /// an app's ring (`CarrierHost::attach_relay`).
    pub delegate: Option<DelegateLimits>,
}

/// What one app may cost the holder through delegated channels (R9, `SHAPES-RING.md` §6.3, §9),
/// and what the holder tells an app of its channel (`H_LIMITS`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegateLimits {
    /// Delegated channels one app holds at once, over all its connections: over it `TooMany`.
    pub channels_per_app: usize,
    /// `CKPT_SIGN` requests an app may have outstanding on one channel, answered in order: over
    /// it `Rate`.
    pub sign_outstanding: usize,
    /// How long a `CKPT_SIGN` may take to answer: what `H_LIMITS` tells the app (its request not
    /// answered by then is a checkpoint that failed).
    pub sign_deadline: Duration,
    /// How long a `CHAN_STATE_ASK` waits for its `CHAN_STATE`: past it the asker is told `Busy`.
    pub state_deadline: Duration,
    /// The most signatures a second one channel gets, whatever its claims earn.
    pub sign_ceiling_channel: u32,
    /// The most signatures a second one app gets over all its channels.
    pub sign_ceiling_app: u32,
    /// How far a checkpoint's `hi` may rise past the last signed one.
    pub span_max: u64,
    /// The most frames one checkpoint lists (`n`).
    pub list_max: u32,
    /// What `H_LIMITS` says of the holder's silence after which the app ends the channel.
    pub silent: Duration,
    /// How long an issuance record is kept.
    pub issuance_age: Duration,
    /// How many issuance records are kept: the oldest is forgotten.
    pub issuance_records: usize,
    /// How many signatures (range, count, digest) are remembered for each channel.
    pub signed_kept: usize,
    /// How long a witnessed `CKPT_SIGN` waits for the frames it lists to be read from the ring
    /// before it compares (the writer writes frames before it asks, so what is waited for is
    /// the holder's own reader).
    pub witness_wait: Duration,
    /// The frames a witnessing reader remembers for one channel (it forgets those below the last
    /// signed `hi`): over it the oldest are given up and a range that needs them is not signed.
    pub witness_frames: usize,
    /// How long the ring host may take to bind or attach a ring (its own bound is 1 s).
    pub ring_wait: Duration,
    /// `READ_OPEN`s one connection holds live, listeners and named reads together (SHAPES-RING §9):
    /// over it `TooMany`.
    pub reads_per_connection: usize,
    /// `EVIDENCE` records one connection may have the holder prove: a token bucket (proving costs
    /// an AEAD open and a signature check). What passes the bucket and proves is counted and
    /// logged and nothing more (a reader holds the channel key: no bar, no alert on its word);
    /// what does not prove is counted and dropped; what disagrees with the session the connection
    /// reads is counted as ignored.
    pub evidence: Rate,
    /// `CHAN_OPEN`s one app may make, over all its connections: a token bucket. A channel takes
    /// one of the 65,535 author slot numbers a (space, mode) gives in the holder's life, and a
    /// number is never reused (channel.md §3.8), so an app that opens and closes in a loop would
    /// burn them for every app. Over it `Busy` with when to ask again.
    pub chan_opens: SlowRate,
}

impl Default for DelegateLimits {
    fn default() -> Self {
        DelegateLimits {
            channels_per_app: 16,
            sign_outstanding: 4,
            sign_deadline: Duration::from_millis(250),
            state_deadline: Duration::from_millis(250),
            sign_ceiling_channel: 4_000,
            sign_ceiling_app: 8_000,
            span_max: 1 << 24,
            list_max: 4_096,
            silent: Duration::from_secs(1),
            issuance_age: Duration::from_secs(24 * 3600),
            issuance_records: 4_096,
            signed_kept: 64,
            witness_wait: Duration::from_millis(100),
            witness_frames: 16_384,
            ring_wait: Duration::from_secs(2),
            reads_per_connection: 64,
            evidence: Rate {
                per_second: 1,
                burst: 8,
            },
            chan_opens: SlowRate {
                burst: 8,
                refill: Duration::from_secs(2),
            },
        }
    }
}

impl Default for DispatcherLimits {
    fn default() -> Self {
        DispatcherLimits {
            requests_in_flight: 64,
            request_retry: Duration::from_millis(10),
            notices_per_connection: 64,
            open_interests: 256,
            watches_per_connection: 256,
            watches_per_holder: 1024,
            serves_per_connection: 16,
            questions_per_connection: 32,
            questions_per_serve: 8,
            put_rate: Rate {
                per_second: 2_000,
                burst: 256,
            },
            put_rate_holder: Rate {
                per_second: 4_000,
                burst: 512,
            },
            record_rate: Rate {
                per_second: 20_000,
                burst: 2_000,
            },
            flood_factor: 10,
            flood_for: Duration::from_secs(5),
            blob_octets_per_connection: 128 * 1024 * 1024,
            blob_octets_per_holder: 512 * 1024 * 1024,
            urgent_queue: 1024 * 1024,
            bulk_queue: 8 * 1024 * 1024,
            app_stall: Duration::from_secs(10),
            malformed_in_a_row: 8,
            unknown_replies: 64,
            unknown_replies_window: Duration::from_secs(10),
            state_push_window: Duration::from_millis(20),
            asks_per_connection: 256,
            create_rate: Rate {
                per_second: 10,
                burst: 4,
            },
            create_rate_holder: Rate {
                per_second: 20,
                burst: 8,
            },
            serve_rate: Rate {
                per_second: 20,
                burst: 32,
            },
            forget_rate: Rate {
                per_second: 4,
                burst: 8,
            },
            asks_in_flight: 8,
            watch_listing_per_holder: 1_000_000,
            pull_permits_per_connection: 1,
            pull_permits_per_holder: 8,
            put_reserve: Rate {
                per_second: 50,
                burst: 8,
            },
            invite_for_s_min: 60,
            invite_for_s_max: 7 * 24 * 3600,
            invite_tries_max: 10,
            put_bytes: ByteRate {
                per_second: 32 * 1024 * 1024,
                burst: 32 * 1024 * 1024,
            },
            put_bytes_holder: ByteRate {
                per_second: 64 * 1024 * 1024,
                burst: 64 * 1024 * 1024,
            },
            drain: Duration::from_secs(2),
            delegate: None,
        }
    }
}

/// A token bucket on tokio's clock.
#[derive(Debug)]
pub(crate) struct Bucket {
    per_second: f64,
    burst: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    pub(crate) fn new(rate: Rate, now: Instant) -> Bucket {
        Bucket::with(f64::from(rate.per_second), f64::from(rate.burst), now)
    }

    /// A bucket of octets.
    pub(crate) fn octets(rate: ByteRate, now: Instant) -> Bucket {
        Bucket::with(rate.per_second as f64, rate.burst as f64, now)
    }

    /// A bucket that earns one unit every `rate.refill`.
    pub(crate) fn slow(rate: SlowRate, now: Instant) -> Bucket {
        let per_second = 1.0 / rate.refill.as_secs_f64().max(f64::MIN_POSITIVE);
        Bucket::with(per_second, f64::from(rate.burst), now)
    }

    fn with(per_second: f64, burst: f64, now: Instant) -> Bucket {
        Bucket {
            per_second,
            burst,
            tokens: burst,
            at: now,
        }
    }

    /// Spend one unit; `Err` is how long until there is one.
    pub(crate) fn take(&mut self, now: Instant) -> Result<(), Duration> {
        self.take_n(now, 1.0)
    }

    /// Spend `n` units (at most the burst: a larger ask spends the whole bucket); `Err` is how
    /// long until the bucket holds them.
    pub(crate) fn take_n(&mut self, now: Instant, n: f64) -> Result<(), Duration> {
        let n = n.min(self.burst).max(1.0);
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        if self.tokens >= n {
            self.tokens -= n;
            return Ok(());
        }
        if self.per_second <= 0.0 {
            return Err(Duration::from_secs(3600));
        }
        let wait = (n - self.tokens) / self.per_second;
        Err(Duration::from_secs_f64(wait).max(Duration::from_millis(1)))
    }
}

/// Milliseconds, at least 1, as an `H_RETRY` says them.
pub(crate) fn retry_ms(wait: Duration) -> u64 {
    u64::try_from(wait.as_millis()).unwrap_or(u64::MAX).max(1)
}

/// A rate in octets: `per_second` octets a second, with a bucket of `burst` octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRate {
    /// Octets added to the bucket each second.
    pub per_second: u64,
    /// The most octets the bucket holds.
    pub burst: u64,
}
