//! What the holder lets an app have signed, as state (`SHAPES-RING.md` §6.3, steps 3 and 5 and
//! the log of step 6): the range rule of one channel, its bucket, its ceiling and the app's.
//!
//! Nothing here signs or reads a frame: [`Signing`] decides, from a parsed message and what the
//! request claims, whether the range may be signed and whether the app may ask now, and keeps what
//! was signed. The module that owns the channel (`delegate`) runs the other steps (who owns the
//! channel, the message, the key epoch, the witness list) and the signature itself.
//!
//! **The rate** is the receiver's own accounting turned around (`channel.md` §15.4): a bucket of
//! 64 that fills at two a checkpoint period (never fewer than four a second) and is credited by
//! the request's claim (one for each 512 KiB or 1,024 frames it says it covers), with the hard
//! ceilings of 4,000 signatures a second for a channel and 8,000 for an app, which no claim buys
//! past. Every clock is tokio's, so a paused clock moves them.

use std::collections::VecDeque;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

use crate::attach::error_map::CkptReason;
use crate::attach::limits::DelegateLimits;
use crate::chan::checkpoint::Message;
use crate::chan::verify::Bucket;

/// What a request says its checkpoint covers: the app's word, bounded by the ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    /// The octets of the frames (`H_OCTETS`).
    pub(crate) octets: u64,
    /// The frames listed (`n`).
    pub(crate) frames: u64,
}

/// A request the table refuses: nothing is signed, and the app is told why and what to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The reason, as `CKPT_REFUSED` carries it.
    pub(crate) reason: CkptReason,
    /// Why, and what to do.
    pub(crate) text: String,
    /// For `Rate`: how long until asking again may succeed.
    pub(crate) retry: Option<Duration>,
}

impl Refusal {
    pub(crate) fn new(reason: CkptReason, text: impl Into<String>) -> Refusal {
        Refusal {
            reason,
            text: text.into(),
            retry: None,
        }
    }

    fn rate(wait: Duration, text: String) -> Refusal {
        Refusal {
            reason: CkptReason::Rate,
            text,
            retry: Some(wait.max(Duration::from_millis(1))),
        }
    }
}

/// A ceiling: at most `limit` signatures in any one second.
#[derive(Debug)]
pub(crate) struct Ceiling {
    limit: usize,
    at: VecDeque<Instant>,
}

impl Ceiling {
    pub(crate) fn new(limit: u32) -> Ceiling {
        Ceiling {
            limit: limit as usize,
            at: VecDeque::new(),
        }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .at
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(1))
        {
            self.at.pop_front();
        }
    }

    /// Whether one more may be signed at `now`; `Err` is how long until one may. Spends nothing.
    pub(crate) fn check(&mut self, now: Instant) -> Result<(), Duration> {
        self.prune(now);
        if self.at.len() < self.limit {
            return Ok(());
        }
        let oldest = self.at.front().copied().unwrap_or(now);
        Err((oldest + Duration::from_secs(1)).saturating_duration_since(now))
    }

    /// One was signed at `now`.
    pub(crate) fn record(&mut self, now: Instant) {
        self.at.push_back(now);
    }
}

/// One signature, as the log keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signed {
    /// First sequence covered.
    pub(crate) lo: u64,
    /// One past the last.
    pub(crate) hi: u64,
    /// The frames listed.
    pub(crate) n: u64,
    /// The digest of the list.
    pub(crate) digest: [u8; 32],
    /// When, in milliseconds of the node's clock.
    pub(crate) at_ms: u64,
}

/// One channel's signing state.
pub(crate) struct Signing {
    last_hi: u64,
    bucket: Bucket,
    ceiling: Ceiling,
    log: VecDeque<Signed>,
    kept: usize,
    span_max: u64,
    list_max: u32,
}

impl Signing {
    /// The state of a channel whose checkpoints are `period` apart.
    pub(crate) fn new(period: Duration, limits: &DelegateLimits) -> Signing {
        Signing {
            last_hi: 0,
            bucket: Bucket::for_period(period),
            ceiling: Ceiling::new(limits.sign_ceiling_channel),
            log: VecDeque::new(),
            kept: limits.signed_kept.max(1),
            span_max: limits.span_max,
            list_max: limits.list_max,
        }
    }

    /// The `hi` of the last range signed: the next starts there or above.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn last_hi(&self) -> u64 {
        self.last_hi
    }

    /// Step 3: the range rises (`lo` is at or above the last signed `hi`; an equal one starts at
    /// it), ends at or after it begins, takes no more than the span limit past the last, and
    /// lists no more frames than the limit or the range holds.
    pub(crate) fn range(&self, m: &Message) -> Result<(), Refusal> {
        let last = self.last_hi;
        if m.hi < m.lo {
            return Err(Refusal::new(
                CkptReason::Malformed,
                format!(
                    "the range [{}, {}) ends before it begins: build the message with the \
                     checkpoint code, lo at or above {last}",
                    m.lo, m.hi
                ),
            ));
        }
        if m.lo < last {
            return Err(Refusal::new(
                CkptReason::Rewind,
                format!(
                    "the range starts at {}, below {last}, where the last range signed for this \
                     channel ended: ranges only rise and each is signed once; start the next at \
                     {last} or above",
                    m.lo
                ),
            ));
        }
        let span = m.hi - last;
        if span > self.span_max {
            return Err(Refusal::new(
                CkptReason::SpanTooBig,
                format!(
                    "the range ends at {}, {span} past {last}, where the last range signed for \
                     this channel ended; the most is {}: sign a smaller range",
                    m.hi, self.span_max
                ),
            ));
        }
        if m.n > u64::from(self.list_max) {
            return Err(Refusal::new(
                CkptReason::TooMany,
                format!(
                    "the checkpoint lists {} frames, over the most of {}: cut it into more \
                     checkpoints",
                    m.n, self.list_max
                ),
            ));
        }
        if m.n > m.hi - m.lo {
            return Err(Refusal::new(
                CkptReason::TooMany,
                format!(
                    "the checkpoint lists {} frames and its range [{}, {}) holds at most {}: a \
                     frame takes a sequence of its own",
                    m.n,
                    m.lo,
                    m.hi,
                    m.hi - m.lo
                ),
            ));
        }
        Ok(())
    }

    /// Step 5: the app may ask now. The claim is credited, then the ceilings of the channel and
    /// of the app are looked at (nothing is spent if either is full), then one token of the
    /// bucket is spent; only then are the ceilings charged.
    pub(crate) fn rate(
        &mut self,
        claim: Claim,
        app: &Mutex<Ceiling>,
        now: Instant,
    ) -> Result<(), Refusal> {
        self.bucket.credit_claim(claim.octets, claim.frames);
        if let Err(wait) = self.ceiling.check(now) {
            return Err(Refusal::rate(
                wait,
                format!(
                    "this channel has had its {} signatures of the last second, the most one \
                     channel gets whatever its checkpoints claim (no receiver verifies more than \
                     4,000 a second): ask again after {} ms, with a larger range",
                    self.ceiling.limit,
                    wait.as_millis().max(1)
                ),
            ));
        }
        let mut app = app.lock();
        if let Err(wait) = app.check(now) {
            return Err(Refusal::rate(
                wait,
                format!(
                    "this app has had its {} signatures of the last second over all its \
                     channels, the most one app gets: ask again after {} ms",
                    app.limit,
                    wait.as_millis().max(1)
                ),
            ));
        }
        if !self.bucket.take(now) {
            let wait = self.bucket.retry_after();
            return Err(Refusal::rate(
                wait,
                format!(
                    "this channel is asking for more signatures than the frames it claims earn \
                     (a bucket of 64 that fills two a checkpoint period, at least four a second, \
                     and one for each 512 KiB or 1,024 frames claimed): ask again after {} ms, \
                     with a larger range",
                    wait.as_millis().max(1)
                ),
            ));
        }
        self.ceiling.record(now);
        app.record(now);
        Ok(())
    }

    /// Step 6, after the signature: the range is spent (`last_hi` is its `hi`) and what was
    /// signed is logged, the last [`DelegateLimits::signed_kept`].
    pub(crate) fn signed(&mut self, m: &Message, at_ms: u64) {
        self.last_hi = m.hi;
        if self.log.len() >= self.kept {
            self.log.pop_front();
        }
        self.log.push_back(Signed {
            lo: m.lo,
            hi: m.hi,
            n: m.n,
            digest: m.digest,
            at_ms,
        });
    }

    /// What was signed, oldest first.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn log(&self) -> impl Iterator<Item = &Signed> {
        self.log.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(lo: u64, hi: u64, n: u64) -> Message {
        Message {
            channel: 1,
            epoch: 0,
            lo,
            hi,
            n,
            digest: [0; 32],
        }
    }

    /// Claims that earn without bound: only the ceilings stop a channel and an app.
    const BIG: Claim = Claim {
        octets: 1 << 40,
        frames: 1 << 20,
    };

    #[tokio::test(start_paused = true)]
    async fn the_rate_ceilings_hold_at_4000_per_channel_and_8000_per_app() {
        let limits = DelegateLimits::default();
        let app = Mutex::new(Ceiling::new(limits.sign_ceiling_app));
        let mut a = Signing::new(Duration::from_millis(20), &limits);
        let mut b = Signing::new(Duration::from_millis(20), &limits);
        let now = Instant::now();
        let signed = |s: &mut Signing| {
            (0..6_000)
                .filter(|_| s.rate(BIG, &app, now).is_ok())
                .count()
        };
        assert_eq!(signed(&mut a), 4_000, "a channel's ceiling");
        assert_eq!(signed(&mut b), 4_000, "the app has 8,000 over its channels");
        let mut c = Signing::new(Duration::from_millis(20), &limits);
        assert_eq!(signed(&mut c), 0, "the app's ceiling is spent");
        let refusal = c.rate(BIG, &app, now).unwrap_err();
        assert_eq!(refusal.reason, CkptReason::Rate);
        assert!(refusal.retry.is_some());
        // A second later the window has moved.
        tokio::time::advance(Duration::from_millis(1_001)).await;
        assert!(c.rate(BIG, &app, Instant::now()).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn without_claims_a_channel_gets_its_bucket_and_four_a_second() {
        let limits = DelegateLimits::default();
        let app = Mutex::new(Ceiling::new(limits.sign_ceiling_app));
        let mut s = Signing::new(Duration::from_secs(2), &limits);
        let none = Claim {
            octets: 0,
            frames: 0,
        };
        let first = (0..100)
            .filter(|_| s.rate(none, &app, Instant::now()).is_ok())
            .count();
        assert_eq!(first, 64, "a bucket of 64");
        tokio::time::advance(Duration::from_secs(1)).await;
        let later = (0..100)
            .filter(|_| s.rate(none, &app, Instant::now()).is_ok())
            .count();
        assert_eq!(later, 4, "at least four a second, whatever the period");
    }

    #[test]
    fn the_range_rule() {
        let limits = DelegateLimits::default();
        let mut s = Signing::new(Duration::from_millis(20), &limits);
        s.signed(&message(0, 10, 0), 0);
        assert_eq!(s.last_hi(), 10);
        assert_eq!(
            s.range(&message(9, 12, 0)).unwrap_err().reason,
            CkptReason::Rewind
        );
        assert!(s.range(&message(10, 12, 2)).is_ok());
        assert_eq!(
            s.range(&message(10, 12, 3)).unwrap_err().reason,
            CkptReason::TooMany
        );
        assert_eq!(
            s.range(&message(10, 10 + limits.span_max + 1, 0))
                .unwrap_err()
                .reason,
            CkptReason::SpanTooBig
        );
        assert_eq!(s.log().count(), 1);
        assert_eq!(
            s.range(&message(10, 10 + 5_000, 4_097)).unwrap_err().reason,
            CkptReason::TooMany,
            "more than 4,096 frames"
        );
    }
}
