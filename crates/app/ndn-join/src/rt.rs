//! Runtime glue: the spawn, sleep and timeout ndn-app uses, and a clock in the same domain as
//! its timers (tokio's natively, so a paused runtime measures in its own time).

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use tokio::time::Instant;
#[cfg(target_arch = "wasm32")]
pub(crate) use web_time::Instant;

pub(crate) use ndn_app::rt::{sleep, spawn, timeout};

use std::time::Duration;

use ndn_refusal::Refused;

/// The longest the host, or the signer of one packet, is waited for.
pub(crate) const ANSWERS_WITHIN: Duration = Duration::from_secs(10);
/// The longest an admission is waited for, which signs a list, its packets and a policy.
/// Giving up on one is safe: the next goes on from what is stored.
pub(crate) const ADMITS_WITHIN: Duration = Duration::from_secs(30);

/// What `f` comes to, or `RetryLater` 164 once `most` has passed: `what` didn't answer.
pub(crate) async fn within<T>(
    most: Duration,
    what: &str,
    f: impl Future<Output = Result<T, Refused>>,
) -> Result<T, Refused> {
    let done = timeout(most, f).await;
    done.unwrap_or_else(|_| Err(crate::refusal::slow(what, most)))
}
