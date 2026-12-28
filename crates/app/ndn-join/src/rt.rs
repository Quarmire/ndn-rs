//! Runtime glue: the spawn, sleep and timeout ndn-app uses, and a clock in the same domain as
//! its timers (tokio's natively, so a paused runtime measures in its own time).

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use tokio::time::Instant;
#[cfg(target_arch = "wasm32")]
pub(crate) use web_time::Instant;

pub(crate) use ndn_app::rt::{sleep, spawn, timeout};
