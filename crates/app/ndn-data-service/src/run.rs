//! The service as a program of its own: it takes in who connects, and stays or ends when nobody
//! uses it (`docs/specs/data-service.md`, §8).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_data_client::KeepSyncing;
use ndn_refusal::Refused;
use ndn_sync::DataStore;
use tokio::sync::watch;

use crate::service::Parts;
use crate::store::{self, record};

/// Whether the service stays while no program uses it.
pub(crate) struct KeepsSyncing {
    /// How long after the last program left it ends, unless they chose otherwise.
    leaves_after: Option<Duration>,
    /// What the person chose, if they did.
    chosen: watch::Sender<Option<bool>>,
}

impl KeepsSyncing {
    pub(crate) fn open(ds: &Arc<dyn DataStore>, leaves_after: Option<Duration>) -> KeepsSyncing {
        let kept = ds.get(&record("syncing"));
        let chosen = kept.map(|on| on[..] == [1]);
        KeepsSyncing {
            leaves_after,
            chosen: watch::Sender::new(chosen),
        }
    }
}

impl Parts {
    pub(crate) fn syncing(&self) -> KeepSyncing {
        match *self.keeps_syncing.chosen.borrow() {
            Some(true) => KeepSyncing::On,
            Some(false) => KeepSyncing::Off,
            None if self.keeps_syncing.leaves_after.is_some() => KeepSyncing::Ask,
            None => KeepSyncing::On,
        }
    }

    pub(crate) async fn set_syncing(&self, on: bool) -> Result<(), Refused> {
        let kept = Bytes::copy_from_slice(&[u8::from(on)]);
        self.ds.insert(record("syncing"), kept);
        store::sync(&self.ds).await?;
        self.keeps_syncing.chosen.send_replace(Some(on));
        Ok(())
    }
}

#[cfg(unix)]
mod unix {
    use tokio::net::UnixListener;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{Ended, Service};

    /// How long after nobody could be taken in it is tried again.
    const PAUSE: Duration = Duration::from_millis(100);

    impl Service {
        /// Take in who connects to `apps`, a socket only this user reaches, until `stop`, the
        /// agent's end, or, on a computer with a battery, some time after the last program left
        /// ([`Config::grace`](crate::Config::grace)); then the service has ended. Bind the socket
        /// once the service is open: a pass is good for a short while only, and would run out
        /// while its program waits.
        ///
        /// `FixLocal` 194 when the store failed, as on a full disk: the service has ended, and
        /// whoever has it started starts it again.
        pub async fn run(
            &self,
            apps: UnixListener,
            stop: CancellationToken,
        ) -> Result<Ended, Refused> {
            let takes = async {
                loop {
                    match apps.accept().await {
                        Ok((socket, _)) => self.accept(socket),
                        Err(e) => {
                            tracing::warn!(%e, "a program could not be taken in");
                            tokio::time::sleep(PAUSE).await;
                        }
                    }
                }
            };
            let why = tokio::select! {
                () = takes => Ended::Closed,
                why = self.ended() => {
                    self.parts().end(why).await?;
                    return Ok(why);
                }
                () = stop.cancelled() => Ended::Closed,
                () = self.parts().unused() => Ended::NoApps,
            };
            // Nobody comes in between who hears nothing.
            drop(apps);
            self.parts().end(why).await?;
            Ok(why)
        }

        /// Whether the collections are kept up to date while no program uses them, now and at
        /// each change: for who has it started at login.
        pub fn keeps_syncing(&self) -> watch::Receiver<Option<bool>> {
            self.parts().keeps_syncing.chosen.subscribe()
        }
    }

    impl Parts {
        /// Returns once no program used the service for a while, and it is not to stay.
        async fn unused(&self) {
            let mut open = self.budgets.open();
            let mut chosen = self.keeps_syncing.chosen.subscribe();
            loop {
                let stays = *chosen.borrow_and_update() == Some(true);
                let stays = *open.borrow_and_update() > 0 || stays;
                let over = async {
                    match self.keeps_syncing.leaves_after.filter(|_| !stays) {
                        None => std::future::pending().await,
                        Some(after) => tokio::time::sleep(after).await,
                    }
                };
                tokio::select! {
                    () = over => return,
                    r = open.changed() => if r.is_err() { return },
                    r = chosen.changed() => if r.is_err() { return },
                }
            }
        }
    }
}
