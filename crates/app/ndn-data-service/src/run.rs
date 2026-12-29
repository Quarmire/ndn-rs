//! The service as a program of its own: it takes in who connects, and stays or ends when nobody
//! uses it (`docs/specs/data-service.md`, §8).

use std::sync::Arc;

use bytes::Bytes;
use ndn_data_client::KeepSyncing;
use ndn_refusal::Refused;
use ndn_sync::DataStore;
use tokio::sync::watch;

use crate::service::Parts;
use crate::store::{self, record};

/// Whether the service stays while no program uses it.
pub(crate) struct KeepsSyncing {
    on_battery: bool,
    /// What the person chose, if they did.
    chosen: watch::Sender<Option<bool>>,
}

impl KeepsSyncing {
    pub(crate) fn open(ds: &Arc<dyn DataStore>, on_battery: bool) -> KeepsSyncing {
        let kept = ds.get(&record("syncing"));
        let chosen = kept.map(|on| on[..] == [1]);
        KeepsSyncing {
            on_battery,
            chosen: watch::Sender::new(chosen),
        }
    }
}

impl Parts {
    pub(crate) fn syncing(&self) -> KeepSyncing {
        match *self.keeps_syncing.chosen.borrow() {
            Some(true) => KeepSyncing::On,
            Some(false) => KeepSyncing::Off,
            None if self.keeps_syncing.on_battery => KeepSyncing::Ask,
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
    use std::time::Duration;

    use tokio::net::UnixListener;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::{Agent, Config, Ended, Service};

    /// How long after nobody could be taken in it is tried again.
    const PAUSE: Duration = Duration::from_millis(100);

    impl Service {
        /// Keep the collections until `stop`, the agent's end, or, on a computer with a battery,
        /// some time after the last program left ([`Config::grace`]), and take in who connects
        /// to `apps`, a socket only this user reaches. Who connects while the store is opened
        /// waits.
        pub async fn run(
            cfg: Config,
            agent: Arc<dyn Agent>,
            apps: UnixListener,
            stop: CancellationToken,
        ) -> Result<Ended, Refused> {
            let grace = cfg.grace;
            let service = Service::open(cfg, agent).await?;
            service.serve_apps(apps, grace, stop).await
        }

        pub(crate) async fn serve_apps(
            &self,
            apps: UnixListener,
            grace: Duration,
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
                why = self.ended() => return Ok(why),
                () = stop.cancelled() => Ended::Closed,
                () = self.parts().unused(grace) => Ended::NoApps,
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
        /// Returns once no program used the service for `grace`, and it is not to stay.
        async fn unused(&self, grace: Duration) {
            let mut open = self.budgets.open();
            let mut chosen = self.keeps_syncing.chosen.subscribe();
            loop {
                let stays = !self.keeps_syncing.on_battery
                    || *chosen.borrow_and_update() == Some(true)
                    || *open.borrow_and_update() > 0;
                let over = async {
                    match stays {
                        true => std::future::pending().await,
                        false => tokio::time::sleep(grace).await,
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
