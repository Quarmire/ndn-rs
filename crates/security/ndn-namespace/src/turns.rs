//! What somebody asks of this device goes before what it does by itself: a
//! look for newer trust contexts gives way at once, and begins again after.

use tokio::sync::watch;

/// How many of each run now.
#[derive(Default)]
pub(crate) struct Turns {
    asked: watch::Sender<usize>,
    looks: watch::Sender<usize>,
}

/// One that is counted while it lives.
pub(crate) struct Counted<'a>(&'a watch::Sender<usize>);

impl<'a> Counted<'a> {
    fn new(of: &'a watch::Sender<usize>) -> Self {
        of.send_modify(|n| *n += 1);
        Self(of)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl Turns {
    /// Begin what somebody asked for: every look has ended when this returns,
    /// and none begins while what it returns lives.
    pub(crate) async fn first(&self) -> Counted<'_> {
        let first = Counted::new(&self.asked);
        // Never closed: the sender is `self`'s.
        let _ = self.looks.subscribe().wait_for(|n| *n == 0).await;
        first
    }

    /// Run `look` while nothing is asked for: dropped when something is, and
    /// made anew after it.
    pub(crate) async fn when_free<T, F>(&self, look: impl Fn() -> F) -> T
    where
        F: Future<Output = T>,
    {
        let mut asked = self.asked.subscribe();
        loop {
            let _ = asked.wait_for(|n| *n == 0).await;
            let _one = Counted::new(&self.looks);
            // One asked for before it was counted doesn't wait for it: it
            // finds none, or this sees it here.
            tokio::select! {
                biased;
                _ = asked.wait_for(|n| *n > 0) => {}
                done = look() => return done,
            }
        }
    }
}
