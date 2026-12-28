//! Which process is at the other end of a socket, and that it is that one still. The number alone
//! doesn't say: once a process ended, another one may get it.

#[cfg(any(target_os = "linux", target_os = "android"))]
use rustix::fd::OwnedFd;

/// The process that connected.
pub(crate) struct Peer {
    pid: Option<u32>,
    /// Where the system has such a thing: the process, whatever gets its number later.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    process: Option<OwnedFd>,
}

impl Peer {
    /// The process `pid` as it is now: call it as soon as the connection is there.
    pub(crate) fn new(pid: Option<u32>) -> Peer {
        Peer {
            pid,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            process: pid.and_then(open),
        }
    }

    /// For logs.
    pub(crate) fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Whether it is the process `pid`, and lives.
    pub(crate) fn is(&self, pid: u32) -> bool {
        self.pid == Some(pid) && self.lives()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn lives(&self) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let Some(process) = &self.process else {
            return false;
        };
        // It can be read once the process ended.
        let mut ended = [PollFd::new(process, PollFlags::IN)];
        poll(&mut ended, Some(&Timespec::default())).is_ok_and(|n| n == 0)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn lives(&self) -> bool {
        true
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open(pid: u32) -> Option<OwnedFd> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let pid = Pid::from_raw(pid.try_into().ok()?)?;
    pidfd_open(pid, PidfdFlags::empty()).ok()
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;

    /// A process that ended is no longer who connected, though its number may be back.
    #[test]
    fn a_process_that_ended_is_not_taken_for_another() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let peer = Peer::new(Some(child.id()));
        assert!(peer.is(child.id()));
        assert!(!peer.is(child.id() + 1));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!peer.is(child.id()));
        assert!(!Peer::new(None).is(0));
    }
}
