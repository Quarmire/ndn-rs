//! Which process is at the other end of a socket, and that it is that one still. The number alone
//! doesn't say: once a process ended, another one may get it. Only Linux tells more
//! ([`TELLS`]); elsewhere no process is ever the one asked for, and the program that keeps the
//! collections lets in whom it knows itself ([`accept_app`](crate::Service::accept_app), as on
//! Android the Binder says who calls).

#[cfg(target_os = "linux")]
use rustix::fd::OwnedFd;

/// Whether this system tells that a process is still the one that connected.
pub(crate) const TELLS: bool = cfg!(target_os = "linux");

/// Whose the connections are that are counted together.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Whose {
    /// A process as any other of the person's.
    Process(Option<u32>),
    /// All that are in one sandbox: a process there makes as many more as it likes. `None`:
    /// those that can't be looked at.
    Sandbox(Option<String>),
}

impl Whose {
    /// Of a process that sees the files as `its`, for a service that sees them as `own`.
    #[cfg(target_os = "linux")]
    fn of(pid: Option<u32>, own: Option<String>, its: Option<String>) -> Whose {
        match its.is_some() && its == own {
            true => Whose::Process(pid),
            false => Whose::Sandbox(its),
        }
    }
}

/// The process that connected.
pub(crate) struct Peer {
    pid: Option<u32>,
    /// The process, whatever gets its number later.
    #[cfg(target_os = "linux")]
    process: Option<OwnedFd>,
}

impl Peer {
    /// The process `pid` as it is now: call it as soon as the connection is there.
    pub(crate) fn new(pid: Option<u32>) -> Peer {
        Peer {
            pid,
            #[cfg(target_os = "linux")]
            process: pid.and_then(open),
        }
    }

    /// Whose connections it is counted with.
    #[cfg(target_os = "linux")]
    pub(crate) fn whose(&self) -> Whose {
        // A sandbox has mounts of its own.
        let mounts = |of: &str| {
            let at = std::fs::read_link(format!("/proc/{of}/ns/mnt")).ok()?;
            Some(at.to_string_lossy().into_owned())
        };
        let its = self.pid.and_then(|pid| mounts(&pid.to_string()));
        Whose::of(self.pid, mounts("self"), its)
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn whose(&self) -> Whose {
        Whose::Sandbox(None)
    }

    /// For logs.
    pub(crate) fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Whether it is the process `pid`, and lives. Never where the system doesn't tell
    /// ([`TELLS`]).
    pub(crate) fn is(&self, pid: u32) -> bool {
        self.pid == Some(pid) && self.lives()
    }

    #[cfg(target_os = "linux")]
    fn lives(&self) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let Some(process) = &self.process else {
            return false;
        };
        // It can be read once the process ended.
        let mut ended = [PollFd::new(process, PollFlags::IN)];
        poll(&mut ended, Some(&Timespec::default())).is_ok_and(|n| n == 0)
    }

    #[cfg(not(target_os = "linux"))]
    fn lives(&self) -> bool {
        TELLS
    }
}

#[cfg(target_os = "linux")]
fn open(pid: u32) -> Option<OwnedFd> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let pid = Pid::from_raw(pid.try_into().ok()?)?;
    pidfd_open(pid, PidfdFlags::empty()).ok()
}

#[cfg(all(test, target_os = "linux"))]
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

    /// Making more processes doesn't help who is in a sandbox, nor who can't be looked at.
    #[test]
    fn a_sandbox_is_counted_as_one() {
        let of = |pid, its: Option<&str>| {
            let own = Some("mnt:[1]".to_owned());
            Whose::of(Some(pid), own, its.map(str::to_owned))
        };
        assert_ne!(of(1, Some("mnt:[1]")), of(2, Some("mnt:[1]")));
        assert_eq!(of(1, Some("mnt:[2]")), of(2, Some("mnt:[2]")));
        assert_ne!(of(1, Some("mnt:[2]")), of(1, Some("mnt:[3]")));
        assert_eq!(of(1, None), of(2, None));
        let me = Peer::new(Some(std::process::id()));
        assert_eq!(me.whose(), Whose::Process(Some(std::process::id())));
    }
}
