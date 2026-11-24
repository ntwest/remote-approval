//! Seat name to a checked forwarded ssh-agent socket on this host (B).
//!
//! A session belongs to a seat when logind's `RemoteHost` for it is one of the seat's
//! addresses. logind's leader is the root `sshd-session … [postauth]` process; its child,
//! running as the user, owns the forwarded socket, which OpenSSH 10.6 puts in `~/.ssh/agent/`
//! named `s.<random>.sshd.<owner pid>.<random>` (checked on the Legion, 2026-11-23). Before
//! handing a socket out, [`resolve`] checks the owner's parent is a leader from the seat, holds
//! a pidfd for the owner, connects, and checks the listener's peer credentials are the owner
//! and the requester's uid. A socket a user process made under that name fails the check.

mod sessions;

use std::fs;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rustix::process::{Pid, PidfdFlags, pidfd_open};

pub use seat_choice::SeatFile;
pub use sessions::Logind;

/// One SSH session of a user, as logind records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSession {
    pub leader_pid: u32,
    pub remote_host: String,
    pub uid: u32,
}

/// The SSH sessions of a user.
pub trait Sessions {
    fn ssh_sessions(&self, uid: u32) -> Vec<SshSession>;
}

/// The addresses a seat name stands for.
pub trait SeatAddresses {
    fn addresses(&self, seat: &str) -> Vec<IpAddr>;

    /// The seat an address belongs to. None by default: only the seats file knows.
    fn seat_for(&self, _ip: IpAddr) -> Option<String> {
        None
    }
}

/// A checked, connected forwarded agent socket.
#[derive(Debug)]
pub struct Resolved {
    pub socket: PathBuf,
    pub leader_pid: u32,
    /// The `sshd-session` child that listens on the socket.
    pub owner_pid: u32,
    /// A pidfd for the owner.
    pub pidfd: OwnedFd,
    pub stream: UnixStream,
}

/// Finds the named seat's forwarded socket for `uid`, or `None`. Never falls back to another
/// seat. With several candidates the newest socket wins.
#[must_use]
pub fn resolve(
    seat: &str,
    uid: u32,
    home: &Path,
    sessions: &dyn Sessions,
    addrs: &dyn SeatAddresses,
) -> Option<Resolved> {
    resolve_from(seat, None, uid, home, sessions, addrs)
}

/// As [`resolve`], but with `Some(leader)` only that SSH session's socket qualifies: the one the
/// request came through.
#[must_use]
pub fn resolve_from(
    seat: &str,
    leader: Option<u32>,
    uid: u32,
    home: &Path,
    sessions: &dyn Sessions,
    addrs: &dyn SeatAddresses,
) -> Option<Resolved> {
    let seat_addrs = addrs.addresses(seat);
    if seat_addrs.is_empty() {
        return None;
    }
    let leaders: Vec<u32> = sessions
        .ssh_sessions(uid)
        .into_iter()
        .filter(|s| s.uid == uid)
        .filter(|s| {
            s.remote_host
                .parse::<IpAddr>()
                .is_ok_and(|ip| seat_addrs.contains(&ip))
        })
        .map(|s| s.leader_pid)
        .filter(|l| leader.is_none_or(|want| want == *l))
        .collect();
    let mut candidates: Vec<(SystemTime, PathBuf, u32, u32)> =
        fs::read_dir(home.join(".ssh/agent"))
            .ok()?
            .flatten()
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                if !meta.file_type().is_socket() {
                    return None;
                }
                let owner = owner_of(&e.file_name().to_string_lossy())?;
                let leader = parent_of(owner)?;
                leaders
                    .contains(&leader)
                    .then(|| Some((meta.modified().ok()?, e.path(), leader, owner)))?
            })
            .collect();
    candidates.sort_by_key(|c| std::cmp::Reverse(c.0));
    candidates
        .into_iter()
        .find_map(|(_, path, leader, owner)| check(path, leader, owner, uid))
}

/// The parent pid of `pid`, from `/proc/<pid>/stat`.
fn parent_of(pid: u32) -> Option<u32> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &text[text.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// The owner pid in an OpenSSH forwarded-socket name, `s.<r>.sshd.<pid>.<r>`.
fn owner_of(name: &str) -> Option<u32> {
    let parts: Vec<&str> = name.split('.').collect();
    match parts.as_slice() {
        ["s", _, "sshd", pid, _] => pid.parse().ok(),
        _ => None,
    }
}

fn check(socket: PathBuf, leader_pid: u32, owner_pid: u32, uid: u32) -> Option<Resolved> {
    let pid = Pid::from_raw(i32::try_from(owner_pid).ok()?)?;
    let pidfd = pidfd_open(pid, PidfdFlags::empty()).ok()?;
    let stream = UnixStream::connect(&socket).ok()?;
    let cred = rustix::net::sockopt::socket_peercred(&stream).ok()?;
    let peer_pid = u32::try_from(cred.pid.as_raw_nonzero().get()).ok()?;
    if peer_pid != owner_pid || cred.uid.as_raw() != uid {
        return None;
    }
    // The owner must still be alive and still the leader's child: a pidfd turns readable once
    // its process exits, and a reused pid would have another parent.
    if !alive(&pidfd) || parent_of(owner_pid) != Some(leader_pid) {
        return None;
    }
    Some(Resolved {
        socket,
        leader_pid,
        owner_pid,
        pidfd,
        stream,
    })
}

/// True while the process behind `pidfd` has not exited.
#[must_use]
pub fn alive(pidfd: &OwnedFd) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&zero)).is_ok_and(|n| n == 0)
}
