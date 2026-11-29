//! Whether this host's screen is locked, read from Hyprland the way Omarchy's
//! `omarchy-hyprland-session-locked` reads it. Hyprland reports no lock state directly, but an
//! active session lock is one of the reasons a monitor cannot go solitary: `LOCK` in
//! `solitaryBlockedBy`. logind's `LockedHint` is no help: Omarchy's locker does not set it.
//!
//! `approve-pam` runs as root in polkit's helper, so it talks to Hyprland's socket directly
//! rather than running `hyprctl`.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the whole check may take, every instance together.
const TOTAL: Duration = Duration::from_millis(750);

/// Largest answer read.
const MAX_REPLY: usize = 1 << 20;

/// The host's lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    Locked,
    Unlocked,
    /// Hyprland could not say, or could not be asked.
    Unknown,
}

/// The lock state from Hyprland's `j/monitors` answer. A monitor blocked by `LOCK` means locked.
/// Otherwise a monitor Hyprland got far enough to judge, one not blocked by `WORKSPACE`, means
/// unlocked: Hyprland stops at the first reason, so a monitor with no workspace says nothing.
#[must_use]
pub fn from_monitors(json: &str) -> Lock {
    let Ok(serde_json::Value::Array(monitors)) = serde_json::from_str(json) else {
        return Lock::Unknown;
    };
    let blockers = |m: &serde_json::Value| -> Vec<String> {
        m.get("solitaryBlockedBy")
            .and_then(serde_json::Value::as_array)
            .map_or_else(Vec::new, |a| {
                a.iter()
                    .filter_map(|b| b.as_str().map(str::to_owned))
                    .collect()
            })
    };
    if monitors
        .iter()
        .any(|m| blockers(m).iter().any(|b| b == "LOCK"))
    {
        Lock::Locked
    } else if monitors
        .iter()
        .any(|m| !blockers(m).iter().any(|b| b == "WORKSPACE"))
    {
        Lock::Unlocked
    } else {
        Lock::Unknown
    }
}

/// The lock state from every Hyprland instance under `<runtime_dir>/hypr/`, owned by `uid`. Old
/// instances leave their folders behind; a socket that refuses or stays silent is skipped. Any
/// locked instance means locked, else any unlocked one means unlocked. The whole check takes at
/// most `TOTAL`.
///
/// This runs as root in a folder the user owns, so it follows no symlinks, uses only folders and
/// sockets the user owns, and connects through the socket it opened rather than its path. The user
/// can still plant a socket that answers "locked"; that only sends a desktop request to the seat,
/// which `approval-seat <seat> --all` can do anyway.
#[must_use]
pub fn hyprland(runtime_dir: &Path, uid: u32) -> Lock {
    let deadline = Instant::now() + TOTAL;
    let Some(hypr) = open_owned(rustix::fs::CWD, runtime_dir.join("hypr"), uid) else {
        return Lock::Unknown;
    };
    let Ok(mut dir) = rustix::fs::Dir::read_from(&hypr) else {
        return Lock::Unknown;
    };
    let mut result = Lock::Unknown;
    while let Some(Ok(entry)) = dir.next() {
        if Instant::now() >= deadline {
            break;
        }
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let Some(instance) = open_owned(&hypr, name, uid) else {
            continue;
        };
        match ask(&instance, uid, deadline) {
            Lock::Locked => return Lock::Locked,
            Lock::Unlocked => result = Lock::Unlocked,
            Lock::Unknown => {}
        }
    }
    result
}

/// A directory under `at`, not a symlink, owned by `uid`.
fn open_owned<P: rustix::path::Arg>(
    at: impl rustix::fd::AsFd,
    path: P,
    uid: u32,
) -> Option<OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        at,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    (FileType::from_raw_mode(st.st_mode) == FileType::Directory && st.st_uid == uid).then_some(fd)
}

/// Asks one instance's `.socket.sock`, if it is a socket owned by `uid`, until `deadline`.
fn ask(instance: &OwnedFd, uid: u32, deadline: Instant) -> Lock {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
    };
    let Ok(path) = openat(
        instance,
        ".socket.sock",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Lock::Unknown;
    };
    let ok = fstat(&path).is_ok_and(|st| {
        FileType::from_raw_mode(st.st_mode) == FileType::Socket && st.st_uid == uid
    });
    if !ok {
        return Lock::Unknown;
    }
    // Connect through the opened file, so a swapped path cannot redirect it.
    let Ok(addr) = SocketAddrUnix::new(format!("/proc/self/fd/{}", path.as_raw_fd())) else {
        return Lock::Unknown;
    };
    let Ok(sock) = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    ) else {
        return Lock::Unknown;
    };
    // A listener with a full backlog refuses at once rather than blocking.
    if connect(&sock, &addr).is_err() || !write_monitors(&sock, deadline) {
        return Lock::Unknown;
    }
    let Some(reply) = read_monitors(&sock, deadline) else {
        return Lock::Unknown;
    };
    std::str::from_utf8(&reply).map_or(Lock::Unknown, from_monitors)
}

/// Writes `j/monitors`. `false` is a timeout or a broken socket.
fn write_monitors(sock: &OwnedFd, deadline: Instant) -> bool {
    let mut request: &[u8] = b"j/monitors";
    while !request.is_empty() {
        if !ready(sock, rustix::event::PollFlags::OUT, deadline) {
            return false;
        }
        match rustix::io::write(sock, request) {
            Ok(n) => request = &request[n..],
            Err(rustix::io::Errno::AGAIN) => {}
            Err(_) => return false,
        }
    }
    true
}

/// The answer, capped at [`MAX_REPLY`]. `None` is a timeout, a long answer, or a broken socket.
fn read_monitors(sock: &OwnedFd, deadline: Instant) -> Option<Vec<u8>> {
    let mut reply = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if !ready(sock, rustix::event::PollFlags::IN, deadline) {
            return None;
        }
        match rustix::io::read(sock, &mut buf) {
            Ok(0) => return Some(reply),
            Ok(n) if reply.len() + n <= MAX_REPLY => reply.extend_from_slice(&buf[..n]),
            Err(rustix::io::Errno::AGAIN) => {}
            _ => return None,
        }
    }
}

/// Waits until `fd` is ready for `what` or `deadline` passes.
fn ready(fd: &OwnedFd, what: rustix::event::PollFlags, deadline: Instant) -> bool {
    use rustix::event::{PollFd, Timespec, poll};
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return false;
    }
    let ts = Timespec {
        tv_sec: i64::try_from(left.as_secs()).unwrap_or(0),
        tv_nsec: i64::from(left.subsec_nanos()),
    };
    let mut fds = [PollFd::new(fd, what)];
    poll(&mut fds, Some(&ts)).is_ok_and(|n| n > 0)
}
