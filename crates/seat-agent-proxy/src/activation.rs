//! Socket activation: the listening sockets systemd passes the key service, each found by its
//! `FileDescriptorName=` rather than by its place in the list.

use std::collections::HashMap;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::net::UnixListener;

use rustix::net::AddressFamily;
use rustix::net::sockopt::{socket_acceptconn, socket_domain};
use rustix::process::{PidfdFlags, PidfdGetfdFlags, getpid, pidfd_getfd, pidfd_open};

/// The first descriptor systemd passes (`SD_LISTEN_FDS_START`).
const FIRST_FD: RawFd = 3;

/// The listening sockets systemd passed this process, each under its `FileDescriptorName=`;
/// `None` when this process was not socket-activated, so the caller binds its own.
///
/// Each is a close-on-exec copy, taken through `pidfd_getfd` on this process, which needs no
/// `unsafe`. The descriptor systemd passed stays open and is inherited by child processes:
/// closing a descriptor by number would need `unsafe`.
///
/// # Errors
///
/// A passed descriptor that cannot be copied, or that is not a listening Unix socket.
pub fn systemd_listeners() -> io::Result<Option<HashMap<String, UnixListener>>> {
    let var = |name| std::env::var(name).ok();
    let Some(fds) = passed(
        var("LISTEN_PID").as_deref(),
        var("LISTEN_FDS").as_deref(),
        var("LISTEN_FDNAMES").as_deref(),
        getpid().as_raw_nonzero().get(),
    ) else {
        return Ok(None);
    };
    let me = pidfd_open(getpid(), PidfdFlags::empty())?;
    fds.into_iter()
        .map(|(fd, name)| {
            let copy = pidfd_getfd(&me, fd, PidfdGetfdFlags::empty())?;
            if socket_domain(&copy)? != AddressFamily::UNIX || !socket_acceptconn(&copy)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("passed descriptor {fd} ({name}) is not a listening Unix socket"),
                ));
            }
            Ok((name, UnixListener::from(copy)))
        })
        .collect::<io::Result<_>>()
        .map(Some)
}

/// The descriptors `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` pass to process `me`, each
/// with its name; `None` when they pass none to it. A descriptor without a name is `unknown`,
/// as systemd's own `sd_listen_fds_with_names` has it.
fn passed(
    pid: Option<&str>,
    fds: Option<&str>,
    names: Option<&str>,
    me: i32,
) -> Option<Vec<(RawFd, String)>> {
    if pid?.parse::<i32>().ok()? != me {
        return None;
    }
    let count: RawFd = fds?.parse().ok().filter(|n| *n > 0)?;
    let names = names
        .unwrap_or_default()
        .split(':')
        .chain(std::iter::repeat("unknown"));
    Some(
        (FIRST_FD..FIRST_FD.checked_add(count)?)
            .zip(names.map(str::to_owned))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::passed;

    #[test]
    fn descriptors_take_their_names_in_order() {
        assert_eq!(
            passed(Some("7"), Some("2"), Some("local:seat"), 7),
            Some(vec![(3, "local".to_owned()), (4, "seat".to_owned())])
        );
    }

    #[test]
    fn descriptors_meant_for_another_process_are_not_taken() {
        assert_eq!(passed(Some("8"), Some("2"), Some("local:seat"), 7), None);
        assert_eq!(passed(None, Some("2"), Some("local:seat"), 7), None);
        assert_eq!(passed(Some("7"), None, None, 7), None);
        assert_eq!(passed(Some("7"), Some("0"), None, 7), None);
        assert_eq!(passed(Some("7"), Some("x"), None, 7), None);
    }

    #[test]
    fn a_missing_name_is_unknown() {
        assert_eq!(
            passed(Some("7"), Some("2"), Some("seat"), 7),
            Some(vec![(3, "seat".to_owned()), (4, "unknown".to_owned())])
        );
    }
}
