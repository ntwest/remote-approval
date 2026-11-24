//! Socket activation: the listening sockets systemd passes the key service, each found by its
//! `FileDescriptorName=` rather than by its place in the list.

use std::collections::HashMap;
use std::io;
use std::os::unix::net::UnixListener;

use rustix::net::sockopt::socket_acceptconn;
use rustix::process::getpid;

/// The listening sockets systemd passed this process, each under its `FileDescriptorName=`;
/// `None` when this process was not socket-activated, so the caller binds its own.
///
/// Each listener owns the descriptor systemd passed, marked close-on-exec by `listenfd`, so no
/// process the service starts holds it. `listenfd` would also take descriptors when
/// `LISTEN_PID` is unset, so `LISTEN_PID` is checked here first. It unsets `LISTEN_PID` and
/// `LISTEN_FDS`, which is not safe while another thread reads the environment: call this before
/// starting any thread.
///
/// # Errors
///
/// A passed descriptor that is not a listening Unix stream socket.
pub fn systemd_listeners() -> io::Result<Option<HashMap<String, UnixListener>>> {
    let var = |name| std::env::var(name).ok();
    let Some(names) = passed(
        var("LISTEN_PID").as_deref(),
        var("LISTEN_FDS").as_deref(),
        var("LISTEN_FDNAMES").as_deref(),
        getpid().as_raw_nonzero().get(),
    ) else {
        return Ok(None);
    };
    let mut fds = listenfd::ListenFd::from_env();
    names
        .into_iter()
        .enumerate()
        .map(|(i, name)| {
            let not_listening = || {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("passed socket {i} ({name}) is not listening"),
                )
            };
            let listener = fds.take_unix_listener(i)?.ok_or_else(not_listening)?;
            if !socket_acceptconn(&listener)? {
                return Err(not_listening());
            }
            Ok((name, listener))
        })
        .collect::<io::Result<_>>()
        .map(Some)
}

/// The names of the descriptors `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` pass to process
/// `me`, in order; `None` when they pass none to it. A descriptor without a name is `unknown`,
/// as systemd's own `sd_listen_fds_with_names` has it.
fn passed(
    pid: Option<&str>,
    fds: Option<&str>,
    names: Option<&str>,
    me: i32,
) -> Option<Vec<String>> {
    if pid?.parse::<i32>().ok()? != me {
        return None;
    }
    let count: usize = fds?.parse().ok().filter(|n| *n > 0)?;
    let names = names
        .unwrap_or_default()
        .split(':')
        .chain(std::iter::repeat("unknown"));
    Some(names.take(count).map(str::to_owned).collect())
}

#[cfg(test)]
mod tests {
    use super::passed;

    #[test]
    fn descriptors_take_their_names_in_order() {
        assert_eq!(
            passed(Some("7"), Some("2"), Some("local:seat"), 7),
            Some(vec!["local".to_owned(), "seat".to_owned()])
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
            Some(vec!["seat".to_owned(), "unknown".to_owned()])
        );
    }
}
