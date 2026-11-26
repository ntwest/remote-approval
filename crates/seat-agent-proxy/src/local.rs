//! The local socket's caller: the seat's own ssh, told apart from anything else by its
//! `/proc/<pid>` entries, and the host its command line names.

use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::pin::{runs, stat};

/// ssh's options that take an argument, from the `getopt` string in OpenSSH's `ssh.c`.
const TAKES_ARGUMENT: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// `-o` options that make ssh load a library or run a program which could talk to the key, or
/// name a different host than the one on the command line. ssh compares them without case.
/// `-I` sets `PKCS11Provider`, and `-F` names a config file that may set any of them.
/// `HostName` and `CanonicalizeHostname` in `~/.ssh/config` stay outside this check: the command
/// line is what this reads.
const OVERRIDES: [&str; 5] = [
    "SecurityKeyProvider",
    "PKCS11Provider",
    "ProxyCommand",
    "HostName",
    "CanonicalizeHostname",
];

/// The process on the other end of a local connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub pid: i32,
    /// Its start time, which tells it apart from a later process with its pid.
    pub start: u64,
    /// Whether it is the configured ssh, of this user, with none of [`OVERRIDES`] and no `-F`
    /// on its command line, no `LD_` loader variable in its environment, and still the same
    /// process once all of that was read.
    pub verified: bool,
    /// The host its command line names, for a plain `publickey` login, which names none.
    pub destination: Option<String>,
    /// Its whole command line as `/proc/<pid>/cmdline` gave it, arguments joined with single
    /// spaces; `None` when that could not be read. Reported text, shown on the card cleaned.
    pub command: Option<String>,
}

/// Who is on the other end of `stream`, where `ssh_exe` is the seat's ssh.
///
/// Verified means only what `/proc/<pid>` shows. Accepted limits, which a same-user process
/// can use: a `ProxyCommand`, `PKCS11Provider` or `SecurityKeyProvider` in `~/.ssh/config` or
/// a file it includes; a process that connects, then has the connecting process exec ssh while
/// a child it forked talks on the socket; and ptrace of a running ssh by the same user.
pub(crate) fn caller(stream: &UnixStream, ssh_exe: &Path) -> Caller {
    let mut c = Caller {
        pid: 0,
        start: 0,
        verified: false,
        destination: None,
        command: None,
    };
    let Ok(cred) = rustix::net::sockopt::socket_peercred(stream) else {
        return c;
    };
    c.pid = cred.pid.as_raw_nonzero().get();
    let Some((_, start)) = stat(c.pid) else {
        return c;
    };
    c.start = start;
    let is_ssh = cred.uid == rustix::process::getuid() && runs(c.pid, ssh_exe);
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", c.pid)).unwrap_or_default();
    let args: Vec<String> = cmdline
        .split(|&b| b == 0)
        .skip(1)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let line = parse(&args);
    // The loader reads these before ssh runs; an unreadable environment counts as one.
    let loader_free = std::fs::read(format!("/proc/{}/environ", c.pid))
        .is_ok_and(|env| !env.split(|&b| b == 0).any(|v| v.starts_with(b"LD_")));
    // A pid taken over by another process meanwhile: what was read belongs to neither.
    if stat(c.pid).map(|(_, s)| s) != Some(start) {
        return c;
    }
    c.verified = is_ssh && loader_free && !line.overridden;
    c.destination = line.host;
    c.command = command_line(&cmdline);
    c
}

/// A process's `/proc/<pid>/cmdline` as one line: its NUL-separated arguments joined with single
/// spaces, only the final terminator dropped so an empty argument stays. Cleaned and capped like
/// every reported text, so a huge or hostile argv can neither hide text nor outgrow the card's
/// fetched text. `None` when there is no command line.
fn command_line(cmdline: &[u8]) -> Option<String> {
    let body = cmdline.strip_suffix(&[0]).unwrap_or(cmdline);
    if body.is_empty() {
        return None;
    }
    let joined = body
        .split(|&b| b == 0)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    Some(card_client::clean_text(&joined))
}

/// What an ssh command line says.
#[derive(Debug, Default, PartialEq, Eq)]
struct SshLine {
    host: Option<String>,
    overridden: bool,
}

/// Reads ssh's arguments as ssh does: options before and after the destination, up to the
/// remote command or `--`.
fn parse(args: &[String]) -> SshLine {
    let mut line = SshLine::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            if line.host.is_none() {
                line.host = args.next().map(|a| host_of(a));
            }
            break;
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            if line.host.is_some() {
                // The remote command, whose words are not ssh's options.
                break;
            }
            line.host = Some(host_of(arg));
            continue;
        };
        for (at, flag) in flags.char_indices() {
            if !TAKES_ARGUMENT.contains(flag) {
                continue;
            }
            let rest = flags.get(at + flag.len_utf8()..).unwrap_or_default();
            let value = if rest.is_empty() {
                args.next().map_or("", String::as_str)
            } else {
                rest
            };
            // `-I` is PKCS11Provider's own flag; `-F` names a config file that may set any.
            line.overridden |= matches!(flag, 'I' | 'F') || (flag == 'o' && overrides(value));
            break;
        }
    }
    line
}

/// Whether `-o` value `value` sets one of [`OVERRIDES`], as `Name=value` or `Name value`.
fn overrides(value: &str) -> bool {
    let name = value
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == '=')
        .next()
        .unwrap_or_default()
        .trim_matches('"');
    OVERRIDES.iter().any(|o| name.eq_ignore_ascii_case(o))
}

/// The host in ssh's destination: `[user@]host` or `ssh://[user@]host[:port]`.
fn host_of(destination: &str) -> String {
    let uri = destination.strip_prefix("ssh://");
    let rest = uri.map_or(destination, |r| r.split('/').next().unwrap_or_default());
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let host = match (uri, host.strip_prefix('[')) {
        // `[address]:port`, for an IPv6 address.
        (Some(_), Some(bracketed)) => bracketed.split(']').next().unwrap_or_default(),
        (Some(_), None) => host.split(':').next().unwrap_or_default(),
        (None, _) => host,
    };
    host.to_owned()
}

#[cfg(test)]
mod tests {
    use super::{SshLine, command_line, host_of, parse};

    #[test]
    fn the_command_line_keeps_empty_arguments_and_drops_only_the_trailing_one() {
        assert_eq!(command_line(b"ssh\0\0x\0").as_deref(), Some("ssh  x"));
        assert_eq!(command_line(b"ssh\0h").as_deref(), Some("ssh h"));
        assert_eq!(command_line(b"ssh\0h\0\0").as_deref(), Some("ssh h "));
    }

    #[test]
    fn an_unreadable_command_line_gives_none() {
        assert_eq!(command_line(b""), None);
        assert_eq!(command_line(b"\0"), None);
    }

    fn line(args: &[&str]) -> SshLine {
        parse(&args.iter().map(|&a| a.to_owned()).collect::<Vec<_>>())
    }

    fn host(args: &[&str]) -> Option<String> {
        line(args).host
    }

    #[test]
    fn the_destination_is_the_first_word_not_an_option_or_its_argument() {
        assert_eq!(host(&["laptop"]).as_deref(), Some("laptop"));
        assert_eq!(
            host(&["-p", "22", "root@laptop", "ls"]).as_deref(),
            Some("laptop")
        );
        assert_eq!(host(&["-vp22", "-A", "laptop"]).as_deref(), Some("laptop"));
        assert_eq!(
            host(&["-l", "admin", "--", "laptop"]).as_deref(),
            Some("laptop")
        );
        assert_eq!(host(&["-v"]), None);
        assert_eq!(host(&["-o"]), None);
    }

    #[test]
    fn ssh_uris_name_their_host() {
        assert_eq!(host_of("ssh://root@laptop:2222"), "laptop");
        assert_eq!(host_of("ssh://laptop/"), "laptop");
        assert_eq!(host_of("ssh://[fe80::1]:22"), "fe80::1");
        assert_eq!(host_of("a@b@laptop"), "laptop");
    }

    #[test]
    fn overrides_are_found_in_every_spelling_and_only_as_options() {
        for args in [
            &["-oProxyCommand=x", "h"][..],
            &["-o", "proxycommand x", "h"],
            &["-o", "\"PKCS11Provider\"=x", "h"],
            &["-Cvo", "SecurityKeyProvider=x", "h"],
            &["-Ix.so", "h"],
            &["h", "-o", "ProxyCommand=x"],
            &["-F", "evil.conf", "h"],
            &["-Fevil.conf", "h"],
            &["-CvF", "evil.conf", "h"],
            &["-o", "HostName=other", "h"],
            &["-oHostName=elsewhere", "h"],
            &["-o", "CanonicalizeHostname=yes", "h"],
            &["-ocanonicalizehostname=yes", "h"],
        ] {
            assert!(line(args).overridden, "{args:?}");
        }
        for args in [
            &["-o", "ProxyJump=b", "h"][..],
            &["h", "echo", "-oProxyCommand=x"],
            &["--", "h", "-oProxyCommand=x"],
            &["-l", "-oProxyCommand=x", "h"],
        ] {
            assert!(!line(args).overridden, "{args:?}");
        }
    }
}
