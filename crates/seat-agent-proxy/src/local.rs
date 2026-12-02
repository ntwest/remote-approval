//! The local socket's caller: the seat's own ssh, told apart from anything else by its
//! `/proc/<pid>` entries, and the host its command line names.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::pin::{runs, stat};

/// ssh's options that take an argument, from the `getopt` string in OpenSSH's `ssh.c`.
const TAKES_ARGUMENT: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// `-o` options that make ssh load a library or run a program which could talk to the key, or
/// name a different host than the one on the command line. ssh compares them without case.
/// `-I` sets `PKCS11Provider`. `-F` names a config file that may set any of them: the file is
/// read, and only a plain one passes (see [`plain_config`]).
/// `HostName` and `CanonicalizeHostname` in `~/.ssh/config` stay outside this check: the command
/// line is what this reads. `Include` and `Match` read another file or run a program, which may
/// set any of them.
const OVERRIDES: [&str; 7] = [
    "SecurityKeyProvider",
    "PKCS11Provider",
    "ProxyCommand",
    "HostName",
    "CanonicalizeHostname",
    "Include",
    "Match",
];

/// The process on the other end of a local connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub pid: i32,
    /// Its start time, which tells it apart from a later process with its pid.
    pub start: u64,
    /// Whether it is the configured ssh, of this user, with none of [`OVERRIDES`] on its command
    /// line, every `-F` file plain (see [`plain_config`]), no `LD_` loader variable in its
    /// environment, and still the same process once all of that was read.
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
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let configs_plain = line
        .configs
        .iter()
        .all(|f| plain_config(Path::new(f), cred.uid.as_raw(), home.as_deref()));
    // A pid taken over by another process meanwhile: what was read belongs to neither.
    if stat(c.pid).map(|(_, s)| s) != Some(start) {
        return c;
    }
    c.verified = is_ssh && loader_free && !line.overridden && configs_plain;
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
    /// Each `-F` file, as written.
    configs: Vec<String>,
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
            // `-I` is PKCS11Provider's own flag; a `-F` file is read before it counts.
            line.overridden |= flag == 'I' || (flag == 'o' && overrides(value));
            if flag == 'F' {
                line.configs.push(value.to_owned());
            }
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

/// The largest `-F` file read; a bigger one is not plain.
const CONFIG_MAX_BYTES: u64 = 64 * 1024;

/// Keywords a plain `-F` file may set, besides `Host` and the two `Include`s: none of them can
/// load code, run a program, name another host or another key, or weaken host key checks.
const PLAIN_KEYWORDS: [&str; 9] = [
    "ServerAliveInterval",
    "ServerAliveCountMax",
    "ConnectTimeout",
    "ConnectionAttempts",
    "TCPKeepAlive",
    "BatchMode",
    "Compression",
    "LogLevel",
    "NumberOfPasswordPrompts",
];

/// Whether `-F` file `path` is plain: `none`, or an absolute, regular file, not a link, owned by
/// `uid` in a folder owned by `uid`, neither writable by anyone else, under folders that are not
/// links, are owned by root or `uid`, and that nobody else can write to unless sticky, like
/// `/tmp`; and whose text passes [`plain_config_text`]. Herdr's remote connections write such a
/// file, and keep it while they run.
///
/// The file is read when the caller asks to sign, not when ssh read it; only `uid` can change it
/// in between, the accepted same-user limit. The path is read in the seat's own mount namespace.
fn plain_config(path: &Path, uid: u32, home: Option<&Path>) -> bool {
    if path == Path::new("none") {
        return true;
    }
    let Some(folder) = path.parent() else {
        return false;
    };
    let file_ok = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && private(&m, uid));
    if !path.is_absolute() || !folder_plain(folder, uid) || !file_ok {
        return false;
    }
    read_plain(path, uid).is_some_and(|text| plain_config_text(&text, home))
}

/// Whether `m` is owned by `uid` and writable by no one else.
fn private(m: &std::fs::Metadata, uid: u32) -> bool {
    m.uid() == uid && m.mode() & 0o022 == 0
}

/// Whether `folder` is a real directory private to `uid`, under real directories owned by root or
/// `uid` that others cannot write unless sticky.
fn folder_plain(folder: &Path, uid: u32) -> bool {
    let folder_ok = std::fs::symlink_metadata(folder).is_ok_and(|m| m.is_dir() && private(&m, uid));
    folder_ok
        && folder.ancestors().skip(1).all(|a| {
            std::fs::symlink_metadata(a).is_ok_and(|m| {
                m.is_dir()
                    && (m.uid() == 0 || m.uid() == uid)
                    && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0)
            })
        })
}

/// The text of the file at `path`, read through one open handle that is still a regular file
/// private to `uid`, at most [`CONFIG_MAX_BYTES`].
fn read_plain(path: &Path, uid: u32) -> Option<String> {
    let mut text = String::new();
    let file = std::fs::File::open(path).ok()?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && private(&m, uid))
    {
        return None;
    }
    file.take(CONFIG_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= CONFIG_MAX_BYTES).then_some(text)
}

/// Whether config text sets only [`PLAIN_KEYWORDS`] with one plain word each, `Host` lines, and
/// `Include`s of the user's own config and the system one, which ssh would read anyway.
/// Only printable ASCII and ssh's own whitespace (space, tab, CR before LF, LF) are allowed, so nothing
/// depends on where Rust and ssh disagree about Unicode spaces or a NUL.
fn plain_config_text(text: &str, home: Option<&Path>) -> bool {
    if !text
        .chars()
        .all(|c| c.is_ascii_graphic() || ssh_space(c) || c == '\n')
        || text.replace("\r\n", "\n").contains('\r')
    {
        return false;
    }
    let own = home.map(|h| h.join(".ssh/config"));
    text.split('\n').all(|raw| plain_line(raw, own.as_deref()))
}

/// ssh's own whitespace within a line.
fn ssh_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r')
}

/// Whether one config line is blank, a comment, a `Host` line, an `Include` of `own` or the
/// system config, or a plain keyword with one plain word.
fn plain_line(raw: &str, own: Option<&Path>) -> bool {
    let l = raw.trim_matches(ssh_space);
    if l.is_empty() || l.starts_with('#') {
        return true;
    }
    let (keyword, rest) = l
        .split_once(|c: char| ssh_space(c) || c == '=')
        .unwrap_or((l, ""));
    let value = rest.trim_start_matches(|c: char| ssh_space(c) || c == '=');
    if keyword.eq_ignore_ascii_case("Host") {
        return !value.is_empty() && !value.contains('#');
    }
    if keyword.eq_ignore_ascii_case("Include") {
        let path = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        return path == "~/.ssh/config"
            || path == "/etc/ssh/ssh_config"
            || own.is_some_and(|o| Path::new(path) == o);
    }
    PLAIN_KEYWORDS
        .iter()
        .any(|k| keyword.eq_ignore_ascii_case(k))
        && !value.is_empty()
        && value.chars().all(|c| c.is_ascii_alphanumeric())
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
    use super::{SshLine, command_line, host_of, parse, plain_config, plain_config_text};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const HERDR: &str = "Include \"/home/u/.ssh/config\"\nInclude \"/etc/ssh/ssh_config\"\nHost *\n  ServerAliveInterval 15\n  ServerAliveCountMax 4\n";

    fn plain(text: &str) -> bool {
        plain_config_text(text, Some(Path::new("/home/u")))
    }

    #[test]
    fn herdrs_config_is_plain() {
        assert!(plain(HERDR));
        assert!(plain(
            "# c\n\nInclude ~/.ssh/config\nBatchMode=yes\nhost a b\n"
        ));
    }

    #[test]
    fn ssh_spacing_is_read_as_ssh_reads_it() {
        assert!(plain(
            "Host *\r\n\tServerAliveInterval\t15\r\nBATCHMODE = yes\n"
        ));
        assert!(plain("Include=\"/etc/ssh/ssh_config\"\n"));
        for text in [
            "ServerAliveInterval\u{a0}15",
            "ServerAliveInterval 15\0ProxyCommand x",
            "Host *\rProxyCommand x",
        ] {
            assert!(!plain(text), "{text:?}");
        }
    }

    #[test]
    fn include_and_match_on_the_command_line_override() {
        assert!(line(&["-o", "Include=/tmp/x.conf", "h"]).overridden);
        assert!(line(&["-oMatch exec true", "h"]).overridden);
    }

    #[test]
    fn a_config_that_can_run_or_load_code_or_move_the_login_is_not_plain() {
        for text in [
            "ProxyCommand nc %h %p",
            "Host *\n  ProxyJump b",
            "Match exec true",
            "PKCS11Provider /x.so",
            "SecurityKeyProvider /x.so",
            "HostName other",
            "IdentityAgent /tmp/a",
            "IdentityFile /tmp/k",
            "LocalCommand x",
            "Include /tmp/other.conf",
            "Include \"/home/u/.ssh/config\" /tmp/x",
            "Include /home/other/.ssh/config",
            "StrictHostKeyChecking no",
            "ServerAliveInterval 15 x",
            "ServerAliveInterval $(x)",
            "ServerAliveInterval",
            "Host",
        ] {
            assert!(!plain(text), "{text:?}");
        }
    }

    #[test]
    fn a_config_file_passes_only_when_private_to_its_owner() {
        let uid = rustix::process::getuid().as_raw();
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().join("config");
        std::fs::write(&file, HERDR.replace("/home/u", "/h")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(plain_config(&file, uid, Some(Path::new("/h"))));
        assert!(!plain_config(&file, uid + 1, Some(Path::new("/h"))));
        assert!(plain_config(Path::new("none"), uid, None));
        assert!(!plain_config(
            Path::new("config"),
            uid,
            Some(Path::new("/h"))
        ));
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(!plain_config(&link, uid, Some(Path::new("/h"))));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(!plain_config(&file, uid, Some(Path::new("/h"))));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!plain_config(&file, uid, Some(Path::new("/h"))));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&file, "a".repeat(70 * 1024)).unwrap();
        assert!(!plain_config(&file, uid, Some(Path::new("/h"))));
    }

    #[test]
    fn every_f_file_is_collected_and_none_overrides_by_itself() {
        let l = line(&["-F", "/a", "-CvF/b", "h"]);
        assert_eq!(l.configs, ["/a", "/b"]);
        assert!(!l.overridden);
    }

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
