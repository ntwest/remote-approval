//! `approve-pam`: run from `pam_exec` first in `polkit-1`. Approves the user's polkit request
//! only when the chosen seat signs this run's challenge with a trusted key and a touch.
//! Every other outcome returns `false`, and PAM falls through to the host's own lines.

pub mod journal;
pub mod refusal;

use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use approval_msg::Challenge;
use requester::{Match, consume, find_for_user_at, reported_chain};
use seat::{Outcome, ask};
use sha2::{Digest, Sha256};
use socket_resolver::{SeatAddresses, Sessions, resolve};
use trust::{NonceLedger, issue, load_trusted, verify};

/// Where `approve-pam` reads and how long it may take.
#[derive(Debug, Clone)]
pub struct Config {
    pub spool: PathBuf,
    pub trusted: PathBuf,
    pub host_key: PathBuf,
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
    pub proc_root: PathBuf,
    pub deadline: Duration,
}

/// Seconds a challenge stays valid.
pub const CHALLENGE_SECS: u64 = 25;

/// Approves `user`'s current polkit request through the chosen seat. `watch` is called with
/// the requester's pid once it is known, so the caller can stop when it exits. Every step
/// writes one line to `log`.
pub fn run(
    cfg: &Config,
    user: &str,
    uid: u32,
    sessions: &dyn Sessions,
    addrs: &dyn SeatAddresses,
    watch: &mut dyn FnMut(u32),
    log: &mut dyn FnMut(&str),
) -> Verdict {
    let deadline = Instant::now() + cfg.deadline;
    match approve(cfg, user, uid, sessions, addrs, watch, log, deadline) {
        Ok(()) => Verdict::Approved,
        Err(Ended::Refused) => {
            log("refused by the seat");
            Verdict::Refused
        }
        Err(Ended::Aside(reason)) => {
            log(&format!("step aside: {reason}"));
            Verdict::StepAside
        }
    }
}

/// Why `approve` stopped short.
enum Ended {
    Refused,
    Aside(String),
}

impl From<String> for Ended {
    fn from(reason: String) -> Self {
        Self::Aside(reason)
    }
}

impl From<&str> for Ended {
    fn from(reason: &str) -> Self {
        Self::Aside(reason.to_owned())
    }
}

/// How a request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The seat's key signed the challenge.
    Approved,
    /// The seat answered no. B's own key must not be asked after this.
    Refused,
    /// The seat could not answer; B's own authentication carries on.
    StepAside,
}

#[allow(
    clippy::too_many_arguments,
    reason = "private glue; run's signature is the contract"
)]
fn approve(
    cfg: &Config,
    user: &str,
    uid: u32,
    sessions: &dyn Sessions,
    addrs: &dyn SeatAddresses,
    watch: &mut dyn FnMut(u32),
    log: &mut dyn FnMut(&str),
    deadline: Instant,
) -> Result<(), Ended> {
    let seat_name =
        read_seat(&cfg.runtime_dir.join("remote-approval/seat"), uid).ok_or("no seat chosen")?;
    log(&format!("seat {seat_name}"));

    let now = unix_now();
    let (record, path) = match find_for_user_at(&cfg.spool, &cfg.proc_root, uid, now) {
        Match::One(r, p) => (r, p),
        Match::None => return Err("no request record".into()),
        Match::Ambiguous => return Err("ambiguous request".into()),
    };
    watch(record.subject_pid);
    log(&format!(
        "request action={} pid={} program={} command={:?}",
        record.action_id, record.subject_pid, record.program, record.command_line
    ));

    let trusted_text = fs::read_to_string(&cfg.trusted).map_err(|_| "no trusted list")?;
    let trusted = load_trusted(&trusted_text).map_err(|e| format!("trusted list: {e}"))?;

    let resolved = resolve(&seat_name, uid, &cfg.home, sessions, addrs)
        .ok_or_else(|| format!("no session from seat {seat_name}"))?;
    log(&format!("socket {}", resolved.socket.display()));

    let challenge = Challenge {
        host_key_fingerprint: host_fingerprint(&cfg.host_key)?,
        user: user.to_owned(),
        uid,
        request_hash: Sha256::digest(fs::read(&path).map_err(|_| "record vanished")?).into(),
        action_id: record.action_id.clone(),
        program: record.program.clone(),
        argv: vec![record.command_line.clone()],
        reported_chain: reported_chain(record.subject_pid, &cfg.proc_root),
        nonce: nonce()?,
        expires_unix: now + CHALLENGE_SECS,
    };
    let issued = issue(&challenge).map_err(|e| format!("challenge: {e}"))?;

    let (signer, signature) = match ask(&resolved.stream, &trusted, issued.bytes(), deadline) {
        Outcome::Signed { signer, signature } => (signer, signature),
        Outcome::CannotAnswer(why) => return Err(format!("seat cannot answer: {why}").into()),
        Outcome::Refused => return Err(Ended::Refused),
    };
    verify(
        &trusted,
        &issued,
        &mut NonceLedger::new(),
        unix_now(),
        &signer,
        &signature,
    )
    .map_err(|e| format!("bad signature: {e}"))?;
    log("verified");
    // A record that cannot be removed expires after the window anyway.
    let _ = consume(&path);
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn host_fingerprint(path: &std::path::Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|_| "no host key")?;
    let key = ssh_key::PublicKey::from_openssh(text.trim()).map_err(|_| "bad host key")?;
    Ok(key.fingerprint(ssh_key::HashAlg::Sha256).to_string())
}

fn nonce() -> Result<[u8; 32], String> {
    let mut n = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut n))
        .map_err(|_| "no randomness")?;
    Ok(n)
}

/// Longest seat name accepted.
const MAX_SEAT_NAME: usize = 64;

/// Reads the user's seat choice. The file is the user's, read as root, so it must be a regular
/// file owned by `uid`, opened without following a symlink and without blocking on a FIFO. Only
/// its first line counts, and only a short name of letters, digits, `.`, `_` and `-`.
fn read_seat(path: &std::path::Path, uid: u32) -> Option<String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != uid {
        return None;
    }
    let mut buf = [0u8; MAX_SEAT_NAME + 2];
    let n = rustix::io::read(&fd, &mut buf).ok()?;
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    let name = text.lines().next()?.trim();
    let ok = !name.is_empty()
        && name.len() <= MAX_SEAT_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then(|| name.to_owned())
}
