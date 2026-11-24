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
use seat_locator::{Requester, Source, locate};
use sha2::{Digest, Sha256};
use socket_resolver::{SeatAddresses, Sessions, resolve_from};
use trust::{NonceLedger, issue, load_trusted, verify};

/// Where `approve-pam` reads and how long it may take.
#[derive(Debug, Clone)]
pub struct Config {
    pub spool: PathBuf,
    pub trusted: PathBuf,
    pub host_key: PathBuf,
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
    /// The user's seat choices: `<runtime_dir>/remote-approval/choices`.
    pub choices: PathBuf,
    /// Root-owned notes of approvals that used a choice: `/run/remote-approval/used`.
    pub used: PathBuf,
    pub proc_root: PathBuf,
    pub deadline: Duration,
}

/// Seconds a challenge stays valid.
pub const CHALLENGE_SECS: u64 = approval_msg::CHALLENGE_SECS;

/// `approve-pam`'s overall deadline from start: the challenge's whole life.
pub const DEADLINE: Duration = Duration::from_secs(CHALLENGE_SECS);

/// Approves `user`'s current polkit request through the chosen seat. `watch` is called with
/// the requester's pid once it is known, so the caller can stop when it exits. Every step
/// writes one line to `log`. `host_lock` says whether this host is locked; it is asked only for
/// a request from this host's own desktop.
#[allow(
    clippy::too_many_arguments,
    reason = "each is one piece of the host's surroundings that tests replace"
)]
pub fn run(
    cfg: &Config,
    user: &str,
    uid: u32,
    sessions: &dyn Sessions,
    addrs: &dyn SeatAddresses,
    watch: &mut dyn FnMut(u32),
    log: &mut dyn FnMut(&str),
    host_lock: &dyn Fn() -> host_lock::Lock,
) -> Verdict {
    let deadline = Instant::now() + cfg.deadline;
    match approve(
        cfg, user, uid, sessions, addrs, watch, log, host_lock, deadline,
    ) {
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
    host_lock: &dyn Fn() -> host_lock::Lock,
    deadline: Instant,
) -> Result<(), Ended> {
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

    let located = locate(
        &Requester::read(&cfg.proc_root, record.subject_pid),
        &cfg.choices,
        &cfg.used,
        uid,
        now,
        &sessions.ssh_sessions(uid),
        addrs,
        host_lock,
    )
    .map_err(|why| why.to_string())?;
    let seat_name = located.seat.as_str();
    log(&format!("seat {seat_name} ({})", located.source));
    let leader = match located.source {
        Source::SshSession { leader_pid } => Some(leader_pid),
        Source::Pane(_) | Source::All | Source::Desktop => None,
    };

    let trusted_text = fs::read_to_string(&cfg.trusted).map_err(|_| "no trusted list")?;
    let trusted = load_trusted(&trusted_text).map_err(|e| format!("trusted list: {e}"))?;

    let resolved = resolve_from(
        seat_name,
        leader,
        uid,
        &cfg.home,
        &cfg.proc_root,
        sessions,
        addrs,
    )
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
    match &located.source {
        Source::Pane(scope) => seat_choice::note_used(&cfg.used, uid, scope),
        Source::All => seat_choice::note_used(&cfg.used, uid, &seat_choice::Scope::All),
        Source::SshSession { .. } | Source::Desktop => {}
    }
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
