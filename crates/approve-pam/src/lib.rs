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
use race::{Contender, Finish, race};
use requester::{Match, consume, describe_competitors, find_for_user_at, reported_chain};
use seat_choice::ChoiceStore;
use seat_locator::{Requester, locate};
use sha2::{Digest, Sha256};
use socket_resolver::{SeatAddresses, Sessions, resolve_from};
use trust::{issue, load_trusted, verify};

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

/// What `approve-pam` reads about the host it runs on; tests replace each part.
pub struct Host<'a> {
    /// The user's SSH sessions (logind).
    pub sessions: &'a dyn Sessions,
    /// Seat names and their addresses (the seats file).
    pub addrs: &'a dyn SeatAddresses,
    /// Whether this host is locked; asked only for a request from its own desktop.
    pub lock: &'a dyn Fn() -> host_lock::Lock,
}

/// Approves `user`'s current polkit request through the chosen seat. `watch` is called with
/// the requester's pid once it is known, so the caller can stop when it exits. Every step
/// writes one line to `log`.
pub fn run(
    cfg: &Config,
    user: &str,
    uid: u32,
    host: &Host,
    watch: &mut dyn FnMut(u32),
    log: &mut dyn FnMut(&str),
) -> Verdict {
    let deadline = Instant::now() + cfg.deadline;
    match approve(cfg, user, uid, host, watch, log, deadline) {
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

fn approve(
    cfg: &Config,
    user: &str,
    uid: u32,
    host: &Host,
    watch: &mut dyn FnMut(u32),
    log: &mut dyn FnMut(&str),
    deadline: Instant,
) -> Result<(), Ended> {
    let now = unix_now();
    let (record, path) = match find_for_user_at(&cfg.spool, &cfg.proc_root, uid, now) {
        Match::One(r, p) => (r, p),
        Match::None => return Err("no request record".into()),
        Match::Ambiguous(competitors) => {
            return Err(
                format!("ambiguous request: {}", describe_competitors(&competitors)).into(),
            );
        }
    };
    watch(record.subject_pid);
    log(&format!(
        "request action={} pid={} program={} command={:?}",
        record.action_id, record.subject_pid, record.program, record.command_line
    ));

    // logind is asked once; the locator and the resolver see the same sessions.
    let sessions = host.sessions.ssh_sessions(uid);
    let choices = ChoiceStore {
        dir: cfg.choices.clone(),
        used: cfg.used.clone(),
        uid,
    };
    let located = locate(
        &Requester::read(&cfg.proc_root, record.subject_pid),
        &choices,
        now,
        &sessions,
        host.addrs,
        host.lock,
    )
    .map_err(|why| why.to_string())?;
    let names = located.seats.join(", ");
    log(&format!("seat {names} ({})", located.source));

    let trusted_text = fs::read_to_string(&cfg.trusted).map_err(|_| "no trusted list")?;
    let trusted = load_trusted(&trusted_text).map_err(|e| format!("trusted list: {e}"))?;

    let contenders = contenders(cfg, uid, host, &located, &sessions, log);
    if contenders.is_empty() {
        return Err(format!("no session from seat {names}").into());
    }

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

    let racing: Vec<&str> = contenders.iter().map(|c| c.seat.as_str()).collect();
    log(&format!("racing {}", racing.join(", ")));
    let accept = |signer: &ssh_key::PublicKey, signature: &[u8]| {
        verify(&trusted, &issued, unix_now(), signer, signature).is_ok()
    };
    let (seat, signer, signature) = settle(
        race(&contenders, &trusted, issued.bytes(), deadline, &accept),
        log,
    )?;
    verify(&trusted, &issued, unix_now(), &signer, &signature)
        .map_err(|e| format!("bad signature: {e}"))?;
    log(&format!("verified by {seat}"));
    if let Some(scope) = located.choice_scope() {
        choices.note_used(&scope);
    }
    // A record that cannot be removed expires after the window anyway.
    let _ = consume(&path);
    Ok(())
}

/// Each located seat's forwarded connection; a seat with none is logged and left out.
fn contenders(
    cfg: &Config,
    uid: u32,
    host: &Host,
    located: &seat_locator::Located,
    sessions: &[socket_resolver::SshSession],
    log: &mut dyn FnMut(&str),
) -> Vec<Contender> {
    let mut out = Vec::new();
    for seat in &located.seats {
        match resolve_from(
            seat,
            located.leader(),
            uid,
            &cfg.home,
            &cfg.proc_root,
            sessions,
            host.addrs,
        ) {
            Some(resolved) => {
                log(&format!(
                    "seat {seat}: socket {}",
                    resolved.socket.display()
                ));
                out.push(Contender {
                    seat: seat.clone(),
                    stream: resolved.stream,
                });
            }
            None => log(&format!("no session from seat {seat}")),
        }
    }
    out
}

/// The winning seat, signer and signature, after logging every other seat's outcome.
fn settle(
    finish: Finish,
    log: &mut dyn FnMut(&str),
) -> Result<(String, ssh_key::PublicKey, Vec<u8>), Ended> {
    let mut others_log = |others: &[(String, &'static str)]| {
        for (seat, why) in others {
            log(&format!("seat {seat}: {why}"));
        }
    };
    match finish {
        Finish::Won {
            seat,
            signer,
            signature,
            others,
        } => {
            others_log(&others);
            Ok((seat, signer, signature))
        }
        Finish::Refused { seat, others } => {
            others_log(&others);
            log(&format!("seat {seat} said no"));
            Err(Ended::Refused)
        }
        Finish::NoneAnswered(why) => Err(match why.as_slice() {
            [(_, one)] => format!("seat cannot answer: {one}"),
            many => format!(
                "no seat answered ({})",
                many.iter()
                    .map(|(s, w)| format!("{s}: {w}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
        .into()),
    }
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
