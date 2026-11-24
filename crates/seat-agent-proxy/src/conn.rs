//! One forwarded connection: read a message, answer it, repeat.

use std::cell::{Cell, RefCell};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use card_client::{CardState, Reply, Shown};
use classify::{Kind, KnownHosts, classify, login_target};
use fido::FidoError;

use crate::State;
use crate::binds::Binds;
use crate::card::{self, Request};
use crate::keys::EnrolledKey;

/// How long the proxy waits for the next message on an idle connection.
const IDLE: Duration = Duration::from_secs(3600);

/// A `CANCEL` this close to the card's deadline may be an older plugin's timeout, which is
/// nobody answering, not the owner's no.
const CANCEL_IS_TIMEOUT_WITHIN: Duration = Duration::from_millis(1500);

/// How long a cancelled sign gets to come back before its key counts as held. A key that
/// obeys the cancel answers well within it.
const CANCEL_GRACE: Duration = Duration::from_millis(400);

/// How long a card says the key failed before it closes.
const ERROR_SHOWN: Duration = Duration::from_millis(1500);

/// What a sign answers: the SSH signature blob, or the key's error.
type Signed = Result<Vec<u8>, FidoError>;

pub fn handle(state: &Arc<State>, stream: &UnixStream) {
    let via = peer_description(stream);
    let mut binds = Binds::default();
    // Anything on B can open the socket; one that never speaks must not hold a place for long.
    let mut wait = Duration::from_secs(state.limits.hello_secs);
    loop {
        let Ok(msg) = wire::read_message(stream, Instant::now() + wait) else {
            return;
        };
        wait = IDLE;
        let reply = match msg.split_first() {
            Some((&wire::REQUEST_IDENTITIES, _)) => list_keys(&state.deps.keys),
            Some((&wire::EXTENSION, payload)) => {
                let mut name = payload;
                let is_bind = wire::take_string(&mut name) == Some(b"session-bind@openssh.com");
                // Every bind is kept, by OpenSSH's rules, so a login can be tied to its host.
                // An approval's host row still uses only the first, the seat's own ssh's.
                if is_bind && binds.offer(payload, state.deps.log) {
                    vec![wire::SUCCESS]
                } else {
                    vec![wire::FAILURE]
                }
            }
            Some((&wire::SIGN_REQUEST, payload)) => sign(state, stream, payload, &binds, &via),
            _ => vec![wire::FAILURE],
        };
        if wire::write_message(stream, &reply).is_err() {
            return;
        }
    }
}

/// Every key the seat config lists, with its comment.
fn list_keys(keys: &RwLock<Vec<EnrolledKey>>) -> Vec<u8> {
    let keys = keys.read().unwrap_or_else(PoisonError::into_inner);
    let entries: Vec<Vec<u8>> = keys
        .iter()
        .filter_map(|k| {
            let mut entry = Vec::new();
            let blob = k.public.to_bytes().ok()?;
            wire::put_string(&mut entry, &blob).ok()?;
            wire::put_string(&mut entry, k.public.comment().as_bytes()).ok()?;
            Some(entry)
        })
        .collect();
    let Ok(count) = u32::try_from(entries.len()) else {
        return vec![wire::FAILURE];
    };
    let mut out = vec![wire::IDENTITIES_ANSWER];
    out.extend_from_slice(&count.to_be_bytes());
    out.extend(entries.concat());
    out
}

/// Counts a request as pending for as long as it lives.
struct Pending<'a>(&'a State);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What the key is asked to sign, and on which device.
struct KeyJob {
    dev: String,
    key: EnrolledKey,
    data: Vec<u8>,
}

/// A sign request: every check that needs no turn, then the turn and the card. Everything
/// refused before the turn shows no card.
fn sign(
    state: &Arc<State>,
    stream: &UnixStream,
    payload: &[u8],
    binds: &Binds,
    via: &str,
) -> Vec<u8> {
    let log = state.deps.log;
    let mut r = payload;
    let (Some(blob), Some(data)) = (wire::take_string(&mut r), wire::take_string(&mut r)) else {
        return vec![wire::FAILURE];
    };
    let now = unix_now();
    let known =
        KnownHosts::parse(&std::fs::read_to_string(&state.deps.known_hosts).unwrap_or_default());
    let Some(request) = checked_request(data, blob, binds, now, log) else {
        return vec![wire::FAILURE];
    };
    let Some(key) = allowed_key(&state.deps.keys, blob, &request, &known, log) else {
        return vec![wire::FAILURE];
    };
    if pin_unavailable(&key, log) || refused_locked(state) {
        return vec![wire::FAILURE];
    }
    if state.pending.fetch_add(1, Ordering::SeqCst) >= state.limits.total {
        state.pending.fetch_sub(1, Ordering::SeqCst);
        log("refused: too many requests");
        return vec![wire::FAILURE];
    }
    let _pending = Pending(state);

    let secs_left = match &request {
        Request::Approval(c) => c.expires_unix.saturating_sub(now),
        Request::Login(..) => state.limits.card_secs,
    }
    .min(state.limits.card_secs);
    let deadline = Instant::now() + Duration::from_secs(secs_left);
    let label = card::label(&request);
    let asker_here = || !peer_gone(stream);
    let Some(_turn) = state.deps.queue.take(&label, deadline, &asker_here) else {
        log(if asker_here() {
            "refused: no turn"
        } else {
            "refused: request withdrawn"
        });
        return vec![wire::FAILURE];
    };
    if !asker_here() {
        log("refused: request withdrawn");
        return vec![wire::FAILURE];
    }
    if refused_locked(state) {
        return vec![wire::FAILURE];
    }
    // In the turn, so nothing else on this seat is at the key while it is asked; dropping the
    // turn on a refusal releases it.
    let Some(dev) = state.keyops.find_device(&key) else {
        log("refused: no plugged security key holds this key");
        return vec![wire::FAILURE];
    };

    let card = card::build(&request, binds.first_hop(), &known, via, deadline);
    let Ok(shown) = card_client::open(state.deps.shell.as_ref(), &state.deps.runtime_dir, &card)
    else {
        log("refused: card could not be shown");
        return vec![wire::FAILURE];
    };
    let job = KeyJob {
        dev,
        key,
        data: data.to_vec(),
    };
    at_the_card(state, stream, shown, &card.command, job, deadline)
}

/// The request in sign data `data` for key blob `key`, once it may be shown: an approval still
/// valid at `now`, or a login tied to a verified host on this connection. `None` is logged.
fn checked_request(
    data: &[u8],
    key: &[u8],
    binds: &Binds,
    now: u64,
    log: fn(&str),
) -> Option<Request> {
    Some(match classify(data) {
        Kind::Approval(c) => {
            if now >= c.expires_unix {
                log("refused: challenge expired");
                return None;
            }
            Request::Approval(c)
        }
        Kind::Login(l) => {
            if let Some(why) = binds.failed {
                log(&format!(
                    "refused: login on a connection with an unverified hop: {why}"
                ));
                return None;
            }
            let target = match login_target(&l, &binds.list) {
                Ok(t) => t,
                Err(why) => {
                    log(&format!("refused: {why}"));
                    return None;
                }
            };
            if key != l.key_blob.as_slice() {
                log("refused: the login names another key than the one asked to sign");
                return None;
            }
            Request::Login(l, target)
        }
        Kind::Refuse(why) => {
            log(&format!("refused: {why}"));
            return None;
        }
    })
}

/// The listed key with blob `blob`, if the seat config lets it sign `request`: an approval
/// needs the approval purpose; a login needs the login purpose and a `logins` entry naming its
/// user and its destination's `known_hosts` name. `None` is logged.
fn allowed_key(
    keys: &RwLock<Vec<EnrolledKey>>,
    blob: &[u8],
    request: &Request,
    known: &KnownHosts,
    log: fn(&str),
) -> Option<EnrolledKey> {
    let keys = keys.read().unwrap_or_else(PoisonError::into_inner);
    let Some(key) = keys
        .iter()
        .find(|k| k.public.to_bytes().is_ok_and(|b| b == blob))
    else {
        log("refused: a key the seat config does not list");
        return None;
    };
    let allowed = match request {
        Request::Approval(_) => key.purposes.approval,
        Request::Login(..) if !key.purposes.login => false,
        Request::Login(l, t) => {
            let fp = card::fingerprint(&t.destination);
            let Some(host) = known.name(&fp) else {
                log(&format!(
                    "refused: no known_hosts name for the destination host key {fp}"
                ));
                return None;
            };
            if !key.logins.iter().any(|uh| uh.matches(&l.user, &host)) {
                // The user comes from the far end; Debug escapes anything odd in it.
                log(&format!(
                    "refused: no logins entry of this key is {:?}@{host}",
                    l.user
                ));
                return None;
            }
            true
        }
    };
    if !allowed {
        log("refused: the seat config does not allow this key for this purpose");
        return None;
    }
    // Owned, so the keys can be reloaded while this request waits for its turn and card.
    Some(key.clone())
}

/// Whether `key` is refused because it needs its PIN, which this socket cannot take yet.
fn pin_unavailable(key: &EnrolledKey, log: fn(&str)) -> bool {
    if key.needs_pin() {
        log("refused: this key needs its PIN, and PIN entry is not available yet");
    }
    key.needs_pin()
}

/// Whether the seat is locked, logged when it is.
fn refused_locked(state: &State) -> bool {
    let locked = state.deps.lock.locked();
    if locked {
        (state.deps.log)("refused: seat locked");
    }
    locked
}

/// From the card summoned to the answer: the key is asked only once the plugin says this card
/// is the one on screen, since a summon that succeeded does not prove it, and a touch must never
/// sign a request the owner cannot see.
fn at_the_card(
    state: &Arc<State>,
    stream: &UnixStream,
    mut shown: Shown,
    command: &str,
    job: KeyJob,
    deadline: Instant,
) -> Vec<u8> {
    let log = state.deps.log;
    let shell = state.deps.shell.as_ref();
    let asker_here = || !peer_gone(stream);
    match shown.wait(deadline, &|| !state.deps.lock.locked() && asker_here()) {
        // This card now says whatever the "still waiting" notification said.
        Reply::Shown => (state.deps.clear_notice)(),
        reply => {
            shown.close(shell);
            if asker_here() {
                log(&format!("refused before the card was shown: {reply:?}"));
            } else {
                log("refused: request withdrawn");
            }
            return vec![wire::FAILURE];
        }
    }

    let asked = ask_key(state, job);
    log("asking the key");
    let (reply, answer) = wait_for_key(state, stream, &mut shown, &asked, deadline);
    asked.ended.store(true, Ordering::SeqCst);
    if let Some(Err(e)) = &answer
        && *e != FidoError::Cancelled
    {
        log(&format!("refused: the security key failed: {e:?}"));
        shown.update(shell, CardState::Error, None);
        std::thread::sleep(ERROR_SHOWN.min(deadline.saturating_duration_since(Instant::now())));
        shown.close(shell);
        return vec![wire::FAILURE];
    }
    shown.close(shell);
    if answer.is_none() {
        release(state, &asked, command);
        if !asker_here() {
            log("refused: request withdrawn");
            return vec![wire::FAILURE];
        }
    }
    let reply = match reply {
        Reply::Cancel
            if deadline.saturating_duration_since(Instant::now()) < CANCEL_IS_TIMEOUT_WITHIN =>
        {
            Reply::Deadline
        }
        r => r,
    };
    finish(state, reply, answer)
}

/// A sign handed to the key on a thread of its own.
struct KeyAsk {
    answer: Receiver<Signed>,
    /// Set when the request ends: the sign is cancelled, or never reaches the key.
    ended: Arc<AtomicBool>,
    dev: String,
}

fn ask_key(state: &Arc<State>, job: KeyJob) -> KeyAsk {
    let (tx, answer) = mpsc::channel();
    let ended = Arc::new(AtomicBool::new(false));
    // The thread owns the job; the caller keeps the device name to ask about its sign.
    let dev = job.dev.clone();
    let (s, ended_there) = (Arc::clone(state), Arc::clone(&ended));
    std::thread::spawn(move || {
        let signed = s
            .keyops
            .sign(&job.dev, &job.key, &job.data, None, &ended_there);
        // Nobody listens once the request has ended; its answer is thrown away.
        let _ = tx.send(signed);
    });
    KeyAsk { answer, ended, dev }
}

/// Waits for the card's answer, the key's, or a lock. The card says the key is busy while this
/// request's sign waits behind another still at the key, and asks for the touch once its own
/// sign is there.
fn wait_for_key(
    state: &State,
    stream: &UnixStream,
    shown: &mut Shown,
    asked: &KeyAsk,
    deadline: Instant,
) -> (Reply, Option<Signed>) {
    let answer = RefCell::new(None);
    let mut showing = CardState::Touch;
    loop {
        let switch = Cell::new(None);
        let reply = shown.wait(deadline, &|| {
            if state.deps.lock.locked() || peer_gone(stream) {
                return false;
            }
            if let Ok(a) = asked.answer.try_recv() {
                *answer.borrow_mut() = Some(a);
                return false;
            }
            let next = if state.keyops.behind_another(&asked.dev, &asked.ended) {
                CardState::Busy
            } else {
                CardState::Touch
            };
            if next == showing {
                return true;
            }
            switch.set(Some(next));
            false
        });
        let Some(next) = switch.get() else {
            return (reply, answer.into_inner());
        };
        showing = next;
        let held_by = if next == CardState::Busy {
            state.keyops.held_by(Instant::now())
        } else {
            None
        };
        shown.update(state.deps.shell.as_ref(), next, held_by);
    }
}

/// A request ended with its sign perhaps still at the key: the sign gets a moment to come back
/// from the cancel. A key still waiting after that is held, and the owner is told so.
fn release(state: &State, asked: &KeyAsk, command: &str) {
    if !matches!(
        asked.answer.recv_timeout(CANCEL_GRACE),
        Err(RecvTimeoutError::Timeout)
    ) {
        return;
    }
    if state.keyops.hold_key(&asked.dev, command, &asked.ended) {
        (state.deps.log)("the key still waits for the cancelled sign");
        (state.deps.notify)(
            "Security key still waiting",
            &card::still_waiting_body(command),
        );
    }
}

/// The answer for a request whose card has closed: the signature only when the key signed and
/// the card stopped for it.
fn finish(state: &State, reply: Reply, answer: Option<Signed>) -> Vec<u8> {
    let log = state.deps.log;
    match (reply, answer) {
        (Reply::Stopped, Some(Ok(sig))) => {
            state.keyops.note_signed();
            let mut out = vec![wire::SIGN_RESPONSE];
            if wire::put_string(&mut out, &sig).is_err() {
                log("refused: signature too long");
                return vec![wire::FAILURE];
            }
            log("signed");
            out
        }
        // Escape on the card: the owner's no, which ends the request on B too.
        (Reply::Cancel, _) => {
            log("refused: Cancel");
            vec![wire::REFUSED_BY_OWNER]
        }
        // A lock, a timeout or a closed card: nobody said no, so B carries on without us.
        (reply, _) => {
            log(&format!("refused: {reply:?}"));
            vec![wire::FAILURE]
        }
    }
}

/// True once the asker has gone: its end of the connection is closed. When B gives up, the
/// forwarded channel closes and the seat's `ssh` shuts its side of this socket (`nchan.c`), so a
/// peek reads end of file. A peer that half-closed after sending would count as gone too; agent
/// clients do not do that.
fn peer_gone(stream: &UnixStream) -> bool {
    use rustix::io::Errno;
    use rustix::net::{RecvFlags, recv};
    let mut byte = [0u8; 1];
    match recv(stream, &mut byte, RecvFlags::PEEK | RecvFlags::DONTWAIT) {
        Ok((0, _)) => true,
        Ok(_) | Err(Errno::AGAIN | Errno::INTR) => false,
        Err(_) => true,
    }
}

/// The local program on the other end of the forwarded socket, normally this seat's `ssh`.
fn peer_description(stream: &UnixStream) -> String {
    let Ok(cred) = rustix::net::sockopt::socket_peercred(stream) else {
        return "unknown local process".to_owned();
    };
    let pid = cred.pid.as_raw_nonzero().get();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let text: Vec<String> = cmdline
        .split(|&b| b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    if text.is_empty() {
        format!("pid {pid}")
    } else {
        format!("{} (pid {pid})", text.join(" "))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
