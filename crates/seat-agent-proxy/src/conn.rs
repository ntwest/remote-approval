//! One forwarded connection: read a message, answer it, repeat.

use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use card_client::{CardState, Reply};
use classify::{Kind, KnownHosts, classify, login_target};

use std::sync::Arc;

use crate::State;
use crate::binds::Binds;
use crate::card::{self, Request};
use crate::signer::{self, KeyAsk, ask_key, list_keys};

/// How long the proxy waits for the next message on an idle connection.
const IDLE: Duration = Duration::from_secs(3600);

/// A sign with the agent this long is waiting for the touch, not refused by a busy key (those
/// refusals take about 120 ms).
const AT_KEY_AFTER: Duration = Duration::from_millis(300);

/// A `CANCEL` this close to the card's deadline may be an older plugin's timeout, which is
/// nobody answering, not the owner's no.
const CANCEL_IS_TIMEOUT_WITHIN: Duration = Duration::from_millis(1500);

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
            Some((&wire::REQUEST_IDENTITIES, _)) => list_keys(state, &msg),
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
            Some((&wire::SIGN_REQUEST, payload)) => {
                sign(state, stream, &msg, payload, &binds, &via)
            }
            _ => vec![wire::FAILURE],
        };
        if wire::write_message(stream, &reply).is_err() {
            return;
        }
    }
}

/// Counts a request as pending for as long as it lives.
struct Pending<'a>(&'a State);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

fn sign(
    state: &Arc<State>,
    stream: &UnixStream,
    msg: &[u8],
    payload: &[u8],
    binds: &Binds,
    via: &str,
) -> Vec<u8> {
    let log = state.deps.log;
    let mut r = payload;
    let (Some(key), Some(data)) = (wire::take_string(&mut r), wire::take_string(&mut r)) else {
        return vec![wire::FAILURE];
    };
    let now = unix_now();
    let Some(request) = checked_request(data, key, binds, now, log) else {
        return vec![wire::FAILURE];
    };
    if state.deps.lock.locked() {
        log("refused: seat locked");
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

    let known =
        KnownHosts::parse(&std::fs::read_to_string(&state.deps.known_hosts).unwrap_or_default());
    let card = card::build(&request, binds.first_hop(), &known, via, deadline);
    let shell = state.deps.shell.as_ref();
    let Ok(mut shown) = card_client::open(shell, &state.deps.runtime_dir, &card) else {
        log("refused: card could not be shown");
        return vec![wire::FAILURE];
    };

    // Ask the key only once the plugin says this card is the one on screen: a summon that
    // succeeded does not prove it, and a touch must never sign a request the owner cannot see.
    let lock = &state.deps.lock;
    match shown.wait(deadline, &|| !lock.locked() && asker_here()) {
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

    let asked = ask_key(state, msg, deadline);
    log("asking the key");
    let (reply, answer) = wait_for_key(state, stream, &mut shown, &asked, deadline);
    asked.ended.store(true, Ordering::SeqCst);
    shown.close(shell);
    if answer.is_none() && !asker_here() {
        log("refused: request withdrawn");
        return finish(state, &asked, None, Reply::Closed, &card.command);
    }
    let reply = match reply {
        Reply::Cancel
            if deadline.saturating_duration_since(Instant::now()) < CANCEL_IS_TIMEOUT_WITHIN =>
        {
            Reply::Deadline
        }
        r => r,
    };
    finish(state, &asked, answer, reply, &card.command)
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

/// Waits for the card's answer, the agent's, or a lock. The card says the key is busy while the
/// key refuses this request's sign because it is still waiting out a cancelled touch, and asks
/// for the touch again as soon as a sign has been with the key long enough to be waiting for it.
fn wait_for_key(
    state: &State,
    stream: &UnixStream,
    shown: &mut card_client::Shown,
    asked: &KeyAsk,
    deadline: Instant,
) -> (Reply, Option<Vec<u8>>) {
    let locked = || state.deps.lock.locked();
    let answer = std::cell::RefCell::new(None);
    let mut showing = CardState::Touch;
    loop {
        let switch = std::cell::Cell::new(None);
        let reply = shown.wait(deadline, &|| {
            if locked() || peer_gone(stream) {
                return false;
            }
            if let Ok(a) = asked.answer.try_recv() {
                *answer.borrow_mut() = Some(a);
                return false;
            }
            let at_key_since = asked.attempt_started.lock().ok().and_then(|t| *t);
            let waiting = at_key_since.is_some_and(|t| t.elapsed() >= AT_KEY_AFTER);
            let busy = asked.key_busy.load(Ordering::SeqCst);
            let next = match showing {
                // Waiting at the key long enough to be asking for the touch; or behind a held
                // key that has let go, with this sign now at the key.
                CardState::Busy if waiting || (!busy && at_key_since.is_some()) => {
                    Some(CardState::Touch)
                }
                CardState::Touch if !waiting && busy => Some(CardState::Busy),
                _ => None,
            };
            switch.set(next);
            next.is_none()
        });
        let Some(next) = switch.get() else {
            return (reply, answer.into_inner());
        };
        showing = next;
        let held_by = if next == CardState::Busy {
            state.signer.held_by(Instant::now())
        } else {
            asked.key_busy.store(false, Ordering::SeqCst);
            if let Ok(mut h) = state.signer.key_held.lock() {
                *h = None;
            }
            None
        };
        shown.update(state.deps.shell.as_ref(), next, held_by);
    }
}

/// The answer for a request whose card has closed: the signature only when the agent signed and
/// the card stopped for it. A refused request whose sign is still at the key leaves that sign to
/// the key: the owner is told the key still waits, later cards say so, and the notice closes
/// when the key lets go.
fn finish(
    state: &Arc<State>,
    asked: &KeyAsk,
    answer: Option<Vec<u8>>,
    reply: Reply,
    command: &str,
) -> Vec<u8> {
    let log = state.deps.log;
    let signed = answer.filter(|a| a.first() == Some(&wire::SIGN_RESPONSE));
    if signed.is_none() && signer::hold_key(state, asked, command) {
        log("the key still waits for the cancelled sign");
    } else if signed.is_some() {
        signer::note_signed(state);
    }
    match (reply, signed) {
        (Reply::Stopped, Some(a)) => {
            log("signed");
            a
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
