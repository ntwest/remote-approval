//! One forwarded connection: read a message, answer it, repeat.

use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use approval_msg::Challenge;
use card_client::{Card, CardState, Reply, Row, RowKind};
use classify::{Bound, Kind, KnownHosts, classify, host_rows, parse_session_bind};

use std::sync::{Arc, Mutex};

use crate::State;

/// How long the proxy waits for the next message on an idle connection.
const IDLE: Duration = Duration::from_secs(3600);

/// A sign refused faster than this never waited for a touch.
const QUICK_REFUSAL: Duration = Duration::from_secs(2);

/// Pause before trying such a sign again.
const RETRY_AFTER: Duration = Duration::from_millis(500);

/// A sign with the agent this long is waiting for the touch, not refused by a busy key.
const AT_KEY_AFTER: Duration = Duration::from_secs(1);

/// How long a key waits for a touch nobody is listening for any more, with some margin.
const KEY_WAIT: Duration = Duration::from_secs(35);

pub fn handle(state: &Arc<State>, stream: &UnixStream) {
    let via = peer_description(stream);
    let mut bound: Option<Bound> = None;
    loop {
        let Ok(msg) = wire::read_message(stream, Instant::now() + IDLE) else {
            return;
        };
        let reply = match msg.split_first() {
            Some((&wire::REQUEST_IDENTITIES, _)) => list_keys(state, &msg),
            Some((&wire::EXTENSION, payload)) => {
                if let Some(b) = parse_session_bind(payload) {
                    // Only the first bind comes from the seat's own ssh. A later one can be sent
                    // by anything on B that reaches the socket, for any host it has connected
                    // to, so it never replaces the first. It still succeeds, so an onward hop's
                    // ssh keeps working.
                    bound.get_or_insert(b);
                    vec![wire::SUCCESS]
                } else {
                    vec![wire::FAILURE]
                }
            }
            Some((&wire::SIGN_REQUEST, payload)) => {
                sign(state, &msg, payload, bound.as_ref(), &via)
            }
            _ => vec![wire::FAILURE],
        };
        if wire::write_message(stream, &reply).is_err() {
            return;
        }
    }
}

/// Sends `msg` to the dedicated agent and returns its reply, or a failure.
fn forward(state: &State, msg: &[u8], deadline: Instant) -> Vec<u8> {
    let Ok(signer) = UnixStream::connect(&state.deps.signer) else {
        return vec![wire::FAILURE];
    };
    let (msg_type, payload) = msg.split_first().unwrap_or((&wire::FAILURE, &[]));
    wire::exchange(&signer, *msg_type, payload, deadline).unwrap_or_else(|_| vec![wire::FAILURE])
}

/// The dedicated agent's key listing. While a sign holds the agent at the key it answers nothing
/// else, so the last good listing is answered instead; the agent's keys only change on restart.
fn list_keys(state: &State, msg: &[u8]) -> Vec<u8> {
    let cached = state.identities.lock().ok().and_then(|c| c.clone());
    if let Some(c) = &cached
        && state.signing.try_lock().is_err()
    {
        return c.clone();
    }
    let reply = forward(state, msg, Instant::now() + Duration::from_secs(5));
    // An agent just restarted lists no keys until it has loaded them again; that is never the
    // real list, so the last good one stands.
    let has_keys = reply.first() == Some(&wire::IDENTITIES_ANSWER)
        && reply.get(1..5).is_some_and(|n| n != [0, 0, 0, 0]);
    if has_keys {
        if let Ok(mut c) = state.identities.lock() {
            *c = Some(reply.clone());
        }
        return reply;
    }
    (state.deps.log)("the dedicated agent gave no keys; answering the last good listing");
    cached.unwrap_or(reply)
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
    msg: &[u8],
    payload: &[u8],
    bound: Option<&Bound>,
    via: &str,
) -> Vec<u8> {
    let log = state.deps.log;
    let mut r = payload;
    let (Some(_key), Some(data)) = (wire::take_string(&mut r), wire::take_string(&mut r)) else {
        return vec![wire::FAILURE];
    };
    let challenge = match classify(data) {
        Kind::Approval(c) => c,
        Kind::Refuse(why) => {
            log(&format!("refused: {why}"));
            return vec![wire::FAILURE];
        }
    };
    let now = unix_now();
    if now >= challenge.expires_unix {
        log("refused: challenge expired");
        return vec![wire::FAILURE];
    }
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

    let secs_left = challenge
        .expires_unix
        .saturating_sub(now)
        .min(state.limits.card_secs);
    let deadline = Instant::now() + Duration::from_secs(secs_left);
    let label = format!(
        "Approve {}@{}: {}",
        challenge.user, challenge.host_key_fingerprint, challenge.program
    );
    let Some(_turn) = state.deps.queue.take(&label, deadline) else {
        log("refused: no turn");
        return vec![wire::FAILURE];
    };

    let known =
        KnownHosts::parse(&std::fs::read_to_string(&state.deps.known_hosts).unwrap_or_default());
    let host = host_rows(&challenge, bound, &known)
        .into_iter()
        .next()
        .map_or_else(String::new, |r| r.value);
    let held = state
        .key_held
        .lock()
        .ok()
        .and_then(|h| h.clone())
        .filter(|(_, until)| Instant::now() < *until)
        .map(|(command, _)| command);
    let card = Card {
        title: format!("Approve root on {host}"),
        subtitle: format!("as {} (uid {})", challenge.user, challenge.uid),
        command: challenge.argv.join(" "),
        state: if held.is_some() {
            CardState::Busy
        } else {
            CardState::Touch
        },
        rows: rows(&challenge, bound, &known, via),
        deadline_unix: unix_now() + deadline.saturating_duration_since(Instant::now()).as_secs(),
        held_by: held,
    };
    let shell = state.deps.shell.as_ref();
    let Ok(mut shown) = card_client::open(shell, &state.deps.runtime_dir, &card) else {
        log("refused: card could not be shown");
        return vec![wire::FAILURE];
    };

    // Ask the key only once the plugin says this card is the one on screen: a summon that
    // succeeded does not prove it, and a touch must never sign a request the owner cannot see.
    let lock = &state.deps.lock;
    match shown.wait(deadline, &|| !lock.locked()) {
        // This card now says whatever the "still waiting" notification said.
        Reply::Shown => (state.deps.clear_notice)(),
        reply => {
            shown.close(shell);
            log(&format!("refused before the card was shown: {reply:?}"));
            return vec![wire::FAILURE];
        }
    }

    let asked = ask_key(state, msg, deadline);
    log("asking the key");
    let (reply, answer) = wait_for_key(state, &mut shown, &asked, card.state, deadline);
    asked.ended.store(true, Ordering::SeqCst);
    shown.close(shell);
    finish(state, &asked, answer, reply, &card.command)
}

/// Waits for the card's answer, the agent's, or a lock. A card that opened as busy turns into the
/// touch card once the sign has been with the agent long enough to be waiting for the touch.
fn wait_for_key(
    state: &State,
    shown: &mut card_client::Shown,
    asked: &KeyAsk,
    mut showing: CardState,
    deadline: Instant,
) -> (Reply, Option<Vec<u8>>) {
    let lock = &state.deps.lock;
    let answer = std::cell::RefCell::new(None);
    loop {
        let switch = std::cell::Cell::new(false);
        let busy = showing == CardState::Busy;
        let reply = shown.wait(deadline, &|| {
            if lock.locked() {
                return false;
            }
            if let Ok(a) = asked.answer.try_recv() {
                *answer.borrow_mut() = Some(a);
                return false;
            }
            let waiting = asked
                .attempt_started
                .lock()
                .ok()
                .and_then(|t| *t)
                .is_some_and(|t| t.elapsed() >= AT_KEY_AFTER);
            if busy && waiting {
                switch.set(true);
                return false;
            }
            true
        });
        if !switch.get() {
            return (reply, answer.into_inner());
        }
        showing = CardState::Touch;
        shown.set_state(state.deps.shell.as_ref(), showing);
        if let Ok(mut h) = state.key_held.lock() {
            *h = None;
        }
    }
}

/// The answer for a request whose card has closed: the signature only when the agent signed and
/// the card stopped for it. A refused request whose sign is still at the key resets the agent;
/// the key itself keeps waiting for that touch, so the owner is told and later cards say so.
fn finish(
    state: &State,
    asked: &KeyAsk,
    answer: Option<Vec<u8>>,
    reply: Reply,
    command: &str,
) -> Vec<u8> {
    let log = state.deps.log;
    let signed = answer.filter(|a| a.first() == Some(&wire::SIGN_RESPONSE));
    if signed.is_none() && asked.at_key.load(Ordering::SeqCst) {
        log("ending the sign still at the key");
        (state.deps.reset_signer)();
        if let Ok(mut h) = state.key_held.lock() {
            *h = Some((command.to_owned(), Instant::now() + KEY_WAIT));
        }
        (state.deps.notify)(
            "Security key still waiting",
            &format!(
                "Touch to release it (the cancelled request '{command}' will not run), or wait \
                 ~30 s"
            ),
        );
    } else if signed.is_some() {
        if let Ok(mut h) = state.key_held.lock() {
            *h = None;
        }
        (state.deps.clear_notice)();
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

/// A sign request handed to the dedicated agent.
struct KeyAsk {
    /// The agent's reply, once it comes.
    answer: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Set when the request ends; a sign still waiting for its turn is then dropped.
    ended: Arc<AtomicBool>,
    /// True while the sign is with the agent, which means at the key.
    at_key: Arc<AtomicBool>,
    /// When the current try reached the agent, while it is there.
    attempt_started: Arc<Mutex<Option<Instant>>>,
}

/// Sends the sign request to the dedicated agent on its own thread; the touch is the approval.
/// One sign reaches the dedicated agent at a time; an abandoned one still holds that turn until
/// the agent answers, so a late touch can never sign the next request. Setting `ended` ends the
/// request: if it is still waiting for that turn it is dropped and never reaches the key.
fn ask_key(state: &Arc<State>, msg: &[u8], deadline: Instant) -> KeyAsk {
    let (tx, answer) = std::sync::mpsc::channel();
    let signer_state = Arc::clone(state);
    let request = msg.to_vec();
    let ended = Arc::new(AtomicBool::new(false));
    let at_key = Arc::new(AtomicBool::new(false));
    let (ended_there, at_key_there) = (Arc::clone(&ended), Arc::clone(&at_key));
    let attempt_started = Arc::new(Mutex::new(None));
    let started_there = Arc::clone(&attempt_started);
    std::thread::spawn(move || {
        let _one = signer_state.signing.lock();
        // Marked before the check, so a request that ends after the check sees it at the key.
        at_key_there.store(true, Ordering::SeqCst);
        if ended_there.load(Ordering::SeqCst) {
            at_key_there.store(false, Ordering::SeqCst);
            return;
        }
        let sign_deadline =
            deadline.min(Instant::now() + Duration::from_secs(signer_state.limits.sign_secs));
        // A key still waiting out an abandoned sign refuses a new one at once, without asking
        // for a touch. Such a quick refusal is tried again while the card is up.
        let reply = loop {
            let started = Instant::now();
            if let Ok(mut t) = started_there.lock() {
                *t = Some(started);
            }
            let reply = forward(&signer_state, &request, sign_deadline);
            if let Ok(mut t) = started_there.lock() {
                *t = None;
            }
            let quick = started.elapsed() < QUICK_REFUSAL;
            if reply.first() == Some(&wire::SIGN_RESPONSE)
                || !quick
                || ended_there.load(Ordering::SeqCst)
                || Instant::now() + RETRY_AFTER >= sign_deadline
            {
                break reply;
            }
            std::thread::sleep(RETRY_AFTER);
            if ended_there.load(Ordering::SeqCst) {
                break reply;
            }
        };
        at_key_there.store(false, Ordering::SeqCst);
        let _ = tx.send(reply);
    });
    KeyAsk {
        answer,
        ended,
        at_key,
        attempt_started,
    }
}

fn rows(c: &Challenge, bound: Option<&Bound>, known: &KnownHosts, via: &str) -> Vec<Row> {
    let row = |label: &str, value: String, kind| Row {
        label: label.to_owned(),
        value,
        kind,
    };
    let mut rows = host_rows(c, bound, known);
    // The fingerprint is only as good as the host row's check of it.
    let host_kind = rows.first().map_or(RowKind::Warning, |r| r.kind);
    rows.push(row("Host key", c.host_key_fingerprint.clone(), host_kind));
    rows.push(row(
        "User",
        format!("{} (uid {})", c.user, c.uid),
        RowKind::Trusted,
    ));
    rows.push(row("Action", c.action_id.clone(), RowKind::Trusted));
    rows.push(row("Program", c.program.clone(), RowKind::Trusted));
    rows.push(row("Command", c.argv.join(" "), RowKind::Trusted));
    if !c.reported_chain.is_empty() {
        rows.push(row(
            "Asked by",
            c.reported_chain.join(" ← "),
            RowKind::Reported,
        ));
    }
    rows.push(row("Via", via.to_owned(), RowKind::Observed));
    rows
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
