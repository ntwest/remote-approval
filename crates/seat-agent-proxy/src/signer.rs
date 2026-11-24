//! The dedicated agent, as the proxy drives it: one sign at a time, key listings answered from
//! the last good one while the agent is busy at the key, and quick refusals from a busy key
//! tried again while the card is up.
//!
//! A sign whose request ended while it waited at the key is left to finish: the key keeps
//! waiting for its touch anyway, and only that sign coming back says when the key lets go (the
//! release touch, or the key's own timeout). Its answer is thrown away. The next request's sign
//! waits behind it, and its card says the key is held meanwhile. Only a sign still out after
//! `held_secs` gets the agent restarted, as stuck.

use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_wire as wire;

use crate::State;

/// A sign refused faster than this never waited for a touch.
const QUICK_REFUSAL: Duration = Duration::from_secs(2);

/// Pause before trying such a sign again.
const RETRY_AFTER: Duration = Duration::from_millis(500);

/// How long after the proxy's own reset an empty key listing means "still loading".
const RELOAD_GRACE: Duration = Duration::from_secs(10);

/// What the proxy knows about the dedicated agent, shared by every connection.
#[derive(Default)]
pub(crate) struct Signer {
    /// Held while a sign is with the agent: one at a time.
    pub signing: Mutex<()>,
    /// The agent's last key listing, answered while it is busy at the key.
    pub identities: Mutex<Option<Vec<u8>>>,
    /// A cancelled request whose touch the key is still waiting out, and until about when.
    pub key_held: Mutex<Option<(String, Instant)>>,
    /// True while the proxy is restarting the agent; no sign is sent meanwhile.
    pub resetting: AtomicBool,
    /// Until when an empty key listing is taken as an agent still loading its keys after the
    /// proxy's own reset. Outside that, an empty listing is the truth.
    pub reloading_until: Mutex<Option<Instant>>,
}

/// Sends `msg` to the dedicated agent and returns its reply, or a failure.
pub(crate) fn forward(state: &State, msg: &[u8], deadline: Instant) -> Vec<u8> {
    let Ok(signer) = UnixStream::connect(&state.deps.signer) else {
        return vec![wire::FAILURE];
    };
    let (msg_type, payload) = msg.split_first().unwrap_or((&wire::FAILURE, &[]));
    wire::exchange(&signer, *msg_type, payload, deadline).unwrap_or_else(|_| vec![wire::FAILURE])
}

/// The dedicated agent's key listing. While a sign holds the agent at the key it answers nothing
/// else, so the last good listing is answered instead; the agent's keys only change on restart.
pub(crate) fn list_keys(state: &State, msg: &[u8]) -> Vec<u8> {
    let cached = state.signer.identities.lock().ok().and_then(|c| c.clone());
    if let Some(c) = &cached
        && state.signer.signing.try_lock().is_err()
    {
        return c.clone();
    }
    let reply = forward(state, msg, Instant::now() + Duration::from_secs(5));
    let has_keys = reply.first() == Some(&wire::IDENTITIES_ANSWER)
        && reply.get(1..5).is_some_and(|n| n != [0, 0, 0, 0]);
    if has_keys {
        if let Ok(mut c) = state.signer.identities.lock() {
            *c = Some(reply.clone());
        }
        return reply;
    }
    // Right after the proxy's own reset the agent lists no keys until its unit has loaded them
    // again; only then does the last good listing stand. Otherwise an empty agent was emptied
    // on purpose, and says so.
    let reloading = state.signer.resetting.load(Ordering::SeqCst)
        || state
            .signer
            .reloading_until
            .lock()
            .ok()
            .and_then(|u| *u)
            .is_some_and(|u| Instant::now() < u);
    match cached {
        Some(c) if reloading => {
            (state.deps.log)("the dedicated agent is reloading; answering the last good listing");
            c
        }
        _ => reply,
    }
}

/// A sign request handed to the dedicated agent.
pub(crate) struct KeyAsk {
    /// The agent's reply, once it comes.
    pub answer: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Set when the request ends; a sign still waiting for its turn is then dropped.
    pub ended: Arc<AtomicBool>,
    /// True while the sign is with the agent, which means at the key.
    pub at_key: Arc<AtomicBool>,
    /// When the current try reached the agent, while it is there.
    pub attempt_started: Arc<Mutex<Option<Instant>>>,
    /// The key refused this request's sign at once: it is still waiting out a cancelled touch.
    pub key_busy: Arc<AtomicBool>,
}

/// Sends the sign request to the dedicated agent on its own thread; the touch is the approval.
/// One sign reaches the dedicated agent at a time; an abandoned one still holds that turn until
/// the agent answers, so a late touch can never sign the next request. Setting `ended` ends the
/// request: if it is still waiting for that turn it is dropped and never reaches the key.
pub(crate) fn ask_key(state: &Arc<State>, msg: &[u8], deadline: Instant) -> KeyAsk {
    let (tx, answer) = std::sync::mpsc::channel();
    let signer_state = Arc::clone(state);
    let request = msg.to_vec();
    let ended = Arc::new(AtomicBool::new(false));
    let at_key = Arc::new(AtomicBool::new(false));
    let (ended_there, at_key_there) = (Arc::clone(&ended), Arc::clone(&at_key));
    let attempt_started = Arc::new(Mutex::new(None));
    let started_there = Arc::clone(&attempt_started);
    let key_busy = Arc::new(AtomicBool::new(false));
    let busy_there = Arc::clone(&key_busy);
    std::thread::spawn(move || {
        let signer = &signer_state.signer;
        // Behind a cancelled sign still at the key: the card says the key is held until that
        // sign comes back.
        let _one = signer.signing.try_lock().map_or_else(
            |_| {
                if signer.held_by(Instant::now()).is_some() {
                    busy_there.store(true, Ordering::SeqCst);
                }
                signer.signing.lock()
            },
            Ok,
        );
        // This request's sign has the turn: whatever held the key has let go.
        busy_there.store(false, Ordering::SeqCst);
        let sign_deadline =
            deadline.min(Instant::now() + Duration::from_secs(signer_state.limits.sign_secs));
        // A key still waiting out an abandoned sign refuses a new one at once, without asking
        // for a touch. Such a quick refusal is tried again while the card is up.
        let mut last = vec![wire::FAILURE];
        loop {
            // A restart of the agent runs only while holding the signing turn, which this
            // thread has, so no sign can reach the agent during one.
            //
            // Marked at the key under `key_held`'s lock, after checking the request has not
            // ended: `hold_key` takes the same lock, so it sees a sign at the key only if the
            // sign really goes to the key.
            let go_on = signer.key_held.lock().is_ok_and(|_held| {
                let go = !ended_there.load(Ordering::SeqCst) && Instant::now() < sign_deadline;
                at_key_there.store(go, Ordering::SeqCst);
                go
            });
            if !go_on {
                break;
            }
            let started = Instant::now();
            if let Ok(mut t) = started_there.lock() {
                *t = Some(started);
            }
            // The agent's answer is awaited past the card, so a sign whose request ends at the
            // key is still heard when the key lets go.
            let limits = &signer_state.limits;
            let held = Duration::from_secs(limits.held_secs.max(limits.sign_secs));
            last = forward(&signer_state, &request, started + held);
            if let Ok(mut t) = started_there.lock() {
                *t = None;
            }
            let stuck = last.first() != Some(&wire::SIGN_RESPONSE) && started.elapsed() >= held;
            let_go(&signer_state, &at_key_there, &ended_there);
            if stuck {
                restart_agent(&signer_state);
            }
            let quick = started.elapsed() < QUICK_REFUSAL;
            if last.first() == Some(&wire::SIGN_RESPONSE)
                || !quick
                || Instant::now() + RETRY_AFTER >= sign_deadline
            {
                break;
            }
            busy_there.store(true, Ordering::SeqCst);
            std::thread::sleep(RETRY_AFTER);
        }
        let _ = tx.send(last);
    });
    KeyAsk {
        answer,
        ended,
        at_key,
        attempt_started,
        key_busy,
    }
}

impl Signer {
    /// The cancelled request the key is still waiting out at `now`, until its wait is over.
    pub(crate) fn held_by(&self, now: Instant) -> Option<String> {
        self.key_held
            .lock()
            .ok()
            .and_then(|h| h.clone())
            .filter(|(_, until)| now < *until)
            .map(|(command, _)| command)
    }
}

/// Called when a sign comes back from the agent: it is no longer at the key. If its request
/// had ended, the key has let go of the cancelled touch, so the "still waiting" notice closes.
/// Under `key_held`'s lock, so it cannot cross [`hold_key`].
fn let_go(state: &State, at_key: &AtomicBool, ended: &AtomicBool) {
    let Ok(mut held) = state.signer.key_held.lock() else {
        return;
    };
    at_key.store(false, Ordering::SeqCst);
    if ended.load(Ordering::SeqCst) && held.take().is_some() {
        (state.deps.log)("the key let go of the cancelled sign");
        (state.deps.clear_notice)();
    }
}

/// A request ended while its sign may still be at the key: if it is, note which request holds
/// the key and tell the owner. `true` when it was.
pub(crate) fn hold_key(state: &State, asked: &KeyAsk, command: &str) -> bool {
    let Ok(mut held) = state.signer.key_held.lock() else {
        return false;
    };
    if !asked.at_key.load(Ordering::SeqCst) {
        return false;
    }
    *held = Some((command.to_owned(), Instant::now() + crate::KEY_WAIT));
    (state.deps.notify)(
        "Security key still waiting",
        &crate::card::still_waiting_body(command),
    );
    true
}

/// Restarts a dedicated agent that never answered a sign; no sign is sent meanwhile, since the
/// caller holds the signing turn.
fn restart_agent(state: &State) {
    (state.deps.log)("the dedicated agent never answered; restarting it");
    state.signer.resetting.store(true, Ordering::SeqCst);
    (state.deps.reset_signer)();
    if let Ok(mut u) = state.signer.reloading_until.lock() {
        *u = Some(Instant::now() + RELOAD_GRACE);
    }
    state.signer.resetting.store(false, Ordering::SeqCst);
    if let Ok(mut held) = state.signer.key_held.lock() {
        *held = None;
    }
    (state.deps.clear_notice)();
}

/// A request was signed: the key is free and any still-waiting notice is out of date.
pub(crate) fn note_signed(state: &State) {
    if let Ok(mut h) = state.signer.key_held.lock() {
        *h = None;
    }
    (state.deps.clear_notice)();
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::Signer;

    #[test]
    fn a_held_key_is_named_only_until_its_wait_is_over() {
        let s = Signer::default();
        assert_eq!(s.held_by(Instant::now()), None);
        let until = Instant::now() + Duration::from_secs(5);
        *s.key_held.lock().expect("lock") = Some(("/usr/bin/true X".to_owned(), until));
        assert_eq!(
            s.held_by(Instant::now()),
            Some("/usr/bin/true X".to_owned())
        );
        assert_eq!(s.held_by(until + Duration::from_secs(1)), None);
    }
}
