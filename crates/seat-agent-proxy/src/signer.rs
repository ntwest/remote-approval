//! The dedicated agent, as the proxy drives it: one sign at a time, key listings answered from
//! the last good one while the agent is busy at the key, a restart that ends a sign still
//! waiting at the key, and quick refusals from a busy key tried again while the card is up.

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
        let _one = signer_state.signer.signing.lock();
        let sign_deadline =
            deadline.min(Instant::now() + Duration::from_secs(signer_state.limits.sign_secs));
        // A key still waiting out an abandoned sign refuses a new one at once, without asking
        // for a touch. Such a quick refusal is tried again while the card is up.
        let mut last = vec![wire::FAILURE];
        loop {
            // Never while the proxy restarts the agent.
            while signer_state.signer.resetting.load(Ordering::SeqCst)
                && !ended_there.load(Ordering::SeqCst)
                && Instant::now() < sign_deadline
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            // Marked before the check, so a request that ends after the check sees it at the
            // key, and only while a sign is really with the agent.
            at_key_there.store(true, Ordering::SeqCst);
            if ended_there.load(Ordering::SeqCst) || Instant::now() >= sign_deadline {
                at_key_there.store(false, Ordering::SeqCst);
                break;
            }
            let started = Instant::now();
            if let Ok(mut t) = started_there.lock() {
                *t = Some(started);
            }
            last = forward(&signer_state, &request, sign_deadline);
            if let Ok(mut t) = started_there.lock() {
                *t = None;
            }
            at_key_there.store(false, Ordering::SeqCst);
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

/// Ends a request's sign that is still at the key: restarts the agent, in the background and with
/// no sign sent meanwhile, notes which request holds the key, and tells the owner.
pub(crate) fn end_stuck_sign(state: &Arc<State>, command: &str) {
    let signer = &state.signer;
    // No sign goes to the agent until the restart is done, so the restart can never kill the
    // next request's sign.
    signer.resetting.store(true, Ordering::SeqCst);
    let s = Arc::clone(state);
    std::thread::spawn(move || {
        (s.deps.reset_signer)();
        if let Ok(mut u) = s.signer.reloading_until.lock() {
            *u = Some(Instant::now() + RELOAD_GRACE);
        }
        s.signer.resetting.store(false, Ordering::SeqCst);
    });
    if let Ok(mut h) = signer.key_held.lock() {
        *h = Some((command.to_owned(), Instant::now() + crate::KEY_WAIT));
    }
    (state.deps.notify)(
        "Security key still waiting",
        &crate::card::still_waiting_body(command),
    );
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
