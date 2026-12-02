//! From a card on screen to the signature: the touch, a wrong PIN, and the answer sent back.
use std::cell::{Cell, RefCell};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Instant;

use agent_wire as wire;
use card_client::{CardState, Reply, Shown};
use fido::{FidoError, PinBuf};

use crate::State;
use crate::card;
use crate::pin;

use super::pin_flow::{CheckEnd, PinAsk, check_pin, next_pin_ask, pause_on_error, take_pin};
use super::{CANCEL_GRACE, CANCEL_IS_TIMEOUT_WITHIN, KeyJob, Signed, peer_gone};

/// From the card summoned to the answer: the key is asked only once the plugin says this card
/// is the one on screen, since a summon that succeeded does not prove it, and a touch must never
/// sign a request the owner cannot see.
pub(super) fn at_the_card(
    state: &Arc<State>,
    stream: &UnixStream,
    mut shown: Shown,
    command: &str,
    job: KeyJob,
    mut pin: Option<PinAsk>,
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
                // The card was summoned and may have been on screen, so the owner is told.
                withdrawn(state, command, reply);
            }
            return vec![wire::FAILURE];
        }
    }

    let job = Arc::new(job);
    loop {
        // One PIN per channel: a wrong one gets a new channel, and the old socket goes with
        // its `PinAsk` here.
        let (pin_buf, tries) = match pin_ready(
            state,
            &PinStep {
                stream,
                dev: &job.dev,
                command,
                deadline,
            },
            shown,
            &mut pin,
        ) {
            PinReady::Again(back) => {
                shown = back;
                continue;
            }
            PinReady::Stop(bytes) => return bytes,
            PinReady::Use(back, buf, tries) => {
                shown = back;
                (buf, tries)
            }
        };
        let asked = ask_key(state, &job, pin_buf);
        log("asking the key");
        let (reply, answer) = wait_for_key(state, stream, &mut shown, &asked, deadline);
        asked.ended.store(true, Ordering::SeqCst);
        match &answer {
            Some(Err(FidoError::PinInvalid)) => {
                match next_pin_ask(state, &mut shown, &job.dev, tries) {
                    Ok(next) => {
                        pin = Some(next);
                        continue;
                    }
                    Err(text) => return key_failed(state, shown, text, deadline),
                }
            }
            Some(Err(e)) if *e != FidoError::Cancelled => {
                log(&format!("refused: the security key failed: {e:?}"));
                return key_failed(state, shown, pin::refusal(*e), deadline);
            }
            _ => {}
        }
        shown.close(shell);
        if answer.is_none() {
            release(state, &asked, command);
            if !asker_here() {
                withdrawn(state, command, reply);
                return vec![wire::FAILURE];
            }
        }
        // Silent on purpose when a signature arrived as the asker left: the owner's touch
        // worked, the key signed, and "gave up" would arrive after the fact with nothing to do.
        return finish(state, owner_reply(reply, deadline), answer);
    }
}

/// The PIN to hand to the key, another ask, or the bytes that end the request.
enum PinReady {
    Again(Shown),
    Stop(Vec<u8>),
    Use(Shown, Option<PinBuf>, Option<u32>),
}

/// The socket and device one PIN check uses. The card and the ask move separately.
#[derive(Clone, Copy)]
struct PinStep<'a> {
    stream: &'a UnixStream,
    dev: &'a str,
    command: &'a str,
    deadline: Instant,
}

/// One PIN channel: read it, let the key check it, and say when the card must ask again.
fn pin_ready(
    state: &Arc<State>,
    step: &PinStep<'_>,
    mut shown: Shown,
    pin: &mut Option<PinAsk>,
) -> PinReady {
    let log = state.deps.log;
    let PinStep {
        stream,
        dev,
        deadline,
        ..
    } = *step;
    match pin.take() {
        None => PinReady::Use(shown, None, None),
        Some(ask) => match take_pin(state, stream, &shown, &ask.channel, deadline) {
            Ok(p) => {
                // The card keeps saying the PIN is being checked: the key icon comes only
                // once the key has accepted the PIN, so a wrong one never shows it.
                match check_pin(state, stream, &mut shown, dev, p, deadline) {
                    Ok(p) => {
                        shown.update(state.deps.shell.as_ref(), CardState::Touch, None);
                        PinReady::Use(shown, Some(p), ask.tries)
                    }
                    Err(CheckEnd::Wrong) => match next_pin_ask(state, &mut shown, dev, ask.tries) {
                        Ok(next) => {
                            *pin = Some(next);
                            PinReady::Again(shown)
                        }
                        Err(text) => PinReady::Stop(key_failed(state, shown, text, deadline)),
                    },
                    Err(CheckEnd::Failed(e)) => {
                        log(&format!("refused: the security key failed: {e:?}"));
                        PinReady::Stop(key_failed(state, shown, pin::refusal(e), deadline))
                    }
                    Err(CheckEnd::Ended(reply)) => {
                        PinReady::Stop(ended_at_pin(state, step, shown, reply))
                    }
                }
            }
            Err(reply) => PinReady::Stop(ended_at_pin(state, step, shown, reply)),
        },
    }
}

/// A `CANCEL` just before the deadline is an older plugin's timeout, not the owner's no.
fn owner_reply(reply: Reply, deadline: Instant) -> Reply {
    match reply {
        Reply::Cancel
            if deadline.saturating_duration_since(Instant::now()) < CANCEL_IS_TIMEOUT_WITHIN =>
        {
            Reply::Deadline
        }
        r => r,
    }
}

/// The request ended while its card waited for the PIN; the key was never asked.
fn ended_at_pin(state: &State, step: &PinStep<'_>, shown: Shown, reply: Reply) -> Vec<u8> {
    shown.close(state.deps.shell.as_ref());
    if peer_gone(step.stream) {
        withdrawn(state, step.command, reply);
        return vec![wire::FAILURE];
    }
    finish(state, owner_reply(reply, step.deadline), None)
}

/// The key refused: the card shows an error, with `text` if there is one, then closes.
fn key_failed(state: &State, mut shown: Shown, text: Option<&str>, deadline: Instant) -> Vec<u8> {
    let shell = state.deps.shell.as_ref();
    if let Some(text) = text {
        (state.deps.log)(&format!("refused: {text}"));
    }
    shown.update_card(shell, |card| {
        card.state = CardState::Error;
        if let Some(text) = text {
            pin::show_on(card, text);
        }
    });
    pause_on_error(deadline);
    shown.close(shell);
    vec![wire::FAILURE]
}

/// A sign handed to the key on a thread of its own.
struct KeyAsk {
    answer: Receiver<Signed>,
    /// Set when the request ends: the sign is cancelled, or never reaches the key.
    ended: Arc<AtomicBool>,
    dev: String,
}

/// Hands the sign, with `pin` for a PIN key, to a thread of its own, which wipes the PIN as
/// soon as the key has answered.
fn ask_key(state: &Arc<State>, job: &Arc<KeyJob>, pin: Option<PinBuf>) -> KeyAsk {
    let (tx, answer) = mpsc::channel();
    let ended = Arc::new(AtomicBool::new(false));
    // The caller keeps the device name to ask about its sign.
    let dev = job.dev.clone();
    let (s, job, ended_there) = (Arc::clone(state), Arc::clone(job), Arc::clone(&ended));
    std::thread::spawn(move || {
        let signed = s
            .keyops
            .sign(&job.dev, &job.key, &job.data, pin.as_ref(), &ended_there);
        drop(pin);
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
    ) || !state.keyops.hold_key(&asked.dev, command, &asked.ended)
    {
        return;
    }
    (state.deps.log)("the key still waits for the cancelled sign");
    (state.deps.notify)(
        "Security key still waiting",
        &card::still_waiting_body(command),
    );
}

/// The asker went away after its card was summoned: log it and, when that is why the wait
/// ended (`Stopped`, not the owner's no or the deadline), tell the owner, who may have touched
/// the key for a login that has already given up. A held key keeps its own "still waiting"
/// notice: a second one would replace it with less, and a touch there does release the key.
fn withdrawn(state: &State, command: &str, reply: Reply) {
    (state.deps.log)("refused: request withdrawn");
    if reply != Reply::Stopped || state.keyops.held_by(Instant::now()).is_some() {
        return;
    }
    (state.deps.notify)(
        "Login gave up before the touch",
        &card::withdrawn_body(command),
    );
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
