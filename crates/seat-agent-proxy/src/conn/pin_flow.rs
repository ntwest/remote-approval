//! The PIN channel for one card: open it, read the PIN, and let the key check it.
use std::cell::{Cell, RefCell};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use agent_wire as wire;
use card_client::{Card, CardState, PinPrompt, Reply, Shown};
use fido::{FidoError, PinBuf};

use crate::State;
use crate::pin::{self, PinChannel};

use super::{ERROR_SHOWN, peer_gone};

/// A PIN key's channel for its next PIN, and the tries left the card shows.
pub(super) struct PinAsk {
    pub(super) channel: PinChannel,
    pub(super) tries: Option<u32>,
}

/// The first PIN channel for a card asking for `dev`'s PIN, with the tries the key says are
/// left; `card` is set to ask for the PIN on it. `Err` is the refusal to show, if any.
pub(super) fn first_pin_ask(
    state: &State,
    dev: &str,
    card: &mut Card,
) -> Result<PinAsk, Option<&'static str>> {
    let tries = match state.keyops.retries(dev) {
        Ok(Some(0)) => return Err(Some(pin::PIN_BLOCKED)),
        Ok(Some(left)) => Some(left),
        // A repeat with an unknown count already refuses. The first ask does too: a PIN card
        // that cannot say how many tries are left may block the key without saying so.
        Ok(None) => {
            (state.deps.log)("refused: the key did not say its tries left");
            return Err(None);
        }
        Err(e) => {
            if let Some(text) = pin::refusal(e) {
                return Err(Some(text));
            }
            (state.deps.log)("refused: the key did not say its tries left");
            return Err(None);
        }
    };
    pin_ask(state, card, tries).ok_or(None)
}

/// A new PIN channel serving `card`'s text, with `card` set to ask for the PIN on it.
fn pin_ask(state: &State, card: &mut Card, tries: Option<u32>) -> Option<PinAsk> {
    let peers = &state.deps.pin_peers;
    let opened = card_client::random_key().and_then(|key| {
        PinChannel::open(&state.deps.runtime_dir, &key, card, peers, state.deps.log)
    });
    let channel = match opened {
        Ok(c) => c,
        Err(e) => {
            (state.deps.log)(&format!("refused: no PIN socket: {e}"));
            return None;
        }
    };
    card.state = CardState::Pin { tries };
    // The card's payload carries only the socket; the card runs its own installed helper.
    card.pin = Some(PinPrompt {
        socket: channel.path().to_owned(),
    });
    Some(PinAsk { channel, tries })
}

/// Shows `card` as an error saying `text`, then refuses: for a request refused before the
/// key is asked.
pub(super) fn refuse_on_card(
    state: &State,
    mut card: Card,
    text: Option<&str>,
    deadline: Instant,
) -> Vec<u8> {
    let shell = state.deps.shell.as_ref();
    card.state = CardState::Error;
    if let Some(text) = text {
        (state.deps.log)(&format!("refused: {text}"));
        pin::show_on(&mut card, text);
    }
    if let Ok(shown) = card_client::open(shell, &state.deps.runtime_dir, &card) {
        pause_on_error(deadline);
        shown.close(shell);
    }
    vec![wire::FAILURE]
}

pub(super) fn pause_on_error(deadline: Instant) {
    std::thread::sleep(ERROR_SHOWN.min(deadline.saturating_duration_since(Instant::now())));
}

/// Waits on `channel` for the PIN until the card answers, the seat locks, the asker goes or
/// the deadline passes; `Err` is why it ended.
pub(super) fn take_pin(
    state: &State,
    stream: &UnixStream,
    shown: &Shown,
    channel: &PinChannel,
    deadline: Instant,
) -> Result<PinBuf, Reply> {
    let card_said = Cell::new(None);
    let pin = channel.take(deadline, &|| {
        if state.deps.lock.locked() || peer_gone(stream) {
            return false;
        }
        card_said.set(shown.check());
        card_said.get().is_none()
    });
    pin.ok_or_else(|| {
        card_said.get().unwrap_or(if Instant::now() >= deadline {
            Reply::Deadline
        } else {
            Reply::Stopped
        })
    })
}

/// Why a PIN check did not end in "accepted".
pub(super) enum CheckEnd {
    /// The key said the PIN is wrong.
    Wrong,
    /// The key failed some other way.
    Failed(FidoError),
    /// The request ended while the key was being asked.
    Ended(Reply),
}

/// Has the key check `pin` with no touch on a thread of its own, and waits for the answer, the
/// card's, a lock or the deadline. The PIN comes back for the sign when the key accepted it or
/// cannot check it; otherwise the thread wipes it once the key has answered.
pub(super) fn check_pin(
    state: &Arc<State>,
    stream: &UnixStream,
    shown: &mut Shown,
    dev: &str,
    pin: PinBuf,
    deadline: Instant,
) -> Result<PinBuf, CheckEnd> {
    let (tx, answer) = mpsc::channel();
    let ended = Arc::new(AtomicBool::new(false));
    let dev_name = dev.to_owned();
    let (s, dev, ended_there) = (Arc::clone(state), dev.to_owned(), Arc::clone(&ended));
    std::thread::spawn(move || {
        let checked = s.keyops.check_pin(&dev, &pin, &ended_there);
        // Nobody listens once the request has ended; the PIN is wiped when the send fails.
        let _ = tx.send((checked, pin));
    });
    let got = RefCell::new(None);
    let mut busy = false;
    let reply = loop {
        let switch = Cell::new(false);
        let reply = shown.wait(deadline, &|| {
            if state.deps.lock.locked() || peer_gone(stream) {
                return false;
            }
            if let Ok(a) = answer.try_recv() {
                *got.borrow_mut() = Some(a);
                return false;
            }
            // Waiting behind another request's sign: say the key is busy, as a sign does. The
            // card then stays Busy until the check's own outcome replaces it.
            if !busy && state.keyops.behind_another(&dev_name, &ended) {
                switch.set(true);
                return false;
            }
            true
        });
        if !switch.get() {
            break reply;
        }
        busy = true;
        let held_by = state.keyops.held_by(Instant::now());
        shown.update(state.deps.shell.as_ref(), CardState::Busy, held_by);
    };
    let Some((checked, pin)) = got.into_inner() else {
        ended.store(true, Ordering::SeqCst);
        return Err(CheckEnd::Ended(reply));
    };
    match checked {
        Ok(()) => {
            (state.deps.log)("PIN accepted");
            Ok(pin)
        }
        Err(FidoError::CouldNotCheck) => {
            (state.deps.log)("the PIN could not be checked alone: signing, which checks it");
            Ok(pin)
        }
        Err(FidoError::PinInvalid) => Err(CheckEnd::Wrong),
        Err(e) => Err(CheckEnd::Failed(e)),
    }
}

/// After a wrong PIN: a new channel, with the card saying so and how many tries are left.
/// `Err` is the refusal to show when no try is left or the count is unknown.
pub(super) fn next_pin_ask(
    state: &State,
    shown: &mut Shown,
    dev: &str,
    tries: Option<u32>,
) -> Result<PinAsk, Option<&'static str>> {
    let left = state
        .keyops
        .retries(dev)
        .ok()
        .flatten()
        .or_else(|| tries.map(|n| n.saturating_sub(1)));
    let text = match left {
        // Asking again without saying whether the next wrong PIN blocks the key is unsafe.
        None => {
            (state.deps.log)("refused: wrong PIN, and the key did not say its tries left");
            return Err(None);
        }
        Some(0) => return Err(Some(pin::PIN_BLOCKED)),
        Some(n) => pin::wrong_pin(n),
    };
    (state.deps.log)("wrong PIN: asking again");
    let mut opened = None;
    shown.update_card(state.deps.shell.as_ref(), |card| {
        pin::show_on(card, &text);
        opened = pin_ask(state, card, left);
    });
    opened.ok_or(None)
}
