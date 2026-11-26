//! One connection, forwarded or local: read a message, answer it, repeat.

use std::cell::{Cell, RefCell};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use card_client::{Card, CardState, PinPrompt, Reply, Shown};
use classify::{Kind, KnownHosts, Login, Target, classify, login_target};
use fido::{FidoError, PinBuf};
use machine_config::UserHost;

use crate::binds::Binds;
use crate::card::{self, Dest, Request};
use crate::keys::EnrolledKey;
use crate::local::Caller;
use crate::pin::{self, PinChannel};
use crate::{Deps, State};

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

/// The socket a connection came in on.
pub(crate) enum Front {
    /// The socket SSH forwards: logins through a hop, and approvals.
    Forwarded,
    /// The seat's own ssh: its logins only, with no approvals and only login keys listed.
    Local(Caller),
}

pub fn handle(state: &Arc<State>, stream: &UnixStream, front: &Front) {
    let via = peer_description(stream);
    let mut binds = Binds::default();
    // The owner's Escape answers this connection. A later sign on it is the next key of the
    // same ssh, and it is refused with no card.
    let mut owner_cancelled = false;
    // Anything on B can open the socket; one that never speaks must not hold a place for long.
    let mut wait = Duration::from_secs(state.limits.hello_secs);
    loop {
        let Ok(msg) = wire::read_message(stream, Instant::now() + wait) else {
            return;
        };
        wait = IDLE;
        let reply = match msg.split_first() {
            Some((&wire::REQUEST_IDENTITIES, _)) => list_keys(&state.deps.keys, front),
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
                if owner_cancelled {
                    (state.deps.log)("refused: the owner already cancelled this connection");
                    vec![wire::FAILURE]
                } else {
                    let reply = sign(state, stream, payload, &binds, &via, front);
                    owner_cancelled |= reply.as_slice() == [wire::REFUSED_BY_OWNER];
                    reply
                }
            }
            _ => vec![wire::FAILURE],
        };
        if wire::write_message(stream, &reply).is_err() {
            return;
        }
    }
}

/// Every key the seat config lists, with its comment; on the local socket, the login keys.
fn list_keys(keys: &RwLock<Vec<EnrolledKey>>, front: &Front) -> Vec<u8> {
    let keys = keys.read().unwrap_or_else(PoisonError::into_inner);
    let entries: Vec<Vec<u8>> = keys
        .iter()
        .filter(|k| matches!(front, Front::Forwarded) || k.purposes.login)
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

/// Counts a request as pending, on its socket's count, for as long as it lives.
struct Pending<'a>(&'a AtomicUsize);

impl<'a> Pending<'a> {
    /// A place on `count`, unless `cap` are taken already.
    fn take(count: &'a AtomicUsize, cap: usize) -> Option<Self> {
        if count.fetch_add(1, Ordering::SeqCst) >= cap {
            count.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(count))
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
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
    front: &Front,
) -> Vec<u8> {
    let log = state.deps.log;
    let mut r = payload;
    let (Some(blob), Some(data)) = (wire::take_string(&mut r), wire::take_string(&mut r)) else {
        return vec![wire::FAILURE];
    };
    let now = unix_now();
    let known =
        KnownHosts::parse(&std::fs::read_to_string(&state.deps.known_hosts).unwrap_or_default());
    let Some(request) = checked_request(data, blob, binds, front, now, &state.deps) else {
        return vec![wire::FAILURE];
    };
    let Some(key) = allowed_key(&state.deps.keys, blob, &request, &known, log) else {
        return vec![wire::FAILURE];
    };
    if let Front::Local(c) = front
        && !c.verified
        && key.needs_pin()
    {
        log("refused: a PIN key asked for by an unverified caller");
        return vec![wire::FAILURE];
    }
    if refused_locked(state) {
        return vec![wire::FAILURE];
    }
    // Each socket has its own cap; a local request then waits for its turn like any other.
    let (count, cap) = match front {
        Front::Forwarded => (&state.pending, state.limits.total),
        Front::Local(_) => (&state.pending_local, state.limits.local_total),
    };
    let Some(_pending) = Pending::take(count, cap) else {
        log("refused: too many requests");
        return vec![wire::FAILURE];
    };

    let card_secs = if key.needs_pin() {
        state.limits.pin_card_secs
    } else {
        state.limits.card_secs
    };
    let secs_left = match &request {
        Request::Approval(c) => c.expires_unix.saturating_sub(now).min(card_secs),
        Request::Login(..) => card_secs,
    };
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

    let mut card = card::build(
        &request,
        binds.first_hop(),
        &known,
        via,
        front,
        key.security_key.as_ref(),
        deadline,
    );
    let pin = if key.needs_pin() {
        match first_pin_ask(state, &dev, &mut card) {
            Ok(ask) => Some(ask),
            Err(text) => return refuse_on_card(state, card, text, deadline),
        }
    } else {
        None
    };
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
    at_the_card(state, stream, shown, &card.command, job, pin, deadline)
}

/// The request in sign data `data` for key blob `key`, once it may be shown: an approval still
/// valid at `now`, on the forwarded socket; or a login tied to a verified host on this
/// connection, or on the local socket a plain `publickey` login to the host its caller's
/// command line names, through the seat config's `[[host]]` aliases. `None` is logged.
fn checked_request(
    data: &[u8],
    key: &[u8],
    binds: &Binds,
    front: &Front,
    now: u64,
    deps: &Deps,
) -> Option<Request> {
    let log = deps.log;
    Some(match classify(data) {
        Kind::Approval(_) if matches!(front, Front::Local(_)) => {
            log("refused: an approval challenge on the local socket");
            return None;
        }
        Kind::Approval(c) => {
            if now >= c.expires_unix {
                log("refused: challenge expired");
                return None;
            }
            Request::Approval(c)
        }
        Kind::Login(l) => {
            let dest = match front {
                Front::Local(c) if l.host_key_blob.is_none() => {
                    let Some(typed) = &c.destination else {
                        log("refused: a plain publickey login from a caller naming no host");
                        return None;
                    };
                    let hosts = deps.hosts.read().unwrap_or_else(PoisonError::into_inner);
                    // An alias the seat config does not list stays as typed.
                    let host = hosts.get(typed).unwrap_or(typed).clone();
                    Dest::Reported {
                        typed: typed.clone(),
                        host,
                    }
                }
                _ => Dest::Verified(verified_target(&l, binds, log)?),
            };
            if key != l.key_blob.as_slice() {
                log("refused: the login names another key than the one asked to sign");
                return None;
            }
            Request::Login(l, dest)
        }
        Kind::Refuse(why) => {
            log(&format!("refused: {why}"));
            return None;
        }
    })
}

/// Where login `l` goes, from the connection's verified binds. `None` is logged.
fn verified_target(l: &Login, binds: &Binds, log: fn(&str)) -> Option<Target> {
    if let Some(why) = binds.failed {
        log(&format!(
            "refused: login on a connection with an unverified hop: {why}"
        ));
        return None;
    }
    login_target(l, &binds.list)
        .map_err(|why| log(&format!("refused: {why}")))
        .ok()
}

/// The listed key with blob `blob`, if the seat config lets it sign `request`: an approval
/// needs the approval purpose; a login needs the login purpose and a `logins` entry naming its
/// user and its destination: any name a verified host's key has in `known_hosts`, or the
/// reported host.
/// `None` is logged.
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
        Request::Login(l, dest) => {
            let reported;
            let hosts = match dest {
                Dest::Verified(t) => {
                    let fp = card::fingerprint(&t.destination);
                    let names = known.names(&fp);
                    if names.is_empty() {
                        log(&format!(
                            "refused: no known_hosts name for the destination host key {fp}"
                        ));
                        return None;
                    }
                    names
                }
                Dest::Reported { host, .. } => {
                    reported = [host.clone()];
                    &reported[..]
                }
            };
            let named = |uh: &UserHost| hosts.iter().any(|h| uh.matches(&l.user, h));
            if !key.logins.iter().any(named) {
                // The user comes from the far end; Debug escapes anything odd in it. A host
                // with several names lists them all, split by `|`.
                log(&format!(
                    "refused: no logins entry of this key is {:?}@{}",
                    l.user,
                    hosts.join("|")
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

/// A PIN key's channel for its next PIN, and the tries left the card shows.
struct PinAsk {
    channel: PinChannel,
    tries: Option<u32>,
}

/// The first PIN channel for a card asking for `dev`'s PIN, with the tries the key says are
/// left; `card` is set to ask for the PIN on it. `Err` is the refusal to show, if any.
fn first_pin_ask(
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
fn refuse_on_card(state: &State, mut card: Card, text: Option<&str>, deadline: Instant) -> Vec<u8> {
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

fn pause_on_error(deadline: Instant) {
    std::thread::sleep(ERROR_SHOWN.min(deadline.saturating_duration_since(Instant::now())));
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
                log("refused: request withdrawn");
            }
            return vec![wire::FAILURE];
        }
    }

    let job = Arc::new(job);
    loop {
        // One PIN per channel: a wrong one gets a new channel, and the old socket goes with
        // its `PinAsk` here.
        let (pin_buf, tries) = match pin.take() {
            None => (None, None),
            Some(ask) => match take_pin(state, stream, &shown, &ask.channel, deadline) {
                Ok(p) => {
                    // The card keeps saying the PIN is being checked: the key icon comes only
                    // once the key has accepted the PIN, so a wrong one never shows it.
                    let p = match check_pin(state, stream, &mut shown, &job.dev, p, deadline) {
                        Ok(p) => p,
                        Err(CheckEnd::Wrong) => {
                            match next_pin_ask(state, &mut shown, &job.dev, ask.tries) {
                                Ok(next) => {
                                    pin = Some(next);
                                    continue;
                                }
                                Err(text) => return key_failed(state, shown, text, deadline),
                            }
                        }
                        Err(CheckEnd::Failed(e)) => {
                            log(&format!("refused: the security key failed: {e:?}"));
                            return key_failed(state, shown, pin::refusal(e), deadline);
                        }
                        Err(CheckEnd::Ended(reply)) => {
                            return ended_at_pin(state, stream, shown, reply, deadline);
                        }
                    };
                    shown.update(shell, CardState::Touch, None);
                    (Some(p), ask.tries)
                }
                Err(reply) => return ended_at_pin(state, stream, shown, reply, deadline),
            },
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
                log("refused: request withdrawn");
                return vec![wire::FAILURE];
            }
        }
        return finish(state, owner_reply(reply, deadline), answer);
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

/// Waits on `channel` for the PIN until the card answers, the seat locks, the asker goes or
/// the deadline passes; `Err` is why it ended.
fn take_pin(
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
enum CheckEnd {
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
fn check_pin(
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

/// The request ended while its card waited for the PIN; the key was never asked.
fn ended_at_pin(
    state: &State,
    stream: &UnixStream,
    shown: Shown,
    reply: Reply,
    deadline: Instant,
) -> Vec<u8> {
    shown.close(state.deps.shell.as_ref());
    if peer_gone(stream) {
        (state.deps.log)("refused: request withdrawn");
        return vec![wire::FAILURE];
    }
    finish(state, owner_reply(reply, deadline), None)
}

/// After a wrong PIN: a new channel, with the card saying so and how many tries are left.
/// `Err` is the refusal to show when no try is left or the count is unknown.
fn next_pin_ask(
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
        format!("{} (pid {pid})", card_client::clean_text(&text.join(" ")))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
