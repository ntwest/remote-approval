//! One connection, forwarded or local: read a message, answer it, repeat.

use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use classify::KnownHosts;
use fido::FidoError;

use crate::State;
use crate::binds::Binds;
use crate::card::{self, Dest, Request};
use crate::keys::EnrolledKey;
use crate::local::Caller;
use crate::relay;

mod card_wait;
mod pin_flow;
mod request;

use card_wait::at_the_card;
use pin_flow::{first_pin_ask, refuse_on_card};
use request::{allowed_key, checked_request};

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
    let (request, key, card_secs) = {
        let waits = state
            .card_waits
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(request) = checked_request(data, blob, binds, front, now, &state.deps) else {
            return vec![wire::FAILURE];
        };
        let Some(key) = allowed_key(&state.deps.keys, blob, &request, &known, log) else {
            return vec![wire::FAILURE];
        };
        let card_secs = if key.needs_pin() { waits.1 } else { waits.0 };
        (request, key, card_secs)
    };
    let relaying = Relaying::of(front, stream, &request, payload, binds, card_secs);
    if let Some(reply) = relaying
        .as_ref()
        .and_then(|r| relayed(state, r, Look::First))
    {
        return reply;
    }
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
    // The pending count and the turn are held until this function returns, which releases both.
    let (dev, deadline, _pending, _turn) = match hold_seat(
        state,
        &SeatClaim {
            stream,
            front,
            key: &key,
            request: &request,
            card_secs,
            now,
        },
    ) {
        Ok(held) => held,
        // hold_seat dropped the turn, and no card was shown: another seat may have a key.
        Err(Refused::NoKey) => return relayed_or_failed(state, relaying.as_ref()),
        Err(Refused::Other) => return vec![wire::FAILURE],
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

/// A local login that may go to another seat.
struct Relaying<'a> {
    stream: &'a UnixStream,
    caller: &'a Caller,
    request: &'a Request,
    payload: &'a [u8],
    binds: &'a Binds,
    card_secs: u64,
}

impl<'a> Relaying<'a> {
    /// A local request's relay inputs; `None` on the forwarded socket, which never relays.
    fn of(
        front: &'a Front,
        stream: &'a UnixStream,
        request: &'a Request,
        payload: &'a [u8],
        binds: &'a Binds,
        card_secs: u64,
    ) -> Option<Self> {
        match front {
            Front::Local(caller) => Some(Self {
                stream,
                caller,
                request,
                payload,
                binds,
                card_secs,
            }),
            Front::Forwarded => None,
        }
    }
}

/// The relay's reply for a sign whose turn found no plugged key, or `FAILURE`.
fn relayed_or_failed(state: &Arc<State>, relaying: Option<&Relaying>) -> Vec<u8> {
    relaying
        .and_then(|r| relayed(state, r, Look::NoKey))
        .unwrap_or_else(|| vec![wire::FAILURE])
}

/// When in a sign request the relay is asked.
#[derive(Clone, Copy)]
enum Look {
    /// Before the turn, with no key touched.
    First,
    /// After the turn found no plugged key holding the credential, and released.
    NoKey,
}

/// The reply from another seat, when the relay takes this login; `None` leaves it to this seat.
/// No card, turn, pending place or key is taken here.
fn relayed(state: &Arc<State>, r: &Relaying, look: Look) -> Option<Vec<u8>> {
    let seats = state.deps.relay.as_deref()?;
    let asker_here = || !peer_gone(r.stream);
    let admit = || -> Option<relay::Place<'_>> {
        let place = Pending::take(&state.pending_local, state.limits.local_total);
        if place.is_none() {
            (state.deps.log)("refused: too many requests");
        }
        place.map(|p| Box::new(p) as relay::Place<'_>)
    };
    let ask = relay::Ask {
        caller: r.caller,
        binds: r.binds,
        payload: r.payload,
        host_bound: matches!(r.request, Request::Login(_, Dest::Verified(_))),
        card_secs: r.card_secs,
        log: state.deps.log,
        asker_here: &asker_here,
        admit: &admit,
    };
    match look {
        Look::First => relay::route(seats, &ask, state.deps.lock.locked()),
        Look::NoKey => relay::route_unsignable(seats, &ask),
    }
}

/// The socket, key and request a sign claims a turn for.
struct SeatClaim<'a> {
    stream: &'a UnixStream,
    front: &'a Front,
    key: &'a EnrolledKey,
    request: &'a Request,
    card_secs: u64,
    now: u64,
}

/// Why a sign was not held: no plugged key holds the credential (the turn is released and
/// nothing was shown), or any other refusal.
enum Refused {
    NoKey,
    Other,
}

/// What a sign holds until it ends: the device, the card deadline, the pending place and the turn.
type Held<'a> = (String, Instant, Pending<'a>, Box<dyn crate::Turn>);

/// Takes this socket's pending place and the seat's turn, and the device that holds `key`.
/// A refusal is logged. The pending place and the turn stay taken until the caller drops them.
fn hold_seat<'a>(state: &'a Arc<State>, claim: &SeatClaim<'_>) -> Result<Held<'a>, Refused> {
    let log = state.deps.log;
    // Each socket has its own cap; a local request then waits for its turn like any other.
    let (count, cap) = match claim.front {
        Front::Forwarded => (&state.pending, state.limits.total),
        Front::Local(_) => (&state.pending_local, state.limits.local_total),
    };
    let Some(pending) = Pending::take(count, cap) else {
        log("refused: too many requests");
        return Err(Refused::Other);
    };
    let secs_left = match claim.request {
        Request::Approval(c) => c
            .expires_unix
            .saturating_sub(claim.now)
            .min(claim.card_secs),
        Request::Login(..) => claim.card_secs,
    };
    let deadline = Instant::now() + Duration::from_secs(secs_left);
    let label = card::label(claim.request);
    let asker_here = || !peer_gone(claim.stream);
    let Some(turn) = state.deps.queue.take(&label, deadline, &asker_here) else {
        log(if asker_here() {
            "refused: no turn"
        } else {
            "refused: request withdrawn"
        });
        return Err(Refused::Other);
    };
    if !asker_here() {
        log("refused: request withdrawn");
        return Err(Refused::Other);
    }
    if refused_locked(state) {
        return Err(Refused::Other);
    }
    // In the turn, so nothing else on this seat is at the key while it is asked; dropping the
    // turn on a refusal releases it.
    let Some(dev) = state.keyops.find_device(claim.key) else {
        log("refused: no plugged security key holds this key");
        return Err(Refused::NoKey);
    };
    Ok((dev, deadline, pending, turn))
}

/// Whether the seat is locked, logged when it is.
fn refused_locked(state: &State) -> bool {
    let locked = state.deps.lock.locked();
    if locked {
        (state.deps.log)("refused: seat locked");
    }
    locked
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
