//! Passes a login this seat cannot sign to another seat that is connected to it.
//!
//! A verified local caller's host-bound login, which this seat's allowed check passed, goes to
//! the seat the owner chose with `approval-seat` (for the caller's herdr pane, else for
//! everything). With no live choice a locked seat goes to every connected seat at once, and an
//! unlocked one signs here unless its turn finds no plugged key, when the turn is released and
//! the login goes to every connected seat. No key is touched outside the auth turn. The first
//! answer decides, and the other connections are shut, which closes their cards. This seat
//! shows no card and holds no auth turn while a login is relayed.
//!
//! A choice's clock restarts when an approval uses it. That note is written as root, and this
//! service runs as the user, so a relayed login does not write it: the choice still lasts
//! its idle time (8 hours, or what `--for` set).

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use host_lock::Lock;
use seat_choice::ChoiceStore;
use seat_locator::{Requester, Source, locate};
use socket_resolver::{Logind, SeatFile, Sessions, SshSession, resolve_from};

use crate::binds::Binds;
use crate::local::Caller;

/// How long past the card's own deadline a remote seat gets to answer.
const GRACE: Duration = Duration::from_secs(5);

/// How often a waiting relay checks whether its own ssh has gone.
const POLL: Duration = Duration::from_millis(100);

/// Where a relayed login can go: the owner's choice, and the seats connected to this host.
pub trait RelaySeats: Send + Sync {
    /// The seat the owner chose for `caller`, while the choice is live: `Ok(None)` for none. A
    /// pane's choice wins over the choice for everything. Nothing else picks a seat here.
    ///
    /// # Errors
    ///
    /// Why the caller could not be placed, when its process cannot be read or is no longer the
    /// one that connected. The login then fails; it is not signed here instead.
    fn chosen(&self, caller: &Caller) -> Result<Option<String>, String>;

    /// A new connection to `seat`'s forwarded agent socket, if it is connected.
    fn connect(&self, seat: &str) -> Option<UnixStream>;

    /// A new connection to every connected seat's forwarded agent socket, with its name.
    fn connect_all(&self) -> Vec<(String, UnixStream)>;
}

/// The real seats: the owner's choices, `/etc/remote-approval/seats` and the forwarded sockets
/// in `~/.ssh/agent/`, found as `approve-pam` finds them.
pub struct LiveSeats {
    pub choices: ChoiceStore,
    pub seats_file: PathBuf,
    pub home: PathBuf,
    pub proc_root: PathBuf,
    pub sessions: Arc<dyn Sessions + Send + Sync>,
    /// Unix time now, for a choice's expiry.
    pub now: fn() -> u64,
}

impl LiveSeats {
    /// Seats for user `uid`, read from the system: logind, `/proc` and the clock.
    #[must_use]
    pub fn new(
        choices: PathBuf,
        used: PathBuf,
        seats_file: PathBuf,
        home: PathBuf,
        uid: u32,
    ) -> Self {
        Self {
            choices: ChoiceStore {
                dir: choices,
                used,
                uid,
            },
            seats_file,
            home,
            proc_root: PathBuf::from("/proc"),
            sessions: Arc::new(Logind),
            now: unix_now,
        }
    }

    fn resolve(&self, seat: &str, sessions: &[SshSession], addrs: &SeatFile) -> Option<UnixStream> {
        resolve_from(
            seat,
            None,
            self.choices.uid,
            &self.home,
            &self.proc_root,
            sessions,
            addrs,
        )
        .map(|resolved| resolved.stream)
    }
}

impl RelaySeats for LiveSeats {
    fn chosen(&self, caller: &Caller) -> Result<Option<String>, String> {
        let pid = u32::try_from(caller.pid).map_err(|_| "the caller has no process id")?;
        // A pid may have been taken over since the caller connected; its pane is then not ours.
        if requester::start_time(&self.proc_root, pid) != Some(caller.start) {
            return Err(
                "the caller's process cannot be read, or is not the one that connected".to_owned(),
            );
        }
        let requester = Requester::read(&self.proc_root, pid);
        // No sessions are given and the host lock is never asked for: only a choice may answer,
        // and every other source the locator has is an error or ignored here.
        let located = locate(
            &requester,
            &self.choices,
            (self.now)(),
            &[],
            &SeatFile::read(&self.seats_file),
            &|| Lock::Unknown,
        )
        .ok();
        Ok(located.and_then(|l| match l.source {
            Source::Pane(_) | Source::All => l.seats.into_iter().next(),
            Source::SshSession { .. } | Source::Desktop => None,
        }))
    }

    fn connect(&self, seat: &str) -> Option<UnixStream> {
        let sessions = self.sessions.ssh_sessions(self.choices.uid);
        self.resolve(seat, &sessions, &SeatFile::read(&self.seats_file))
    }

    fn connect_all(&self) -> Vec<(String, UnixStream)> {
        let sessions = self.sessions.ssh_sessions(self.choices.uid);
        let seats = SeatFile::read(&self.seats_file);
        seats
            .names()
            .into_iter()
            .filter_map(|name| Some((name.to_owned(), self.resolve(name, &sessions, &seats)?)))
            .collect()
    }
}

/// One login the seat's own ssh asked this seat to sign.
pub(crate) struct Ask<'a> {
    pub caller: &'a Caller,
    /// The connection's binds, replayed to each seat before the request.
    pub binds: &'a Binds,
    /// The sign request's payload, as received.
    pub payload: &'a [u8],
    /// Whether it is a host-bound login whose binds this connection verified.
    pub host_bound: bool,
    /// The seconds a local card would wait; a remote card gets the same, plus [`GRACE`].
    pub card_secs: u64,
    pub log: fn(&str),
    /// False once the local ssh has gone, which withdraws the request at every seat.
    pub asker_here: &'a dyn Fn() -> bool,
    /// Takes one of the local socket's places for as long as the relay lasts, so relays are
    /// bounded like local signs; `None`, logged by the taker, when none is free.
    pub admit: &'a dyn Fn() -> Option<Place<'a>>,
}

/// A place held until dropped.
pub(crate) type Place<'a> = Box<dyn Send + 'a>;

/// The reply to `ask` when it goes to another seat; `None` when this seat handles it as usual.
///
/// This is the first look, before the seat's turn, and it never touches a key. A live choice
/// decides. With none, a locked seat goes to every connected seat; an unlocked one is left to
/// sign here, and [`route_unsignable`] runs if its turn finds no key. A relay holds a place from
/// `ask.admit`; with none free the reply is byte 5.
pub(crate) fn route(seats: &dyn RelaySeats, ask: &Ask, locked: bool) -> Option<Vec<u8>> {
    let log = ask.log;
    if !ask.caller.verified {
        log("not relayed: the caller is not a verified ssh");
        return None;
    }
    if !ask.host_bound {
        log("not relayed: a plain publickey login, which a remote seat refuses");
        return None;
    }
    let chosen = match seats.chosen(ask.caller) {
        Ok(chosen) => chosen,
        Err(why) => {
            log(&format!("refused: {why}"));
            return Some(vec![wire::FAILURE]);
        }
    };
    if let Some(name) = chosen {
        let Some(_place) = (ask.admit)() else {
            return Some(vec![wire::FAILURE]);
        };
        let Some(stream) = seats.connect(&name) else {
            log(&format!("{name} chosen but not connected"));
            return Some(vec![wire::FAILURE]);
        };
        return Some(relay(&[(name, stream)], ask));
    }
    if locked {
        return relay_all(seats, ask);
    }
    None
}

/// The second look, for an unlocked seat whose turn found no plugged key holding the credential,
/// once the turn is released and no card was shown. No choice was live at the first look, so
/// the login goes to every connected seat. `None` leaves the failure to this seat.
pub(crate) fn route_unsignable(seats: &dyn RelaySeats, ask: &Ask) -> Option<Vec<u8>> {
    // The first look logged why a login that cannot be relayed is not.
    if ask.caller.verified && ask.host_bound {
        relay_all(seats, ask)
    } else {
        None
    }
}

/// Relays to every connected seat; `None`, logged, when there is none.
fn relay_all(seats: &dyn RelaySeats, ask: &Ask) -> Option<Vec<u8>> {
    let Some(_place) = (ask.admit)() else {
        return Some(vec![wire::FAILURE]);
    };
    let all = seats.connect_all();
    if all.is_empty() {
        (ask.log)("no connected seat to relay to");
        return None;
    }
    Some(relay(&all, ask))
}

/// How a seat's side of the conversation ended: its reply to return, or why it dropped out.
type Answer = Result<Vec<u8>, &'static str>;

/// Asks every seat in `contenders`; the first signature or refusal is the reply, and anything
/// else is byte 5.
fn relay(contenders: &[(String, UnixStream)], ask: &Ask) -> Vec<u8> {
    let log = ask.log;
    let names: Vec<&str> = contenders.iter().map(|(name, _)| name.as_str()).collect();
    log(&format!("relayed to {}", names.join(", ")));
    let deadline = Instant::now() + Duration::from_secs(ask.card_secs) + GRACE;
    let mut request = vec![wire::SIGN_REQUEST];
    request.extend_from_slice(ask.payload);
    let (tx, rx) = mpsc::channel::<(usize, Answer)>();
    std::thread::scope(|scope| {
        for (i, (_, stream)) in contenders.iter().enumerate() {
            let tx = tx.clone();
            let stream = stream.try_clone();
            let (binds, request) = (&ask.binds.raw, &request);
            scope.spawn(move || {
                let answer = match stream {
                    Ok(s) => converse(&s, binds, request, deadline),
                    Err(_) => Err("connection failed"),
                };
                // The relay may be over; nobody is listening then.
                let _ = tx.send((i, answer));
            });
        }
        drop(tx);
        let reply = loop {
            if !(ask.asker_here)() {
                log("relay withdrawn: the ssh has gone");
                break None;
            }
            if Instant::now() >= deadline {
                log("no seat answered in time");
                break None;
            }
            match rx.recv_timeout(POLL) {
                Ok((i, Ok(reply))) => {
                    let outcome = if reply.first() == Some(&wire::SIGN_RESPONSE) {
                        "signed"
                    } else {
                        "refused by the owner"
                    };
                    log(&format!("relayed to {}: {outcome}", names[i]));
                    break Some(reply);
                }
                Ok((i, Err(why))) => log(&format!("relayed to {}: {why}", names[i])),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    log("no seat signed");
                    break None;
                }
            }
        };
        // Wakes every seat still asking: its thread returns and its card closes.
        for (_, stream) in contenders {
            let _ = stream.shutdown(Shutdown::Both);
        }
        reply.unwrap_or_else(|| vec![wire::FAILURE])
    })
}

/// One seat's side: the binds in order, then the sign request, then its answer. A signature
/// comes back whole and a refusal as byte 28; any other answer, or none, is why the seat
/// dropped out.
fn converse(stream: &UnixStream, binds: &[Vec<u8>], request: &[u8], deadline: Instant) -> Answer {
    wire::set_deadline(stream, deadline).map_err(|_| "no connection")?;
    for payload in binds {
        let mut message = vec![wire::EXTENSION];
        message.extend_from_slice(payload);
        wire::write_message(stream, &message).map_err(|_| "no connection")?;
        let reply = wire::read_message(stream, deadline).map_err(|_| "no answer to a bind")?;
        if reply.first() != Some(&wire::SUCCESS) {
            return Err("refused a bind");
        }
    }
    wire::write_message(stream, request).map_err(|_| "no connection")?;
    let reply = wire::read_message(stream, deadline).map_err(|_| "no answer")?;
    match reply.first() {
        Some(&wire::SIGN_RESPONSE) => Ok(reply),
        Some(&wire::REFUSED_BY_OWNER) => Ok(vec![wire::REFUSED_BY_OWNER]),
        _ => Err("did not sign"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
