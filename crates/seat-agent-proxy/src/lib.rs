//! `seat-agent-proxy`: the seat's key service. It signs with the security keys itself, through
//! libfido2, using the key handles `seat.toml` lists. It lists those keys, records each
//! connection's verified `session-bind`s, and refuses every sign request except an
//! `approval-msg` challenge or an onward login tied to a verified host.
//!
//! It has two front doors. The socket SSH forwards serves remote requests, as above. The local
//! socket serves the seat's own ssh (see [`serve_local`]): it lists only login keys, refuses
//! approvals, and takes a plain `publickey` login's destination from its caller's command line,
//! through the seat config's `[[host]]` aliases. A caller that is not the configured ssh, or an
//! ssh told to load a key provider, run a proxy command or read a config file that is not plain, or started
//! with a loader variable, is shown as unverified, and its requests for a PIN key are refused.
//!
//! A host-bound login from a verified local caller may go to another seat instead (see
//! [`RelaySeats`]): the one the owner chose, or, when this seat cannot sign it, every connected
//! seat. On the forwarded socket, an approval challenge or verified host-bound login whose local
//! `ssh` has a live seat choice goes to that chosen seat instead (along with its key listing).
//! The first answer is the reply, and this seat shows no card for it.
//!
//! A sign request goes, in order: the request's own checks; the allowed check, where the key
//! must be listed for this purpose and, for a login, for this user and destination; the seat's
//! turn and an unlocked seat; the probe, which needs a plugged key holding the credential and
//! runs in the turn so nothing else on the seat is at the key meanwhile; the card; and, once the
//! plugin reports the card on screen, the sign at the key. For a key that needs its PIN, the
//! card first asks for it on a socket of its own (see [`pin`]), and the PIN goes from there to
//! the key and nowhere else; a wrong one is asked for again on a new socket while tries are
//! left. The touch is the approval. A request
//! refused before the card shows none, and a refusal in the turn releases it. Escape, a lock, a
//! withdrawn request or the deadline cancels the sign at the key. One sign runs per device at a
//! time. A key that keeps waiting after the cancel is held: its answer is thrown away, and
//! when it comes (the release touch, or the key's own timeout) the "still waiting" notice
//! closes.

pub mod activation;
pub mod auth;
mod binds;
mod card;
mod conn;
pub mod keyops;
pub mod keys;
mod local;
mod lock;
pub mod pin;
mod queue;
mod relay;
pub mod sksig;
#[cfg(feature = "testkit")]
pub mod testkit;

use std::collections::HashMap;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use card_client::Shell;

use crate::auth::Authenticator;
use crate::conn::Front;
use crate::keyops::KeyOps;
use crate::keys::EnrolledKey;

pub use local::Caller;
pub use lock::{HyprlandLock, LockState};
pub use queue::{AuthTurn, SeatQueue, Turn};
pub use relay::{LiveSeats, RelaySeats};

/// A security key's own wait for a touch, in seconds: nothing on the computer can end it sooner.
pub use machine_config::KEY_TOUCH_SECS;

/// How long a key may still be waiting for a touch nobody listens for any more, with margin.
pub const KEY_WAIT: std::time::Duration = std::time::Duration::from_secs(KEY_TOUCH_SECS + 5);

/// Caps that keep a flood of requests from burying the real card or holding the seat.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests waiting or showing a card across the forwarded socket's connections. One by
    /// default: a second request is refused at once, so a flood from B cannot hold the seat's
    /// turn queue.
    pub total: usize,
    /// The same for the local socket, whose callers are the seat's own ssh: its logins queue
    /// for their turn, so several at once (a reconnect) are not refused. Counted apart from
    /// [`Limits::total`].
    pub local_total: usize,
    /// Seconds a card for a touch key waits for an answer. Shorter than [`KEY_WAIT`], so the
    /// card closes before the key's own wait for a touch is over.
    pub card_secs: u64,
    /// Seconds a card for a PIN key waits: the PIN, any retries, then the touch. Never past an
    /// approval challenge's own expiry.
    pub pin_card_secs: u64,
    /// Connections served at once, on each socket. Past this a new connection is closed at
    /// once, so anything on B that reaches the socket cannot start threads without limit.
    pub connections: usize,
    /// Seconds a new connection may take to send its first message.
    pub hello_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let waits = machine_config::CardWaits::default();
        Self {
            total: 1,
            local_total: 8,
            card_secs: u64::from(waits.touch_secs),
            pin_card_secs: u64::from(waits.pin_secs),
            connections: 16,
            hello_secs: 30,
        }
    }
}

/// Shows a desktop notification: title, body.
pub type Notify = dyn Fn(&str, &str) + Send + Sync;

/// Everything the proxy talks to.
#[derive(Clone)]
pub struct Deps {
    /// The security keys.
    pub auth: Arc<dyn Authenticator>,
    /// The keys `seat.toml` lists, replaced on a reload.
    pub keys: Arc<RwLock<Vec<EnrolledKey>>>,
    /// `seat.toml`'s `[[host]]` aliases, each to the host name `logins` use; replaced on a
    /// reload. A local plain `publickey` login's reported alias is matched as its host.
    pub hosts: Arc<RwLock<HashMap<String, String>>>,
    pub runtime_dir: PathBuf,
    /// The seat user's `~/.ssh/known_hosts`, read for each request to name hosts: a login's
    /// destination name is matched against the seat config's `logins`.
    pub known_hosts: PathBuf,
    pub shell: Arc<dyn Shell + Send + Sync>,
    pub queue: Arc<dyn SeatQueue>,
    pub lock: Arc<dyn LockState>,
    pub log: fn(&str),
    /// Shows a desktop notification: title, body.
    pub notify: Arc<Notify>,
    /// Closes that notification, if it is still up.
    pub clear_notice: Arc<dyn Fn() + Send + Sync>,
    /// What may send a PIN: the card helper, run by the desktop shell.
    pub pin_peers: pin::PinPeers,
    /// The seat's ssh: a local caller running anything else is unverified.
    pub ssh_exe: PathBuf,
    /// Where a login this seat cannot sign may go instead; `None` relays nothing.
    pub relay: Option<Arc<dyn RelaySeats>>,
}

/// Shared between connections on both sockets, so the caps and the one sign per device hold
/// across them.
pub struct State {
    pub(crate) deps: Deps,
    pub(crate) limits: Limits,
    // Also guards publication of the keys and host aliases during configuration reload.
    card_waits: RwLock<(u64, u64)>,
    /// Requests pending from the forwarded socket.
    pub(crate) pending: AtomicUsize,
    /// Relayed identity listings currently in flight on the forwarded socket, guarding cycles.
    pub(crate) relay_identities: AtomicUsize,
    /// Requests pending from the local socket.
    pub(crate) pending_local: AtomicUsize,
    pub(crate) keyops: KeyOps,
}

impl State {
    /// Reload the configured keys, aliases and card waits.
    ///
    /// # Errors
    /// On invalid configuration or unreadable key files, retain the prior settings.
    pub fn reload_config(
        &self,
        config: &std::path::Path,
        home: &std::path::Path,
    ) -> Result<usize, String> {
        let mut card_waits = self
            .card_waits
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (count, waits) = keys::reload_keys(&self.deps.keys, &self.deps.hosts, config, home)?;
        *card_waits = (u64::from(waits.touch_secs), u64::from(waits.pin_secs));
        Ok(count)
    }

    #[must_use]
    pub fn new(deps: Deps, limits: Limits) -> Arc<State> {
        let keyops = KeyOps::new(
            Arc::clone(&deps.auth),
            deps.log,
            Arc::clone(&deps.clear_notice),
        );
        Arc::new(State {
            deps,
            limits,
            card_waits: RwLock::new((limits.card_secs, limits.pin_card_secs)),
            pending: AtomicUsize::new(0),
            relay_identities: AtomicUsize::new(0),
            pending_local: AtomicUsize::new(0),
            keyops,
        })
    }
}

/// One served connection; frees its place when the thread ends, even by a panic.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves forwarded connections on `listener` with a state of their own; see
/// [`serve_forwarded`].
pub fn serve(listener: &UnixListener, deps: Deps, limits: Limits) {
    serve_forwarded(listener, &State::new(deps, limits));
}

/// Serves forwarded connections on `listener` until it fails, one thread per connection, at most
/// `limits.connections` at once; each connection's local peer is identified as it starts.
pub fn serve_forwarded(listener: &UnixListener, state: &Arc<State>) {
    accept(listener, state, |s, stream| {
        Front::Forwarded(local::caller(stream, &s.deps.ssh_exe))
    });
}

/// Serves the seat's own ssh on `listener` until it fails, as [`serve_forwarded`] does; each
/// connection's caller is identified as it starts.
pub fn serve_local(listener: &UnixListener, state: &Arc<State>) {
    accept(listener, state, |s, stream| {
        Front::Local(local::caller(stream, &s.deps.ssh_exe))
    });
}

/// One thread per connection on `listener`, at most `limits.connections` at once, each on the
/// front `front` names.
fn accept(listener: &UnixListener, state: &Arc<State>, front: fn(&State, &UnixStream) -> Front) {
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= state.limits.connections {
            live.fetch_sub(1, Ordering::SeqCst);
            (state.deps.log)("refused: too many connections");
            continue;
        }
        let s = Arc::clone(state);
        let slot = Slot(Arc::clone(&live));
        std::thread::spawn(move || {
            let _slot = slot;
            conn::handle(&s, &stream, &front(&s, &stream));
        });
    }
}

pub use card::still_waiting_body;

/// Makes this process undumpable and gives it no core file, so a PIN in its memory cannot be
/// read by another process of the same user through ptrace or `/proc/<pid>/mem`, or end up in a
/// core dump. `main` calls it first.
///
/// # Errors
///
/// The kernel's refusal of either setting.
pub fn harden_process() -> std::io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    Ok(())
}
