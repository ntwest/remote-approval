//! `seat-agent-proxy`: sits in front of the seat's dedicated `ssh-agent` on the socket SSH
//! forwards. It passes identity listings through, records each connection's verified
//! `session-bind`s, and refuses every sign request except an `approval-msg` challenge or an onward
//! login tied to a verified host. For those it checks the seat is unlocked, takes the seat's turn
//! and shows a card. Once the plugin reports the card on screen it passes the request to the
//! dedicated agent: the touch is the approval, and Escape or a lock refuses. One sign reaches the
//! dedicated agent at a time, so a late touch cannot sign a request that was given up on. A
//! request that ends while its sign is still at the key leaves that sign to the key: its answer
//! is thrown away, and when it comes (the release touch, or the key's own timeout) the "still
//! waiting" notice closes. Key listings are answered from the last good listing while the agent
//! is busy at the key, since `ssh-agent` answers nothing else then.

pub mod auth;
mod binds;
mod card;
mod conn;
pub mod keyops;
pub mod keys;
mod lock;
mod queue;
mod signer;
pub mod sksig;
#[cfg(feature = "testkit")]
pub mod testkit;

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use card_client::Shell;

pub use lock::{HyprlandLock, LockState};
pub use queue::{AuthTurn, SeatQueue, Turn};

/// A security key's own wait for a touch, in seconds: nothing on the computer can end it sooner.
pub const KEY_TOUCH_SECS: u64 = 30;

/// How long a key may still be waiting for a touch nobody listens for any more, with margin.
pub const KEY_WAIT: std::time::Duration = std::time::Duration::from_secs(KEY_TOUCH_SECS + 5);

/// Caps that keep a flood of requests from burying the real card or holding the seat.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests waiting or showing a card across all connections. One by default: a second
    /// request is refused at once, so a flood cannot hold the seat's turn queue.
    pub total: usize,
    /// Seconds a card waits for an answer.
    pub card_secs: u64,
    /// Seconds a sign is tried for while its card is up; the card ends first.
    pub sign_secs: u64,
    /// Forwarded connections served at once. Past this a new connection is closed at once, so
    /// anything on B that reaches the socket cannot start threads without limit.
    pub connections: usize,
    /// Seconds a new connection may take to send its first message.
    pub hello_secs: u64,
    /// Seconds from a sign's start (or `sign_secs`, if longer) after which a sign that has not
    /// come back gets the agent restarted as stuck. Longer than the key's own wait, so a sign
    /// whose request ended is heard when the key lets go; longer than a card, so a live card's
    /// sign is never restarted under it.
    pub held_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 1,
            card_secs: 20,
            sign_secs: 30,
            connections: 16,
            hello_secs: 30,
            held_secs: KEY_WAIT.as_secs(),
        }
    }
}

/// Shows a desktop notification: title, body.
pub type Notify = dyn Fn(&str, &str) + Send + Sync;

/// Everything the proxy talks to.
#[derive(Clone)]
pub struct Deps {
    pub signer: PathBuf,
    pub runtime_dir: PathBuf,
    /// The seat user's `~/.ssh/known_hosts`, read for each card to name hosts.
    pub known_hosts: PathBuf,
    pub shell: Arc<dyn Shell + Send + Sync>,
    pub queue: Arc<dyn SeatQueue>,
    pub lock: Arc<dyn LockState>,
    pub log: fn(&str),
    /// Restarts the dedicated agent, which ends a sign still waiting at the key.
    pub reset_signer: Arc<dyn Fn() + Send + Sync>,
    /// Shows a desktop notification: title, body.
    pub notify: Arc<Notify>,
    /// Closes that notification, if it is still up.
    pub clear_notice: Arc<dyn Fn() + Send + Sync>,
}

/// Shared between connections.
pub(crate) struct State {
    pub deps: Deps,
    pub limits: Limits,
    pub pending: AtomicUsize,
    pub signer: signer::Signer,
}

/// One served connection; frees its place when the thread ends, even by a panic.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves forwarded connections on `listener` until it fails, one thread per connection, at most
/// `limits.connections` at once.
pub fn serve(listener: &UnixListener, deps: Deps, limits: Limits) {
    let state = Arc::new(State {
        deps,
        limits,
        pending: AtomicUsize::new(0),
        signer: signer::Signer::default(),
    });
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= state.limits.connections {
            live.fetch_sub(1, Ordering::SeqCst);
            (state.deps.log)("refused: too many connections");
            continue;
        }
        let s = Arc::clone(&state);
        let slot = Slot(Arc::clone(&live));
        std::thread::spawn(move || {
            let _slot = slot;
            conn::handle(&s, &stream);
        });
    }
}

pub use card::still_waiting_body;
