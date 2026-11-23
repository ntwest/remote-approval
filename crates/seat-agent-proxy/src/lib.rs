//! `seat-agent-proxy`: sits in front of the seat's dedicated `ssh-agent` on the socket SSH
//! forwards. It passes identity listings through, records each connection's verified
//! `session-bind`, and refuses every sign request except an `approval-msg` challenge. For a
//! challenge it checks the seat is unlocked, takes the seat's turn and shows a card. Once the plugin
//! reports the card on screen it passes the request to the dedicated agent: the touch is the
//! approval, and Escape or a lock refuses. One sign reaches the dedicated agent at a time, so a
//! late touch cannot sign a request that was given up on. A request that ends while its sign is
//! still at the key restarts the dedicated agent, which ends that sign: the key stops blinking and
//! the agent is free for the next request. Key listings are answered from the last good listing
//! while the agent is busy at the key, since `ssh-agent` answers nothing else then.

mod conn;
mod lock;
mod queue;

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use card_client::Shell;

pub use lock::{CommandLock, LockState};
pub use queue::{AuthTurn, SeatQueue, Turn};

/// Caps that keep a flood of requests from burying the real card or holding the seat.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests waiting or showing a card across all connections. One by default: a second
    /// request is refused at once, so a flood cannot hold the seat's turn queue.
    pub total: usize,
    /// Seconds a card waits for an answer.
    pub card_secs: u64,
    /// Seconds the dedicated agent may take to sign (wait for the touch), never past the card.
    pub sign_secs: u64,
    /// Forwarded connections served at once. Past this a new connection is closed at once, so
    /// anything on B that reaches the socket cannot start threads without limit.
    pub connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 1,
            card_secs: 20,
            sign_secs: 30,
            connections: 16,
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
    pub signing: Mutex<()>,
    /// The dedicated agent's last key listing, answered while it is busy at the key.
    pub identities: Mutex<Option<Vec<u8>>>,
    /// A cancelled request whose touch the key is still waiting out, and until about when.
    pub key_held: Mutex<Option<(String, std::time::Instant)>>,
}

/// Serves forwarded connections on `listener` until it fails, one thread per connection, at most
/// `limits.connections` at once.
pub fn serve(listener: &UnixListener, deps: Deps, limits: Limits) {
    let state = Arc::new(State {
        deps,
        limits,
        pending: AtomicUsize::new(0),
        signing: Mutex::new(()),
        identities: Mutex::new(None),
        key_held: Mutex::new(None),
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
        let count = Arc::clone(&live);
        std::thread::spawn(move || {
            conn::handle(&s, &stream);
            count.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
