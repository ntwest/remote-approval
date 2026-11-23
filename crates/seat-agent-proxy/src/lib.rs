//! `seat-agent-proxy`: sits in front of the seat's dedicated `ssh-agent` on the socket SSH
//! forwards. It passes identity listings through, records each connection's verified
//! `session-bind`, and refuses every sign request except an `approval-msg` challenge. For a
//! challenge it checks the seat is unlocked, takes the seat's turn, shows a card and passes the
//! request to the dedicated agent only after the owner approves. One sign reaches the dedicated
//! agent at a time, and the proxy always waits for its reply, so a late touch cannot sign a
//! request that was given up on.

mod conn;
mod lock;
mod queue;

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use card_client::Shell;

pub use lock::{LockState, OmarchyLock};
pub use queue::{AuthTurn, SeatQueue, Turn};

/// Caps that keep a flood of requests from burying the real card or holding the seat.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests waiting or showing a card across all connections.
    pub total: usize,
    /// Seconds a card waits for an answer.
    pub card_secs: u64,
    /// Seconds the dedicated agent may take to sign after approval (the touch).
    pub sign_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 4,
            card_secs: 20,
            sign_secs: 30,
        }
    }
}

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
}

/// Shared between connections.
pub(crate) struct State {
    pub deps: Deps,
    pub limits: Limits,
    pub pending: AtomicUsize,
    pub signing: Mutex<()>,
}

/// Serves forwarded connections on `listener` until it fails, one thread per connection.
pub fn serve(listener: &UnixListener, deps: Deps, limits: Limits) {
    let state = Arc::new(State {
        deps,
        limits,
        pending: AtomicUsize::new(0),
        signing: Mutex::new(()),
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let s = Arc::clone(&state);
        std::thread::spawn(move || conn::handle(&s, &stream));
    }
}
