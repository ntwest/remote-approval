//! Which seat should approve a request, in the spec's order ("Choosing the seat"): 1 your choice
//! for the requester's herdr pane, 2 your choice for everything, 3 the SSH session the requester
//! runs in, but never inside a herdr pane, whose environment may come from whichever seat first
//! started herdr. Nothing found means `approve-pam` steps aside.

mod proc;

use std::net::IpAddr;
use std::path::Path;

use seat_choice::{Scope, live_seat, load, used_unix};
use socket_resolver::{SeatAddresses, SshSession};

pub use proc::{Requester, requester};

/// Where the seat came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Your choice for this pane.
    Pane(Scope),
    /// Your choice for everything.
    All,
    /// The SSH session the requester runs in, by its logind leader.
    SshSession { leader_pid: u32 },
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pane(_) => "this pane's choice",
            Self::All => "your choice for everything",
            Self::SshSession { .. } => "this SSH session",
        })
    }
}

/// A seat and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub seat: String,
    pub source: Source,
}

/// The seat for requester `r` of user `uid`, or `None`.
#[must_use]
pub fn locate(
    r: &Requester,
    choices: &Path,
    used: &Path,
    uid: u32,
    now: u64,
    sessions: &[SshSession],
    seats: &dyn SeatAddresses,
) -> Option<Located> {
    let chosen = |scope: &Scope| {
        let c = load(choices, uid, scope)?;
        live_seat(&c, used_unix(used, uid, scope), now).map(str::to_owned)
    };
    if let Some(pane) = &r.pane
        && let Some(seat) = chosen(pane)
    {
        return Some(Located {
            seat,
            source: Source::Pane(pane.clone()),
        });
    }
    if let Some(seat) = chosen(&Scope::All) {
        return Some(Located {
            seat,
            source: Source::All,
        });
    }
    if r.pane.is_some() {
        return None;
    }
    let session = r.ancestors.iter().find_map(|pid| {
        sessions
            .iter()
            .find(|s| s.leader_pid == *pid && s.uid == uid)
    })?;
    let ip: IpAddr = session.remote_host.parse().ok()?;
    Some(Located {
        seat: seats.seat_for(ip)?,
        source: Source::SshSession {
            leader_pid: session.leader_pid,
        },
    })
}
