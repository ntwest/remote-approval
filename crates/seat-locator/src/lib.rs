//! Which seat should approve a request, in the spec's order ("Choosing the seat"): 1 your choice
//! for the requester's herdr pane, 2 your choice for everything, 3 the SSH session the requester
//! runs in, but never inside a herdr pane, whose environment may come from whichever seat first
//! started herdr. A request from this host's own desktop (no SSH session, no herdr pane) stays
//! with this host's own prompt while the host is unlocked, since you are probably at it (step 0);
//! while it is locked it goes to the connected seat (step 5). Nothing found means `approve-pam`
//! steps aside.

mod proc;

use std::net::IpAddr;

use host_lock::Lock;
use seat_choice::{ChoiceStore, Scope};
use socket_resolver::{SeatAddresses, SshSession};

pub use proc::Requester;

/// Where the seat came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Your choice for this pane.
    Pane(Scope),
    /// Your choice for everything.
    All,
    /// The SSH session the requester runs in, by its logind leader.
    SshSession { leader_pid: u32 },
    /// The one seat connected over SSH, for a desktop request while this host is locked.
    Desktop,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pane(_) => "this pane's choice",
            Self::All => "your choice for everything",
            Self::SshSession { .. } => "this SSH session",
            Self::Desktop => "a desktop request while this host is locked",
        })
    }
}

/// A seat and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub seat: String,
    pub source: Source,
}

impl Located {
    /// The choice this seat came from, whose clock an approval restarts.
    #[must_use]
    pub fn choice_scope(&self) -> Option<Scope> {
        match &self.source {
            Source::Pane(scope) => Some(scope.clone()),
            Source::All => Some(Scope::All),
            Source::SshSession { .. } | Source::Desktop => None,
        }
    }

    /// The SSH session whose socket should be used, when the seat came from one.
    #[must_use]
    pub fn leader(&self) -> Option<u32> {
        match self.source {
            Source::SshSession { leader_pid } => Some(leader_pid),
            _ => None,
        }
    }
}

/// Why no seat was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoSeat {
    NotChosen,
    /// A desktop request while this host is unlocked, or its lock state is unknown.
    HostUnlocked(Lock),
    /// A desktop request while locked, with these seats connected. Racing them is slice 7.
    SeveralSeats(Vec<String>),
}

impl std::fmt::Display for NoSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotChosen => f.write_str("no seat chosen"),
            Self::HostUnlocked(lock) => {
                f.write_str("desktop request while this host is unlocked")?;
                if *lock == Lock::Unknown {
                    f.write_str("; lock state unknown")?;
                }
                Ok(())
            }
            Self::SeveralSeats(names) => write!(
                f,
                "desktop request with several seats connected ({}); racing them is not built yet",
                names.join(", ")
            ),
        }
    }
}

/// The seat for requester `r`, whose choices are in `store`. `host_lock` is asked only for a desktop request.
///
/// # Errors
///
/// [`NoSeat`] says why there is none.
pub fn locate(
    r: &Requester,
    store: &ChoiceStore,
    now: u64,
    sessions: &[SshSession],
    seats: &dyn SeatAddresses,
    host_lock: &dyn Fn() -> Lock,
) -> Result<Located, NoSeat> {
    let uid = store.uid;
    let chosen = |scope: &Scope| store.live(scope, now);
    if let Some(pane) = &r.pane
        && let Some(seat) = chosen(pane)
    {
        return Ok(Located {
            seat,
            source: Source::Pane(pane.clone()),
        });
    }
    if let Some(seat) = chosen(&Scope::All) {
        return Ok(Located {
            seat,
            source: Source::All,
        });
    }
    if r.in_herdr {
        return Err(NoSeat::NotChosen);
    }
    let seat_of = |s: &SshSession| {
        s.remote_host
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| seats.seat_for(ip))
    };
    let own = r.ancestors.iter().find_map(|pid| {
        sessions
            .iter()
            .find(|s| s.leader_pid == *pid && s.uid == uid)
    });
    if let Some(session) = own {
        return seat_of(session)
            .map(|seat| Located {
                seat,
                source: Source::SshSession {
                    leader_pid: session.leader_pid,
                },
            })
            .ok_or(NoSeat::NotChosen);
    }
    // A desktop request.
    let lock = host_lock();
    if lock != Lock::Locked {
        return Err(NoSeat::HostUnlocked(lock));
    }
    let mut connected: Vec<String> = sessions
        .iter()
        .filter(|s| s.uid == uid)
        .filter_map(seat_of)
        .collect();
    connected.sort();
    connected.dedup();
    match connected.as_slice() {
        [] => Err(NoSeat::NotChosen),
        [seat] => Ok(Located {
            seat: seat.clone(),
            source: Source::Desktop,
        }),
        _ => Err(NoSeat::SeveralSeats(connected)),
    }
}
