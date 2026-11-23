//! The real [`Sessions`] and [`SeatAddresses`]: logind over D-Bus, and the seats file.

use std::net::IpAddr;

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::OwnedObjectPath;

use crate::{SeatAddresses, Sessions, SshSession};

/// logind's records of SSH sessions. Any D-Bus error means no sessions.
pub struct Logind;

type SessionRow = (String, u32, String, String, OwnedObjectPath);

impl Sessions for Logind {
    fn ssh_sessions(&self, uid: u32) -> Vec<SshSession> {
        list(uid).unwrap_or_default()
    }
}

fn list(uid: u32) -> zbus::Result<Vec<SshSession>> {
    let conn = Connection::system()?;
    let manager = Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )?;
    let rows: Vec<SessionRow> = manager.call("ListSessions", &())?;
    let mut out = Vec::new();
    for (_, session_uid, _, _, path) in rows {
        if session_uid != uid {
            continue;
        }
        let s = Proxy::new(
            &conn,
            "org.freedesktop.login1",
            path,
            "org.freedesktop.login1.Session",
        )?;
        let service: String = s.get_property("Service")?;
        if service != "sshd" {
            continue;
        }
        out.push(SshSession {
            leader_pid: s.get_property("Leader")?,
            remote_host: s.get_property("RemoteHost")?,
            uid,
        });
    }
    Ok(out)
}

/// Seat names from a root-owned file: one seat per line, `<name> <address> [<address>...]`,
/// `#` comments and blank lines skipped. polkit's helper has no network, so names cannot be
/// looked up through DNS there.
pub struct SeatFile {
    seats: Vec<(String, Vec<IpAddr>)>,
}

impl SeatFile {
    /// Parses the file's text. Lines with an unparsable address are skipped whole.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let seats = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| {
                let mut parts = l.split_whitespace();
                let name = parts.next()?.to_owned();
                let addrs: Option<Vec<IpAddr>> = parts.map(|a| a.parse().ok()).collect();
                addrs.filter(|a| !a.is_empty()).map(|a| (name, a))
            })
            .collect();
        Self { seats }
    }
}

impl SeatAddresses for SeatFile {
    fn addresses(&self, seat: &str) -> Vec<IpAddr> {
        self.seats
            .iter()
            .find(|(n, _)| n == seat)
            .map_or_else(Vec::new, |(_, a)| a.clone())
    }

    fn seat_for(&self, ip: IpAddr) -> Option<String> {
        self.seats
            .iter()
            .find(|(_, addrs)| addrs.contains(&ip))
            .map(|(n, _)| n.clone())
    }
}
