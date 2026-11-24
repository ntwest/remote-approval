//! The real [`Sessions`] and [`SeatAddresses`]: logind over D-Bus, and the seats file.

use std::net::IpAddr;

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::OwnedObjectPath;

use seat_choice::SeatFile;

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

impl SeatAddresses for SeatFile {
    fn addresses(&self, seat: &str) -> Vec<IpAddr> {
        SeatFile::addresses(self, seat)
    }

    fn seat_for(&self, ip: IpAddr) -> Option<String> {
        SeatFile::seat_for(self, ip)
    }
}
