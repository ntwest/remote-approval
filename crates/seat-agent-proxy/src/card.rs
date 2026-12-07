//! What the owner sees: the card for a request, and the "still waiting" notification.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use approval_msg::Challenge;
use card_client::{Card, CardState, Look, Row, RowKind};
use classify::{Bound, HostKind, KnownHosts, Login, Target, host_name};
use machine_config::SecurityKey;

use crate::KEY_TOUCH_SECS;
use crate::binds::Binds;
use crate::conn::Front;
use crate::local::Caller;

/// What a connection asks the seat to sign, once classified and checked.
pub(crate) enum Request {
    Approval(Box<Challenge>),
    Login(Box<Login>, Dest),
}

/// Where a login goes.
pub(crate) enum Dest {
    /// Tied to a host by the connection's verified binds.
    Verified(Target),
    /// Named only by the local caller's command line, for a plain `publickey` login: the host
    /// as typed, and the host the seat config's `[[host]]` alias names, or the same.
    Reported { typed: String, host: String },
}

/// The label for the seat's turn queue.
pub(crate) fn label(r: &Request) -> String {
    match r {
        Request::Approval(c) => format!(
            "Approve {}@{}: {}",
            c.user, c.host_key_fingerprint, c.program
        ),
        Request::Login(l, Dest::Verified(t)) => {
            format!("Log in as {} to {}", l.user, fingerprint(&t.destination))
        }
        Request::Login(l, Dest::Reported { host, .. }) => {
            format!("Log in as {} to {host}", l.user)
        }
    }
}

/// The card for `r`, asked on `front`, open until `deadline`. `bound` is the seat's own bind to
/// the first hop; `security_key` is the security key the signing credential lives on.
/// Every card opens asking for the touch. It says the key is busy only once the key has
/// refused this request's sign, so it never calls a touch harmless while that sign may be
/// waiting at the key.
pub(crate) fn build(
    r: &Request,
    binds: &Binds,
    known: &KnownHosts,
    via: &str,
    front: &Front,
    security_key: Option<&SecurityKey>,
    deadline: Instant,
) -> Card {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Rounded up, so the plugin's own deadline never comes before the proxy's.
    let deadline_unix = now + deadline.saturating_duration_since(Instant::now()).as_secs() + 1;
    let key_name = security_key.map(|k| k.name.clone());
    match r {
        Request::Approval(c) => Card {
            title: format!(
                "Approve root on {}",
                host_name(c, binds.first_hop(), binds.has_further_hops(), known).name
            ),
            subtitle: format!("as {} (uid {})", c.user, c.uid),
            command: approval_command(c),
            state: CardState::Touch,
            rows: rows(c, binds.first_hop(), binds.has_further_hops(), known, via),
            deadline_unix,
            held_by: None,
            pin: None,
            key_name,
            look: Some(Look::RemoteApproval),
            root_login: false,
        },
        Request::Login(l, dest) => {
            let caller = match front {
                Front::Forwarded(_) => None,
                Front::Local(c) => Some(c),
            };
            login_card(l, dest, known, via, caller, security_key, deadline_unix)
        }
    }
}

pub(crate) fn fingerprint(k: &ssh_key::PublicKey) -> String {
    k.fingerprint(ssh_key::HashAlg::Sha256).to_string()
}

/// A host's name from `known_hosts`, else its fingerprint.
fn host_label(k: &ssh_key::PublicKey, known: &KnownHosts) -> (String, bool) {
    let fp = fingerprint(k);
    match known.name(&fp) {
        Some(name) => (name, true),
        None => (fp, false),
    }
}

/// The card for a login: "Log in to <destination> as <user>", asked from the first hop, or on
/// the local socket (`local` says whether the caller is verified) by the seat's own ssh.
fn login_card(
    l: &Login,
    dest: &Dest,
    known: &KnownHosts,
    via: &str,
    caller: Option<&Caller>,
    security_key: Option<&SecurityKey>,
    deadline_unix: u64,
) -> Card {
    let local = caller.map(|c| c.verified);
    let row = |label: &str, value: String, kind| Row {
        label: label.to_owned(),
        value,
        kind,
    };
    let (name, mut rows, hops) = match dest {
        Dest::Verified(t) => {
            let (name, named) = host_label(&t.destination, known);
            let kind = if named {
                RowKind::Trusted
            } else {
                RowKind::Warning
            };
            let shown = if named {
                name.clone()
            } else {
                format!("unverified host key {name}")
            };
            let rows = vec![
                row("Destination", shown, kind),
                row("Destination key", fingerprint(&t.destination), kind),
            ];
            let hops: Vec<String> = t.hops.iter().map(|h| host_label(h, known).0).collect();
            (name, rows, hops)
        }
        Dest::Reported { typed, host } => {
            let shown = if typed == host {
                host.clone()
            } else {
                format!("{typed} → {host}")
            };
            let rows = vec![row("Destination", shown, RowKind::Reported)];
            (host.clone(), rows, Vec::new())
        }
    };
    // Without a forwarding bind nobody said where the login came from; the seat's own ssh
    // always binds its hop, so this is never claimed as local.
    let first = hops
        .first()
        .cloned()
        .unwrap_or_else(|| "an unknown first hop".to_owned());
    rows.push(row("User", l.user.clone(), RowKind::Reported));
    // The seat config's description of the security key, else the credential's fingerprint.
    if let Some(k) = security_key {
        rows.push(row("Security key", describe(k), RowKind::Trusted));
    } else {
        let key = ssh_key::PublicKey::from_bytes(&l.key_blob)
            .map_or_else(|_| l.algorithm.clone(), |k| fingerprint(&k));
        rows.push(row("Key", key, RowKind::Reported));
    }
    // The seat's own ssh going straight to its destination has no hops to name.
    let through_hops = local.is_none() || !hops.is_empty();
    if through_hops {
        let (value, kind) = if hops.is_empty() {
            ("none verified".to_owned(), RowKind::Warning)
        } else {
            (hops.join(" → "), RowKind::Observed)
        };
        rows.push(row("Hops", value, kind));
    }
    let subtitle = match local {
        None => {
            rows.push(row("Via", via.to_owned(), RowKind::Observed));
            format!("asked from {first}")
        }
        Some(true) => {
            rows.push(row("Caller", via.to_owned(), RowKind::Observed));
            "asked by this seat's ssh".to_owned()
        }
        Some(false) => {
            let value = format!("unverified caller: {via}");
            rows.push(row("Caller", value, RowKind::Warning));
            "asked by an unverified caller".to_owned()
        }
    };
    // A forwarded login runs its session from the hop: a root login hands the hop root.
    if through_hops && l.user == "root" {
        rows.push(row(
            "Session",
            format!("{first} will control this root session"),
            RowKind::Warning,
        ));
    }
    Card {
        title: format!("Log in to {name} as {}", l.user),
        subtitle,
        // A verified local caller's own command line, as reported; else the command this login implies.
        command: caller
            .filter(|c| c.verified)
            .and_then(|c| c.command.clone())
            .unwrap_or_else(|| format!("ssh {}@{name}", l.user)),
        state: CardState::Touch,
        rows,
        deadline_unix,
        held_by: None,
        pin: None,
        key_name: security_key.map(|k| k.name.clone()),
        look: Some(Look::SshLogin),
        root_login: l.user == "root",
    }
}

/// A security key in one line: its name, then whichever of maker and model, and serial, the
/// seat config gives, such as `ntw-nano-a · Yubico YubiKey 5 Nano (USB-A) · serial 12345678`.
fn describe(k: &SecurityKey) -> String {
    let make = [k.maker.as_deref(), k.model.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let serial = k.serial.map(|n| format!("serial {n}"));
    [
        Some(k.name.clone()),
        Some(make).filter(|m| !m.is_empty()),
        serial,
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" \u{b7} ")
}

/// The forwarded request's command line, from the far host: cleaned with the plugin's rules
/// (escapes, 512 characters, then one marker counting what is left of the original), so a hostile
/// or huge argv can neither hide text nor outgrow the card's fetched text. Nothing upstream cleans
/// it: the message only limits each argument to 4096 bytes. The plugin's own `clean` keeps a text
/// already cut like this whole, so the count stays the true one.
fn approval_command(c: &Challenge) -> String {
    card_client::clean_text(&c.argv.join(" "))
}

fn rows(
    c: &Challenge,
    bound: Option<&Bound>,
    further_hops: bool,
    known: &KnownHosts,
    via: &str,
) -> Vec<Row> {
    // Every value is the far host's text. The same cap as the command keeps one row, and the
    // JSON of all of them, inside the PIN card's 64 KiB fetch.
    let row = |label: &str, value: String, kind| Row {
        label: label.to_owned(),
        value: card_client::clean_text(&value),
        kind,
    };
    let host = host_name(c, bound, further_hops, known);
    let mut rows = vec![row(
        "Host",
        host.name,
        match host.kind {
            HostKind::Trusted => RowKind::Trusted,
            HostKind::Observed => RowKind::Observed,
            HostKind::Warning => RowKind::Warning,
        },
    )];
    // The fingerprint is only as good as the host row's check of it.
    let host_kind = rows.first().map_or(RowKind::Warning, |r| r.kind);
    rows.push(row("Host key", c.host_key_fingerprint.clone(), host_kind));
    rows.push(row(
        "User",
        format!("{} (uid {})", c.user, c.uid),
        RowKind::Trusted,
    ));
    rows.push(row("Action", c.action_id.clone(), RowKind::Trusted));
    rows.push(row("Program", c.program.clone(), RowKind::Trusted));
    rows.push(row("Command", approval_command(c), RowKind::Trusted));
    if !c.reported_chain.is_empty() {
        rows.push(row(
            "Asked by",
            c.reported_chain.join(" ← "),
            RowKind::Reported,
        ));
    }
    rows.push(row("Via", via.to_owned(), RowKind::Observed));
    rows
}

/// `command` as a notification body shows it. The command comes from B, so it is cleaned the
/// way the card plugin cleans text (control characters and bidirectional marks escaped, 512
/// characters) and escaped for the notification daemon's markup.
fn markup_safe(command: &str) -> String {
    let mut shown = String::new();
    for c in card_client::clean_text(command).chars() {
        match c {
            '&' => shown.push_str("&amp;"),
            '<' => shown.push_str("&lt;"),
            '>' => shown.push_str("&gt;"),
            _ => shown.push(c),
        }
    }
    shown
}

/// The "still waiting" notification's body, with the command cleaned by `markup_safe`.
#[must_use]
pub fn still_waiting_body(command: &str) -> String {
    let shown = markup_safe(command);
    format!(
        "Touch to release it (the cancelled request '{shown}' will not run), or wait ~{KEY_TOUCH_SECS} s"
    )
}

/// The "gave up" notification's body: the asker went away after its card was up, so a touch
/// now signs nothing. The command is cleaned by `markup_safe`.
pub(crate) fn withdrawn_body(command: &str) -> String {
    format!(
        "'{}' stopped waiting; a touch now does nothing",
        markup_safe(command)
    )
}

#[cfg(test)]
mod tests {
    use super::withdrawn_body;

    #[test]
    fn the_withdrawn_notice_cannot_be_rewritten_by_the_command() {
        let body = withdrawn_body("<b>x</b> & \u{1b}[2J");
        assert_eq!(
            body,
            "'&lt;b&gt;x&lt;/b&gt; &amp; \\x1b[2J' stopped waiting; a touch now does nothing"
        );
    }
}
