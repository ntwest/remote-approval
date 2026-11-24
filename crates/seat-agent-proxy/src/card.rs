//! What the owner sees: the card for a request, and the "still waiting" notification.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use approval_msg::Challenge;
use card_client::{Card, CardState, Row, RowKind};
use classify::{Bound, HostKind, KnownHosts, Login, Target, host_name};

use crate::KEY_TOUCH_SECS;

/// What a forwarded connection asks the seat to sign, once classified and checked.
pub(crate) enum Request {
    Approval(Box<Challenge>),
    Login(Box<Login>, Target),
}

/// The label for the seat's turn queue.
pub(crate) fn label(r: &Request) -> String {
    match r {
        Request::Approval(c) => format!(
            "Approve {}@{}: {}",
            c.user, c.host_key_fingerprint, c.program
        ),
        Request::Login(l, t) => format!("Log in as {} to {}", l.user, fingerprint(&t.destination)),
    }
}

/// The card for `r`, open until `deadline`. `bound` is the seat's own bind to the first hop.
/// Every card opens asking for the touch. It says the key is busy only once the key has
/// refused this request's sign, so it never calls a touch harmless while that sign may be
/// waiting at the key.
pub(crate) fn build(
    r: &Request,
    bound: Option<&Bound>,
    known: &KnownHosts,
    via: &str,
    deadline: Instant,
) -> Card {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Rounded up, so the plugin's own deadline never comes before the proxy's.
    let deadline_unix = now + deadline.saturating_duration_since(Instant::now()).as_secs() + 1;
    match r {
        Request::Approval(c) => Card {
            title: format!("Approve root on {}", host_name(c, bound, known).name),
            subtitle: format!("as {} (uid {})", c.user, c.uid),
            command: c.argv.join(" "),
            state: CardState::Touch,
            rows: rows(c, bound, known, via),
            deadline_unix,
            held_by: None,
            pin: None,
        },
        Request::Login(l, t) => login_card(l, t, known, via, deadline_unix),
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

/// The card for an onward login: "Log in to <destination> as <user>, asked from <first hop>".
fn login_card(l: &Login, t: &Target, known: &KnownHosts, via: &str, deadline_unix: u64) -> Card {
    let row = |label: &str, value: String, kind| Row {
        label: label.to_owned(),
        value,
        kind,
    };
    let (dest, named) = host_label(&t.destination, known);
    let dest_kind = if named {
        RowKind::Trusted
    } else {
        RowKind::Warning
    };
    let hops: Vec<String> = t.hops.iter().map(|h| host_label(h, known).0).collect();
    // Without a forwarding bind nobody said where the login came from; the seat's own ssh
    // always binds its hop, so this is never claimed as local.
    let first = hops
        .first()
        .cloned()
        .unwrap_or_else(|| "an unknown first hop".to_owned());
    let key = ssh_key::PublicKey::from_bytes(&l.key_blob)
        .map_or_else(|_| l.algorithm.clone(), |k| fingerprint(&k));
    let mut rows = vec![
        row(
            "Destination",
            if named {
                dest.clone()
            } else {
                format!("unverified host key {dest}")
            },
            dest_kind,
        ),
        row("Destination key", fingerprint(&t.destination), dest_kind),
        row("User", l.user.clone(), RowKind::Reported),
        row("Key", key, RowKind::Reported),
    ];
    if hops.is_empty() {
        rows.push(row("Hops", "none verified".to_owned(), RowKind::Warning));
    } else {
        rows.push(row("Hops", hops.join(" → "), RowKind::Observed));
    }
    rows.push(row("Via", via.to_owned(), RowKind::Observed));
    // A forwarded login runs its session from the hop: a root login hands the hop root.
    if l.user == "root" {
        rows.push(row(
            "Session",
            format!("{first} will control this root session"),
            RowKind::Warning,
        ));
    }
    Card {
        title: format!("Log in to {dest} as {}", l.user),
        subtitle: format!("asked from {first}"),
        command: format!("ssh {}@{dest}", l.user),
        state: CardState::Touch,
        rows,
        deadline_unix,
        held_by: None,
        pin: None,
    }
}

fn rows(c: &Challenge, bound: Option<&Bound>, known: &KnownHosts, via: &str) -> Vec<Row> {
    let row = |label: &str, value: String, kind| Row {
        label: label.to_owned(),
        value,
        kind,
    };
    let host = host_name(c, bound, known);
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
    rows.push(row("Command", c.argv.join(" "), RowKind::Trusted));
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

/// The "still waiting" notification's body. The command comes from B, so it is cleaned the way
/// the card plugin cleans text (control characters and bidirectional marks escaped, 512
/// characters) and escaped for the notification daemon's markup.
#[must_use]
pub fn still_waiting_body(command: &str) -> String {
    let mut shown = String::new();
    for c in card_client::clean_text(command).chars() {
        match c {
            '&' => shown.push_str("&amp;"),
            '<' => shown.push_str("&lt;"),
            '>' => shown.push_str("&gt;"),
            _ => shown.push(c),
        }
    }
    format!(
        "Touch to release it (the cancelled request '{shown}' will not run), or wait ~{KEY_TOUCH_SECS} s"
    )
}
