//! What the owner sees: the card for a request, and the "still waiting" notification.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use approval_msg::Challenge;
use card_client::{Card, CardState, Row, RowKind};
use classify::{Bound, KnownHosts, host_rows};

use crate::KEY_TOUCH_SECS;

/// The card for `c`, open until `deadline`. Every card opens asking for the touch. It says the
/// key is busy only once the key has refused this request's sign, so it never calls a touch
/// harmless while that sign may be waiting at the key.
pub(crate) fn build(
    c: &Challenge,
    bound: Option<&Bound>,
    known: &KnownHosts,
    via: &str,
    deadline: Instant,
) -> Card {
    let host = host_rows(c, bound, known)
        .into_iter()
        .next()
        .map_or_else(String::new, |r| r.value);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Card {
        title: format!("Approve root on {host}"),
        subtitle: format!("as {} (uid {})", c.user, c.uid),
        command: c.argv.join(" "),
        state: CardState::Touch,
        rows: rows(c, bound, known, via),
        // Rounded up, so the plugin's own deadline never comes before the proxy's.
        deadline_unix: now + deadline.saturating_duration_since(Instant::now()).as_secs() + 1,
        held_by: None,
    }
}

fn rows(c: &Challenge, bound: Option<&Bound>, known: &KnownHosts, via: &str) -> Vec<Row> {
    let row = |label: &str, value: String, kind| Row {
        label: label.to_owned(),
        value,
        kind,
    };
    let mut rows = host_rows(c, bound, known);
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
    use std::fmt::Write;
    let mut shown = String::new();
    for c in command.chars().take(512) {
        let code = u32::from(c);
        match c {
            '&' => shown.push_str("&amp;"),
            '<' => shown.push_str("&lt;"),
            '>' => shown.push_str("&gt;"),
            _ if code < 0x20 || code == 0x7f => {
                let _ = write!(shown, "\\x{code:02x}");
            }
            '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{061c}' => {
                let _ = write!(shown, "\\u{code:x}");
            }
            _ => shown.push(c),
        }
    }
    format!(
        "Touch to release it (the cancelled request '{shown}' will not run), or wait ~{KEY_TOUCH_SECS} s"
    )
}
