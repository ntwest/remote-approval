//! One line per step to the system log, identifier `remote-approval`, facility `authpriv`.

/// Sends `line`; see [`journal::send`].
pub fn send(line: &str) {
    journal::send(journal::Facility::AuthPriv, "remote-approval", line);
}
