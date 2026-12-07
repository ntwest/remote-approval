//! The session-binds one forwarded connection has sent, kept by the rules OpenSSH's agent uses
//! (`ssh-agent.c` `process_ext_session_bind`): binds arrive outermost hop first, nothing may bind
//! after a login's (non-forwarding) bind, a repeat of a held bind takes no place, the same
//! session with another key or flag is refused, and at most [`MAX`] are kept (OpenSSH keeps 16).

use classify::{Bound, parse_session_bind};

/// Binds kept per connection.
pub const MAX: usize = 8;

/// What a connection has bound.
#[derive(Debug, Default)]
pub struct Binds {
    pub list: Vec<Bound>,
    /// Why a session-bind was refused, if one was: logins on this connection are then refused,
    /// as a hop may be missing from `list`.
    pub failed: Option<&'static str>,
    /// The extension payload of each bind kept, as received, in order: what a relay replays to
    /// another seat so its agent sees the same hops.
    pub raw: Vec<Vec<u8>>,
}

impl Binds {
    /// Takes one `session-bind@openssh.com` extension payload; `true` to answer success.
    pub fn offer(&mut self, payload: &[u8], log: fn(&str)) -> bool {
        let held = self.list.len();
        let accepted = self.take(payload, log);
        // A repeat of a held bind takes no place, so it is not replayed either.
        if accepted && self.list.len() > held {
            self.raw.push(payload.to_vec());
        }
        accepted
    }

    fn take(&mut self, payload: &[u8], log: fn(&str)) -> bool {
        let b = match parse_session_bind(payload) {
            Ok(b) => b,
            Err(why) => {
                log(&format!("session-bind refused: {why}"));
                self.failed.get_or_insert(why);
                return false;
            }
        };
        if self.list.last().is_some_and(|l| !l.forwarding) {
            log("session-bind refused: after a login's bind");
            return false;
        }
        if let Some(held) = self.list.iter().find(|h| h.session_id == b.session_id) {
            return *held == b;
        }
        if self.list.len() >= MAX {
            log("session-bind refused: too many");
            return false;
        }
        self.list.push(b);
        true
    }

    /// The seat's own `ssh`'s bind to the first hop: the first bind, when it is a forwarding
    /// bind and no bind failed (a failed one may have been the seat's own).
    #[must_use]
    pub fn first_hop(&self) -> Option<&Bound> {
        self.list
            .first()
            .filter(|b| b.forwarding && self.failed.is_none())
    }

    /// Whether at least one further hop was bound beyond the first hop.
    #[must_use]
    pub fn has_further_hops(&self) -> bool {
        self.list.len() > 1
    }
}

#[cfg(test)]
mod tests {
    use classify::testkit::session_bind_with;
    use ed25519_dalek::SigningKey;

    use super::Binds;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn quiet(_: &str) {}

    #[test]
    fn raw_keeps_each_kept_bind_in_order() {
        let (hop, dest) = (
            session_bind_with(&key(3), b"a", b"a", true),
            session_bind_with(&key(2), b"b", b"b", false),
        );
        let mut binds = Binds::default();
        assert!(binds.offer(&hop, quiet));
        assert!(binds.offer(&dest, quiet));
        assert_eq!(binds.raw, [hop, dest]);
    }

    #[test]
    fn raw_skips_a_repeat_and_a_refused_bind() {
        let hop = session_bind_with(&key(3), b"a", b"a", true);
        let dest = session_bind_with(&key(2), b"b", b"b", false);
        let mut binds = Binds::default();
        assert!(binds.offer(&hop, quiet));
        // A repeat of a held bind is answered success and takes no place.
        assert!(binds.offer(&hop, quiet));
        // Signed over something other than its session id.
        assert!(!binds.offer(&session_bind_with(&key(4), b"c", b"x", true), quiet));
        assert!(binds.offer(&dest, quiet));
        // Nothing may bind after a login's bind.
        assert!(!binds.offer(&session_bind_with(&key(5), b"d", b"d", true), quiet));
        assert_eq!(binds.raw, [hop, dest]);
    }
}
