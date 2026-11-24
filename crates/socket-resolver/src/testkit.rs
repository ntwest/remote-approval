//! Fake SSH sessions for tests here and in the crates that resolve seats.

use crate::{Sessions, SshSession};

/// These sessions, as logind would list them for a uid.
pub struct FakeSessions(pub Vec<SshSession>);

impl Sessions for FakeSessions {
    fn ssh_sessions(&self, uid: u32) -> Vec<SshSession> {
        self.0.iter().filter(|s| s.uid == uid).cloned().collect()
    }
}
