//! Sort what a forwarded connection asks the seat to sign. Only an `approval-msg` challenge is
//! ever shown or signed; SSH logins are a later slice; everything else is refused.

mod session_bind;

use approval_msg::Challenge;
use card_client::{Row, RowKind};

pub use session_bind::{Bound, parse_session_bind};

/// What a sign request is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Approval(Box<Challenge>),
    /// Never signed; the reason is for the log.
    Refuse(&'static str),
}

/// Classifies the data of a sign request.
#[must_use]
pub fn classify(data: &[u8]) -> Kind {
    if let Ok(c) = approval_msg::decode(data) {
        return Kind::Approval(Box::new(c));
    }
    if data.starts_with(b"SSHSIG") {
        return Kind::Refuse("file or git signature");
    }
    if looks_like_userauth(data) {
        return Kind::Refuse("SSH login; not supported yet");
    }
    Kind::Refuse("not an approval challenge")
}

/// SSH user-authentication data starts with the session id as an SSH string, then byte 50.
fn looks_like_userauth(data: &[u8]) -> bool {
    let Some((len, rest)) = data.split_first_chunk::<4>() else {
        return false;
    };
    let Ok(len) = usize::try_from(u32::from_be_bytes(*len)) else {
        return false;
    };
    (16..=64).contains(&len) && rest.get(len) == Some(&50)
}

/// The host rows of a card: a trusted host row when the connection's verified session-bind
/// host key is the host the challenge names, a warning otherwise.
#[must_use]
pub fn host_rows(challenge: &Challenge, bound: Option<&Bound>) -> Vec<Row> {
    let asked = &challenge.host_key_fingerprint;
    let row = match bound {
        Some(b) => {
            let seen = b.host_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            if &seen == asked {
                Row {
                    label: "Host".to_owned(),
                    value: format!("{seen} (this connection's destination)"),
                    kind: RowKind::Trusted,
                }
            } else {
                Row {
                    label: "Host".to_owned(),
                    value: format!("Asked for {asked}, but this connection goes to {seen}"),
                    kind: RowKind::Warning,
                }
            }
        }
        None => Row {
            label: "Host".to_owned(),
            value: format!("{asked}: destination not verified"),
            kind: RowKind::Warning,
        },
    };
    vec![row]
}
