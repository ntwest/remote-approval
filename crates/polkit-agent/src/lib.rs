//! A polkit authentication agent that never prompts. It exists so that `pkexec` in an
//! SSH-started session reaches PAM at all; PAM, and `approve-pam` first in it, decides.

mod agent;
mod helper;
mod lock;

pub use agent::{AUTH_DEADLINE, AgentError, helper_available, run_agent};
pub use helper::{HelperOutcome, authenticate, authenticate_on};
pub use lock::SessionLock;
