//! The `org.freedesktop.PolicyKit1.AuthenticationAgent` object and its registration.

use std::collections::HashMap;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zbus::{Connection, OwnedObjectPath, OwnedVariant, Proxy, Variant};

use crate::helper::{HelperOutcome, authenticate_on};

const HELPER_SOCKET: &str = "/run/polkit/agent-helper.socket";
const OBJECT_PATH: &str = "/org/omarchy/RemoteApproval/SessionAgent";
/// Longest one authentication may run before this agent gives up on it.
pub const AUTH_DEADLINE: Duration = Duration::from_secs(30);
/// How often the agent checks its login session is still open.
const SESSION_POLL: Duration = Duration::from_secs(5);

/// Why the agent stopped.
#[derive(Debug)]
pub enum AgentError {
    Bus(zbus::Error),
}

impl From<zbus::Error> for AgentError {
    fn from(e: zbus::Error) -> Self {
        Self::Bus(e)
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self::Bus(e) = self;
        write!(f, "D-Bus: {e}")
    }
}

impl std::error::Error for AgentError {}

type Identity = (String, HashMap<String, OwnedVariant>);

/// The errors polkitd understands from an agent: `Cancelled` means dismissed.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.PolicyKit1.Error")]
enum PolkitError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    Cancelled(String),
}

struct Agent {
    user: String,
    uid: u32,
    /// Open helper connections by cookie, so a cancel can close one.
    live: Arc<Mutex<HashMap<String, UnixStream>>>,
    /// Cookies cancelled while their authentication ran.
    cancelled: Arc<Mutex<std::collections::HashSet<String>>>,
    log: fn(&str),
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.AuthenticationAgent")]
impl Agent {
    async fn begin_authentication(
        &self,
        action_id: String,
        message: String,
        icon_name: String,
        details: HashMap<String, String>,
        cookie: String,
        identities: Vec<Identity>,
    ) -> Result<(), PolkitError> {
        let log = self.log;
        if !identities.iter().any(|(kind, fields)| {
            kind == "unix-user"
                && fields
                    .get("uid")
                    .and_then(|v| u32::try_from(v).ok())
                    .is_some_and(|u| u == self.uid)
        }) {
            log(&format!("begin {action_id}: not for this user"));
            return Err(failed("not for this user"));
        }
        log(&format!(
            "begin {action_id}: {message:?} (icon {icon_name:?}, {} details)",
            details.len()
        ));
        let stream = UnixStream::connect(HELPER_SOCKET).map_err(|e| failed(&e.to_string()))?;
        let keep = stream.try_clone().map_err(|e| failed(&e.to_string()))?;
        if let Ok(mut live) = self.live.lock() {
            live.insert(cookie.clone(), keep);
        }
        let user = self.user.clone();
        let c = cookie.clone();
        let outcome = blocking::unblock(move || {
            authenticate_on(stream, &user, &c, Instant::now() + AUTH_DEADLINE)
        })
        .await;
        if let Ok(mut live) = self.live.lock() {
            live.remove(&cookie);
        }
        if self.cancelled.lock().is_ok_and(|mut c| c.remove(&cookie)) {
            log(&format!("{action_id}: cancelled"));
            return Err(PolkitError::Cancelled("cancelled".to_owned()));
        }
        match outcome {
            Ok(HelperOutcome::Success) => {
                log(&format!("{action_id}: success"));
                Ok(())
            }
            Ok(HelperOutcome::Failure) => {
                log(&format!("{action_id}: failure"));
                Err(failed("authentication failed"))
            }
            Err(e) => {
                log(&format!("{action_id}: {e}"));
                Err(failed(&e.to_string()))
            }
        }
    }

    fn cancel_authentication(&self, cookie: &str) {
        (self.log)("cancel");
        if let Some(s) = self.live.lock().ok().and_then(|mut l| l.remove(cookie)) {
            if let Ok(mut c) = self.cancelled.lock() {
                c.insert(cookie.to_owned());
            }
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

fn failed(why: &str) -> PolkitError {
    PolkitError::Failed(why.to_owned())
}

/// Registers this process as the polkit agent for login session `session_id` and serves
/// until that session closes. `log` receives one line per event.
///
/// # Errors
///
/// Returns a D-Bus error from connecting, serving or registering.
pub fn run_agent(session_id: &str, user: &str, uid: u32, log: fn(&str)) -> Result<(), AgentError> {
    zbus::block_on(run_agent_async(session_id, user, uid, log))
}

async fn run_agent_async(
    session_id: &str,
    user: &str,
    uid: u32,
    log: fn(&str),
) -> Result<(), AgentError> {
    let agent = Agent {
        user: user.to_owned(),
        uid,
        live: Arc::default(),
        cancelled: Arc::default(),
        log,
    };
    let conn = zbus::connection::Builder::system()
        .serve_at(OBJECT_PATH, agent)
        .build()
        .await?;
    let authority = Proxy::new(
        &conn,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await?;
    let subject = (
        "unix-session",
        HashMap::from([("session-id", Variant::from(session_id))]),
    );
    let options: HashMap<&str, Variant<'_>> = HashMap::new();
    let locale = std::env::var("LANG").unwrap_or_else(|_| "C".to_owned());
    if let Err(e) = authority
        .call_method(
            "RegisterAuthenticationAgentWithOptions",
            &(&subject, locale.as_str(), OBJECT_PATH, &options),
        )
        .await
    {
        // polkitd allows one agent per session; another one already serves this session.
        if e.to_string().contains("already exists") {
            log(&format!("session {session_id} already has an agent"));
            return Ok(());
        }
        return Err(e.into());
    }
    log(&format!("registered for session {session_id}"));

    let manager = Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    loop {
        blocking::unblock(|| std::thread::sleep(SESSION_POLL)).await;
        if !session_open(&conn, &manager, session_id).await {
            break;
        }
    }
    let _ = authority
        .call_method("UnregisterAuthenticationAgent", &(&subject, OBJECT_PATH))
        .await;
    log(&format!("session {session_id} closed"));
    Ok(())
}

async fn session_open(conn: &Connection, manager: &Proxy<'_>, session_id: &str) -> bool {
    let Ok(path) = manager
        .call::<_, _, OwnedObjectPath>("GetSession", &(session_id,))
        .await
    else {
        return false;
    };
    let Ok(session) = Proxy::new(
        conn,
        "org.freedesktop.login1",
        path,
        "org.freedesktop.login1.Session",
    )
    .await
    else {
        return false;
    };
    session
        .get_property::<String>("State")
        .await
        .is_ok_and(|s| s != "closing")
}

/// Whether `/run/polkit/agent-helper.socket` exists; without it this agent cannot work.
#[must_use]
pub fn helper_available() -> bool {
    Path::new(HELPER_SOCKET).exists()
}
