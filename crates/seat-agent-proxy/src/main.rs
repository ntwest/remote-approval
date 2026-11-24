//! `seat-agent-proxy`: listens on `$XDG_RUNTIME_DIR/remote-approval/seat.sock`, the socket SSH
//! forwards, and `local.sock`, the seat's own ssh's, and signs with the security keys
//! `~/.config/remote-approval/seat.toml` lists, through libfido2. Started by
//! the `remote-approval-proxy` user unit, which takes both sockets from systemd's socket units;
//! run any other way, it binds them itself. `SIGHUP` reloads the keys. It never sets
//! `SSH_ASKPASS` for anything.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use card_client::OmarchyShell;
use seat_agent_proxy::auth::Libfido2;
use seat_agent_proxy::keys::{EnrolledKey, reload_keys};
use seat_agent_proxy::pin::PinPeers;
use seat_agent_proxy::{
    AuthTurn, Deps, HyprlandLock, Limits, State, harden_process, serve_forwarded, serve_local,
};

fn main() -> ExitCode {
    // First, while this is the only thread: taking them changes the environment.
    let passed = seat_agent_proxy::activation::systemd_listeners();
    if let Err(e) = harden_process() {
        log(&format!("cannot make this process undumpable: {e}"));
        return ExitCode::FAILURE;
    }
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) else {
        log("no XDG_RUNTIME_DIR");
        return ExitCode::FAILURE;
    };
    // An absolute home, or the config and key paths would be relative to wherever this runs.
    let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute())
    else {
        log("no HOME, or HOME is not an absolute path");
        return ExitCode::FAILURE;
    };
    let keys = Arc::new(RwLock::new(Vec::new()));
    let hosts = Arc::default();
    let config = home.join(layout::SEAT_CONFIG);
    // Watched before the first load, so a SIGHUP sent meanwhile is not lost or fatal.
    let watched = reload_on_sighup(
        Arc::clone(&keys),
        Arc::clone(&hosts),
        config.clone(),
        home.clone(),
    );
    if let Err(e) = watched {
        log(&format!("cannot watch for SIGHUP: {e}"));
        return ExitCode::FAILURE;
    }
    reload(&keys, &hosts, &config, &home);
    let dir = runtime.join(layout::RUNTIME_SUBDIR);
    let lock = HyprlandLock::new(&runtime, rustix::process::getuid().as_raw());
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let Some((forwarded, local)) = listeners(passed, &dir) else {
        return ExitCode::FAILURE;
    };
    let deps = Deps {
        auth: Arc::new(Libfido2::default()),
        keys,
        hosts,
        runtime_dir: runtime,
        known_hosts: home.join(".ssh/known_hosts"),
        shell: Arc::new(OmarchyShell),
        queue: Arc::new(AuthTurn {
            tool: home.join(".local/bin/auth-turn"),
        }),
        lock: Arc::new(lock),
        log,
        notify: Arc::new(notify),
        clear_notice: Arc::new(clear_notice),
        pin_peers: PinPeers {
            card_pin: home
                .join(layout::USER_LIB_SUBDIR)
                .join(layout::CARD_PIN_BIN),
            shell: PathBuf::from(layout::DESKTOP_SHELL),
        },
        ssh_exe: PathBuf::from("/usr/bin/ssh"),
    };
    let state = State::new(deps, Limits::default());
    let local_state = Arc::clone(&state);
    std::thread::spawn(move || serve_local(&local, &local_state));
    serve_forwarded(&forwarded, &state);
    ExitCode::FAILURE
}

/// The forwarded socket and the local one: those systemd `passed`, by name, or else bound here.
/// `None` once a failure is logged.
fn listeners(
    passed: std::io::Result<Option<HashMap<String, UnixListener>>>,
    dir: &Path,
) -> Option<(UnixListener, UnixListener)> {
    match passed {
        Ok(None) => listen(dir),
        Ok(Some(mut passed)) => {
            let pair = passed
                .remove(layout::SEAT_FD_NAME)
                .zip(passed.remove(layout::LOCAL_FD_NAME));
            let names = [layout::SEAT_FD_NAME, layout::LOCAL_FD_NAME].join(" and ");
            log(&if pair.is_some() {
                format!("listening on the {names} sockets systemd passed")
            } else {
                format!("systemd did not pass both the {names} sockets")
            });
            pair
        }
        Err(e) => {
            log(&format!("cannot take the sockets systemd passed: {e}"));
            None
        }
    }
}

/// The forwarded socket and the local one, each mode 0600 in `dir`; `None` once a failure to
/// bind either is logged. A socket another service still answers on is left alone, and this
/// run ends.
fn listen(dir: &Path) -> Option<(UnixListener, UnixListener)> {
    let bind = |name: &str| {
        let socket = dir.join(name);
        match seat_agent_proxy::activation::bind_own(&socket) {
            Ok(l) => {
                log(&format!("listening on {}", socket.display()));
                Some(l)
            }
            Err(e) => {
                log(&format!("cannot listen on {}: {e}", socket.display()));
                None
            }
        }
    };
    Some((bind(layout::SEAT_SOCKET)?, bind(layout::LOCAL_SOCKET)?))
}

/// The `[[host]]` aliases `seat.toml` lists, each to its host.
type HostNames = RwLock<HashMap<String, String>>;

/// Loads the keys and host aliases `config` lists into `keys` and `hosts`. On an error those
/// loaded before stay, and the error is logged; at start that means no keys until a good
/// reload.
fn reload(keys: &RwLock<Vec<EnrolledKey>>, hosts: &HostNames, config: &Path, home: &Path) {
    match reload_keys(keys, hosts, config, home) {
        Ok(n) => log(&format!("loaded {n} keys from {}", config.display())),
        Err(e) => log(&format!("kept the keys loaded before: {e}")),
    }
}

/// Reloads the keys and host aliases on every `SIGHUP`, on a thread of its own.
fn reload_on_sighup(
    keys: Arc<RwLock<Vec<EnrolledKey>>>,
    hosts: Arc<HostNames>,
    config: PathBuf,
    home: PathBuf,
) -> std::io::Result<()> {
    let mut signals = signal_hook::iterator::Signals::new([signal_hook::consts::SIGHUP])?;
    std::thread::spawn(move || {
        for _ in signals.forever() {
            reload(&keys, &hosts, &config, &home);
        }
    });
    Ok(())
}

/// The id of the "still waiting" notification on screen, if any.
static NOTICE: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

/// A desktop notification that goes away by itself once the key's wait is over, replacing the
/// previous one.
fn notify(title: &str, body: &str) {
    let (title, body) = (title.to_owned(), body.to_owned());
    std::thread::spawn(move || {
        let mut cmd = std::process::Command::new("notify-send");
        cmd.args([
            "--app-name=Remote approval",
            "--expire-time=30000",
            "--print-id",
        ]);
        if let Some(id) = NOTICE.lock().ok().and_then(|n| *n) {
            cmd.arg(format!("--replace-id={id}"));
        }
        let out = cmd
            .args(["--", &title, &body])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output();
        let id = out.ok().and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        });
        if let Ok(mut n) = NOTICE.lock() {
            *n = id;
        }
    });
}

/// Closes the "still waiting" notification if it is up.
fn clear_notice() {
    let Some(id) = NOTICE.lock().ok().and_then(|mut n| n.take()) else {
        return;
    };
    std::thread::spawn(move || {
        let _ = std::process::Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest=org.freedesktop.Notifications",
                "--object-path=/org/freedesktop/Notifications",
                "--method=org.freedesktop.Notifications.CloseNotification",
                &id.to_string(),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    });
}

/// One line to the system log, identifier `remote-approval-seat`.
fn log(line: &str) {
    journal::send(journal::Facility::User, "remote-approval-seat", line);
}
