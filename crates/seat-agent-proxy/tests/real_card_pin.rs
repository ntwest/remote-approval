//! The real `card-pin` binary against the PIN channel. It hardens itself first, so the kernel
//! hides its `/proc/<pid>/exe`; the channel must still take it for the card helper. No security
//! key is touched.
//!
//! The helper connects, then asks the service manager which process is the key service. Here
//! that manager is a socket this test listens on and never answers, so the helper stays alive
//! and connected while the channel checks it, then is killed: the test asks only whether the
//! channel accepted it. A helper that is accepted is waited on for its command; one that is
//! refused is logged at once.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use card_client::{Card, CardState};
use seat_agent_proxy::pin::{PinChannel, PinPeers};

/// How long the channel serves, which is many times its polling interval.
const SERVE: Duration = Duration::from_millis(1500);

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn log(line: &str) {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(line.to_owned());
}

fn refusals() -> Vec<String> {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|l| l.contains("refused a connection"))
        .cloned()
        .collect()
}

/// The `card-pin` built beside this test, built now if it is not there yet.
fn card_pin() -> PathBuf {
    let exe = std::env::current_exe().expect("exe");
    // target/<profile>/deps/<this test> -> target/<profile>/card-pin
    let bin = exe
        .parent()
        .and_then(Path::parent)
        .expect("target dir")
        .join("card-pin");
    if !bin.exists() {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let built = Command::new(cargo)
            .args(["build", "-p", "card-pin"])
            .status()
            .is_ok_and(|s| s.success());
        assert!(built, "cargo build -p card-pin");
    }
    assert!(bin.exists(), "no {}", bin.display());
    bin
}

#[test]
fn real_hardened_card_pin_is_accepted() {
    let bin = card_pin();
    // The helper is this process's child, so this process plays the desktop shell.
    let peers = PinPeers {
        shell: std::env::current_exe().expect("exe"),
    };
    let card = Card {
        title: "Approve root on h".to_owned(),
        subtitle: String::new(),
        command: "/usr/bin/true".to_owned(),
        state: CardState::Pin { tries: Some(8) },
        rows: vec![],
        deadline_unix: 0,
        held_by: None,
        pin: None,
        key_name: None,
        look: None,
        root_login: false,
    };
    let tmp = tempfile::tempdir().expect("tmp");
    // A service manager that never answers: `systemctl --user` waits on it for its reply.
    let manager_dir = tmp.path().join("systemd");
    std::fs::create_dir(&manager_dir).expect("manager dir");
    let _manager = UnixListener::bind(manager_dir.join("private")).expect("manager socket");
    let channel =
        PinChannel::open(tmp.path(), "real-card-pin-0001", &card, &peers, log).expect("opens");
    let mut helper = Command::new(&bin)
        .arg("fetch")
        .arg(channel.path())
        .env_clear()
        .env("XDG_RUNTIME_DIR", tmp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("runs card-pin");
    let pin = channel.take(Instant::now() + SERVE, &|| true);
    let alive = helper.try_wait().expect("status").is_none();
    helper.kill().expect("kills card-pin");
    helper.wait().expect("reaps card-pin");
    assert!(pin.is_none(), "no PIN was sent");
    assert!(alive, "the helper was connected and waiting throughout");
    assert_eq!(refusals(), Vec::<String>::new(), "the helper is accepted");
}
