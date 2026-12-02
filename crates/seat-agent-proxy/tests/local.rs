//! The local socket: the seat's own ssh. Every test runs on the fake authenticator; no security
//! key is touched.
//!
//! The caller is identified by its `/proc/<pid>` entries, so each test's "ssh" is this test
//! binary run again with an ssh-like command line, relaying its stdin and stdout to the socket.
//! libtest would refuse those arguments, so this binary runs its own tests (`harness = false`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use approval_msg::{Challenge, encode};
use card_client::Shell;
use classify::testkit::{host_blob, session_bind_with, userauth};
use machine_config::{Purposes, UserHost};
use seat_agent_proxy::keys::EnrolledKey;
use seat_agent_proxy::testkit::{FakeAuthenticator, enrolled};
use seat_agent_proxy::{Deps, Limits, LockState, SeatQueue, State, Turn, serve_local};
use trust::testkit::SoftSkKey;

/// Set in a child run as the "ssh": the socket to relay to.
const PEER_SOCKET: &str = "LOCAL_TEST_PEER_SOCKET";

const DEV: &str = "/dev/fake-key-0";
const SK: &str = "sk-ssh-ed25519@openssh.com";

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn log(line: &str) {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(line.to_owned());
}

/// How many log lines so far contain `what`.
fn log_count(what: &str) -> usize {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|l| l.contains(what))
        .count()
}

/// Reports every shown card on screen, records payloads.
#[derive(Default)]
struct FakeShell {
    seen: Mutex<Vec<serde_json::Value>>,
}

impl Shell for FakeShell {
    fn summon(&self, payload: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(payload).expect("json");
        if v["action"] == "show"
            && let Some(reply) = v["reply"].as_str()
            && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(reply)
        {
            let _ = f.write_all(b"SHOWN\n");
        }
        self.seen.lock().expect("seen").push(v);
        true
    }
}

struct Unlocked;
impl LockState for Unlocked {
    fn locked(&self) -> bool {
        false
    }
}

/// Gives requests their turns one at a time, in the order they ask, counting them.
#[derive(Default)]
struct CountingQueue {
    taken: AtomicUsize,
    gate: Arc<Gate>,
}

/// Whether a turn is out, and the wait for it to come back.
#[derive(Default)]
struct Gate {
    busy: Mutex<bool>,
    freed: Condvar,
}

struct SerialTurn(Arc<Gate>);
impl Turn for SerialTurn {}
impl Drop for SerialTurn {
    fn drop(&mut self) {
        *self.0.busy.lock().expect("busy") = false;
        self.0.freed.notify_one();
    }
}

impl SeatQueue for CountingQueue {
    fn take(&self, _: &str, deadline: Instant, _: &dyn Fn() -> bool) -> Option<Box<dyn Turn>> {
        let mut busy = self.gate.busy.lock().expect("busy");
        while *busy {
            let left = deadline.checked_duration_since(Instant::now())?;
            busy = self.gate.freed.wait_timeout(busy, left).expect("wait").0;
        }
        *busy = true;
        self.taken.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(SerialTurn(Arc::clone(&self.gate))))
    }
}

struct Rig {
    tmp: tempfile::TempDir,
    socket: PathBuf,
    shell: Arc<FakeShell>,
    queue: Arc<CountingQueue>,
    /// Touch only.
    touch: SoftSkKey,
    /// PIN and touch.
    pin: SoftSkKey,
    /// For approvals only.
    approval: SoftSkKey,
}

fn logins(list: &[&str]) -> Vec<UserHost> {
    list.iter()
        .map(|uh| {
            let (user, host) = uh.split_once('@').expect("user@host");
            UserHost {
                user: user.to_owned(),
                host: host.to_owned(),
            }
        })
        .collect()
}

fn login_key(k: &SoftSkKey, flags: u8) -> EnrolledKey {
    EnrolledKey {
        logins: logins(&["ntw@laptop", "root@laptop", "root@basement"]),
        ..enrolled(k, flags)
    }
}

/// A local socket whose ssh is `ssh_exe`, listing a touch key and a PIN key for logging in as
/// ntw or root to laptop and as root to basement, and an approval-only key. The seat config's
/// `[[host]]` alias `basement-root` is host `basement`.
fn rig(ssh_exe: &Path) -> Rig {
    rig_with(ssh_exe, Limits::default(), Duration::from_millis(50))
}

/// [`rig`] with the given `limits`, and a key that takes `touch_after` to sign.
fn rig_with(ssh_exe: &Path, limits: Limits, touch_after: Duration) -> Rig {
    let tmp = tempfile::tempdir().expect("tmp");
    let socket = tmp.path().join("local.sock");
    let (touch, pin, approval) = (
        SoftSkKey::generate(),
        SoftSkKey::generate(),
        SoftSkKey::generate(),
    );
    let auth = Arc::new(FakeAuthenticator::new());
    auth.plug(DEV, &[touch.clone(), pin.clone(), approval.clone()]);
    auth.set_touch_after(touch_after);
    let approval_only = EnrolledKey {
        purposes: Purposes {
            login: false,
            approval: true,
        },
        ..enrolled(&approval, 0x01)
    };
    let keys = vec![
        login_key(&touch, 0x01),
        login_key(&pin, 0x05),
        approval_only,
    ];
    let shell = Arc::new(FakeShell::default());
    let queue = Arc::new(CountingQueue::default());
    let deps = Deps {
        auth,
        keys: Arc::new(RwLock::new(keys)),
        hosts: Arc::new(RwLock::new(HashMap::from([(
            "basement-root".to_owned(),
            "basement".to_owned(),
        )]))),
        runtime_dir: tmp.path().to_owned(),
        known_hosts: tmp.path().join("known_hosts"),
        shell: shell.clone(),
        queue: queue.clone(),
        lock: Arc::new(Unlocked),
        log,
        notify: Arc::new(|_: &str, _: &str| {}),
        clear_notice: Arc::new(|| {}),
        pin_peers: seat_agent_proxy::pin::PinPeers {
            shell: PathBuf::from("/nonexistent/quickshell"),
        },
        ssh_exe: ssh_exe.to_owned(),
    };
    let listener = UnixListener::bind(&socket).expect("bind");
    let state = State::new(deps, limits);
    std::thread::spawn(move || serve_local(&listener, &state));
    Rig {
        tmp,
        socket,
        shell,
        queue,
        touch,
        pin,
        approval,
    }
}

/// This test binary: the "ssh" a verified caller runs.
fn this_exe() -> PathBuf {
    std::env::current_exe().expect("exe")
}

/// A caller: this binary run with `args`, connected to the rig's socket. Talk to it on `conn`.
struct Peer {
    conn: UnixStream,
    child: Child,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn peer(r: &Rig, args: &[&str]) -> Peer {
    peer_with(r, args, &[])
}

/// A caller run with `args` and, besides a clean environment, `env`. cargo sets loader
/// variables such as `LD_LIBRARY_PATH` for tests; a clean caller has none.
fn peer_with(r: &Rig, args: &[&str], env: &[(&str, &str)]) -> Peer {
    let (conn, theirs) = UnixStream::pair().expect("pair");
    let out = OwnedFd::from(theirs.try_clone().expect("clone"));
    let mut cmd = Command::new(this_exe());
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"LD_") {
            cmd.env_remove(name);
        }
    }
    let child = cmd
        // As the seat's ssh is run: by the name `ssh`.
        .arg0("ssh")
        .args(args)
        .envs(env.iter().copied())
        .env(PEER_SOCKET, &r.socket)
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::from(out))
        // The loader warns there about the missing libraries the tests name.
        .stderr(if env.is_empty() {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .expect("spawn peer");
    Peer { conn, child }
}

/// The child side: relays stdin to the socket and the socket to stdout until either ends.
fn relay(socket: &std::ffi::OsStr) {
    let up = UnixStream::connect(socket).expect("connect");
    let mut down = up.try_clone().expect("clone");
    std::thread::spawn(move || {
        let mut out = std::io::stdout();
        let mut buf = [0u8; 4096];
        while let Ok(n) = down.read(&mut buf) {
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            if out.write_all(chunk).and_then(|()| out.flush()).is_err() {
                break;
            }
        }
        std::process::exit(0);
    });
    let _ = std::io::copy(&mut std::io::stdin(), &mut &up);
    std::process::exit(0);
}

fn send(p: &Peer, body: &[u8]) -> Vec<u8> {
    let (t, rest) = body.split_first().expect("type");
    wire::exchange(&p.conn, *t, rest, Instant::now() + Duration::from_secs(10)).expect("reply")
}

fn sign_request(key: &SoftSkKey, data: &[u8]) -> Vec<u8> {
    let mut body = vec![wire::SIGN_REQUEST];
    wire::put_string(&mut body, &key.public().to_bytes().expect("blob")).expect("put");
    wire::put_string(&mut body, data).expect("put");
    body.extend_from_slice(&0u32.to_be_bytes());
    body
}

fn blob(k: &SoftSkKey) -> Vec<u8> {
    k.public().to_bytes().expect("blob")
}

/// A plain `publickey` login as `user` with `key`.
fn plain_login(key: &SoftSkKey, user: &str) -> Vec<u8> {
    sign_request(key, &userauth(b"sid", user, SK, &blob(key), None))
}

fn host(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

fn name_host(r: &Rig, name: &str, k: &ed25519_dalek::SigningKey) {
    let key = ssh_key::PublicKey::from_bytes(&host_blob(k)).expect("key");
    let line = format!("{name} {}\n", key.to_openssh().expect("openssh"));
    std::fs::write(r.tmp.path().join("known_hosts"), line).expect("known_hosts");
}

fn cards(r: &Rig) -> Vec<serde_json::Value> {
    r.shell
        .seen
        .lock()
        .expect("seen")
        .iter()
        .filter(|v| v["action"] == "show")
        .cloned()
        .collect()
}

fn first_card(r: &Rig) -> serde_json::Value {
    cards(r).into_iter().next().expect("a card")
}

/// The card's row labelled `label`.
fn row<'a>(card: &'a serde_json::Value, label: &str) -> &'a serde_json::Value {
    card["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == label)
        .unwrap_or_else(|| panic!("no {label} row: {card}"))
}

fn verified_ssh_caller() {
    let r = rig(&this_exe());
    let p = peer(&r, &["laptop"]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(card["subtitle"], "asked by this seat's ssh", "{card}");
    let caller = row(&card, "Caller");
    assert_eq!(caller["kind"], "observed", "{card}");
    assert!(
        !caller["value"]
            .as_str()
            .expect("text")
            .contains("unverified"),
        "{card}"
    );
}

fn local_login_card_shows_the_callers_ssh_command_line() {
    let r = rig(&this_exe());
    let p = peer(
        &r,
        &[
            "-o",
            "BatchMode=yes",
            "laptop",
            "echo",
            "PRESS-ESCAPE-DO-NOT-TOUCH",
        ],
    );
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(
        card["command"], "ssh -o BatchMode=yes laptop echo PRESS-ESCAPE-DO-NOT-TOUCH",
        "{card}"
    );
}

fn caller_command_line_with_control_chars_is_escaped() {
    let r = rig(&this_exe());
    let p = peer(&r, &["laptop", "echo", "a\nb", "\u{1b}[0m"]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(
        card["command"], "ssh laptop echo a\\x0ab \\x1b[0m",
        "{card}"
    );
    assert_eq!(card["look"], "ssh-login", "{card}");
    assert!(card.get("rootLogin").is_none(), "{card}");
}

fn huge_caller_argv_is_capped_and_the_pin_fetch_still_fits() {
    let r = rig(&this_exe());
    let big = "x".repeat(100_000);
    let p = peer(&r, &["laptop", "echo", &big]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    let command = card["command"].as_str().expect("command");
    assert!(command.ends_with("more characters"), "{command}");
    assert!(command.len() < 1024, "{}", command.len());
    // The PIN card's text is this card's text, fetched through card-pin's 64 KiB limit.
    assert!(
        card.to_string().len() < 8 * 1024,
        "{}",
        card.to_string().len()
    );
}

fn unverified_caller_command_line_is_not_shown() {
    let r = rig(Path::new("/nonexistent/ssh"));
    let p = peer(&r, &["laptop", "echo", "PRESS-ESCAPE-DO-NOT-TOUCH"]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(card["command"], "ssh ntw@laptop", "{card}");
}

fn two_local_logins_queue_not_refused() {
    // Default limits, a slow touch: the second login arrives while the first holds the key.
    let r = rig_with(&this_exe(), Limits::default(), Duration::from_millis(600));
    let (a, b) = (peer(&r, &["laptop"]), peer(&r, &["laptop"]));
    let (first, second) = std::thread::scope(|s| {
        let first = s.spawn(|| send(&a, &plain_login(&r.touch, "ntw")));
        let second = s.spawn(|| send(&b, &plain_login(&r.touch, "ntw")));
        (first.join().expect("first"), second.join().expect("second"))
    });
    assert_eq!(first[0], wire::SIGN_RESPONSE, "the first signed");
    assert_eq!(
        second[0],
        wire::SIGN_RESPONSE,
        "the second waited and signed"
    );
    assert_eq!(cards(&r).len(), 2, "each login got its card");
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 2);
}

fn non_ssh_caller_unverified_and_pin_key_refused() {
    let r = rig(Path::new("/nonexistent/ssh"));
    let p = peer(&r, &["laptop"]);
    let refusals = log_count("unverified caller");
    assert_eq!(send(&p, &plain_login(&r.pin, "ntw")), vec![wire::FAILURE]);
    assert_eq!(cards(&r).len(), 0, "no card for the PIN key");
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 0, "no turn taken");
    assert_eq!(log_count("unverified caller"), refusals + 1);
    // A touch key still gets a card, and it says the caller is unverified.
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed on the touch");
    let card = first_card(&r);
    assert_eq!(card["subtitle"], "asked by an unverified caller", "{card}");
    let caller = row(&card, "Caller");
    assert_eq!(caller["kind"], "warning", "{card}");
    assert!(
        caller["value"]
            .as_str()
            .expect("text")
            .starts_with("unverified caller"),
        "{card}"
    );
}

fn ssh_with_a_plain_config_file_verified() {
    use std::os::unix::fs::PermissionsExt;
    // The file herdr's remote connections pass with `-F`.
    let dir = tempfile::tempdir().expect("dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("mode");
    let home = std::env::var("HOME").expect("HOME");
    let file = dir.path().join("config");
    std::fs::write(
        &file,
        format!(
            "Include \"{home}/.ssh/config\"\nInclude \"/etc/ssh/ssh_config\"\nHost *\n  ServerAliveInterval 15\n  ServerAliveCountMax 4\n"
        ),
    )
    .expect("write");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let path = file.to_str().expect("utf-8");
    let r = rig(&this_exe());
    let p = peer(&r, &["-F", path, "laptop"]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(card["subtitle"], "asked by this seat's ssh", "{card}");
    // One line more and the same file is not plain.
    let mut text = std::fs::read_to_string(&file).expect("read");
    text.push_str("  ProxyCommand nc %h %p\n");
    std::fs::write(&file, text).expect("write");
    let p = peer(&r, &["-F", path, "laptop"]);
    let refusals = log_count("unverified caller");
    assert_eq!(send(&p, &plain_login(&r.pin, "ntw")), vec![wire::FAILURE]);
    assert_eq!(log_count("unverified caller"), refusals + 1);
    // Every `-F` must be plain, and a missing or relative one is not.
    let plain = dir.path().join("plain");
    std::fs::write(&plain, "Host *\n  BatchMode yes\n").expect("write");
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let plain = plain.to_str().expect("utf-8");
    let missing = dir.path().join("missing");
    for args in [
        &["-F", plain, "-F", path, "laptop"][..],
        &["-F", path, "-F", plain, "laptop"],
        &["-F", missing.to_str().expect("utf-8"), "laptop"],
        &["-F", "config", "laptop"],
    ] {
        let p = peer(&r, args);
        let refusals = log_count("unverified caller");
        assert_eq!(
            send(&p, &plain_login(&r.pin, "ntw")),
            vec![wire::FAILURE],
            "{args:?}"
        );
        assert_eq!(log_count("unverified caller"), refusals + 1, "{args:?}");
    }
}

fn ssh_with_security_key_provider_override_unverified() {
    let spellings: [&[&str]; 14] = [
        &["-oSecurityKeyProvider=/tmp/evil.so", "laptop"],
        &["-o", "SecurityKeyProvider /tmp/evil.so", "laptop"],
        &["-o", "PKCS11Provider=/tmp/evil.so", "laptop"],
        &["-I", "/tmp/evil.so", "laptop"],
        &["-o", "ProxyCommand nc %h %p", "laptop"],
        &["-oproxycommand=nc", "laptop"],
        &["-vo", " ProxyCommand = nc", "laptop"],
        &["laptop", "-o", "PROXYCOMMAND=nc"],
        &["-F", "/tmp/evil.conf", "laptop"],
        &["-vF/tmp/evil.conf", "laptop"],
        &["-o", "HostName=other", "laptop"],
        &["-oHostName=elsewhere", "laptop"],
        &["-o", "CanonicalizeHostname=yes", "laptop"],
        &["-ocanonicalizehostname=yes", "laptop"],
    ];
    let r = rig(&this_exe());
    for args in spellings {
        let p = peer(&r, args);
        let refusals = log_count("unverified caller");
        assert_eq!(
            send(&p, &plain_login(&r.pin, "ntw")),
            vec![wire::FAILURE],
            "{args:?}"
        );
        assert_eq!(log_count("unverified caller"), refusals + 1, "{args:?}");
    }
    assert_eq!(cards(&r).len(), 0, "no card");
    // A remote command is not an option: this ssh is verified.
    let p = peer(&r, &["laptop", "echo", "-oProxyCommand=x"]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE);
    assert_eq!(row(&first_card(&r), "Caller")["kind"], "observed");
}

fn loader_variables_make_a_caller_unverified() {
    let r = rig(&this_exe());
    for var in ["LD_PRELOAD", "LD_AUDIT"] {
        let p = peer_with(&r, &["laptop"], &[(var, "/nonexistent/evil.so")]);
        let refusals = log_count("unverified caller");
        assert_eq!(
            send(&p, &plain_login(&r.pin, "ntw")),
            vec![wire::FAILURE],
            "{var}"
        );
        assert_eq!(log_count("unverified caller"), refusals + 1, "{var}");
    }
    assert_eq!(cards(&r).len(), 0, "no card");
    // The same ssh with a clean environment is verified.
    let p = peer_with(&r, &["laptop"], &[("LANG", "C")]);
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE);
    assert_eq!(row(&first_card(&r), "Caller")["kind"], "observed");
}

fn a_reported_alias_is_matched_as_its_host() {
    let r = rig(&this_exe());
    let p = peer(&r, &["basement-root"]);
    let reply = send(&p, &plain_login(&r.touch, "root"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(card["title"], "Log in to basement as root", "{card}");
    let dest = row(&card, "Destination");
    assert_eq!(dest["value"], "basement-root → basement", "{card}");
    assert_eq!(dest["kind"], "reported", "{card}");
    assert_eq!(card["look"], "ssh-login", "{card}");
    assert_eq!(card["rootLogin"], true, "{card}");
    // An alias the seat config does not list stays as typed.
    let p = peer(&r, &["root-basement"]);
    assert_eq!(
        send(&p, &plain_login(&r.touch, "root")),
        vec![wire::FAILURE]
    );
}

fn plain_publickey_login_shows_reported_destination() {
    let r = rig(&this_exe());
    let p = peer(&r, &["-p", "2222", "-l", "admin", "ntw@laptop"]);
    let reply = send(&p, &plain_login(&r.touch, "root"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    assert_eq!(card["title"], "Log in to laptop as root", "{card}");
    let dest = row(&card, "Destination");
    assert_eq!(dest["value"], "laptop", "{card}");
    assert_eq!(dest["kind"], "reported", "{card}");
    // No hop takes the session: it is the seat's own.
    assert!(
        !card["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|row| row["label"] == "Session" || row["label"] == "Hops"),
        "{card}"
    );
}

fn hostbound_login_shows_verified_destination() {
    let r = rig(&this_exe());
    let dest = host(2);
    name_host(&r, "laptop", &dest);
    // The command line names another host; the verified bind decides.
    let p = peer(&r, &["printer"]);
    let mut bind = vec![wire::EXTENSION];
    bind.extend(session_bind_with(&dest, b"sid", b"sid", false));
    assert_eq!(send(&p, &bind), vec![wire::SUCCESS]);
    let data = userauth(b"sid", "ntw", SK, &blob(&r.touch), Some(&host_blob(&dest)));
    let reply = send(&p, &sign_request(&r.touch, &data));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed");
    let card = first_card(&r);
    let row = row(&card, "Destination");
    assert_eq!(row["value"], "laptop", "{card}");
    assert_eq!(row["kind"], "trusted", "{card}");
}

fn login_not_in_key_logins_refused_without_card() {
    let r = rig(&this_exe());
    let p = peer(&r, &["printer"]);
    assert_eq!(send(&p, &plain_login(&r.touch, "ntw")), vec![wire::FAILURE]);
    // A caller whose command line names no host.
    let p = peer(&r, &["-v"]);
    assert_eq!(send(&p, &plain_login(&r.touch, "ntw")), vec![wire::FAILURE]);
    assert_eq!(cards(&r).len(), 0, "no card");
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 0, "no turn taken");
}

fn approval_on_local_socket_refused() {
    let r = rig(&this_exe());
    let p = peer(&r, &["laptop"]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let challenge = encode(&Challenge {
        host_key_fingerprint: "SHA256:x".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned()],
        reported_chain: vec![],
        nonce: [2; 32],
        expires_unix: now + 25,
    })
    .expect("encodes");
    assert_eq!(
        send(&p, &sign_request(&r.approval, &challenge)),
        vec![wire::FAILURE]
    );
    assert_eq!(
        send(&p, &sign_request(&r.touch, &challenge)),
        vec![wire::FAILURE]
    );
    assert_eq!(cards(&r).len(), 0, "no card");
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 0, "no turn taken");
}

fn listing_offers_login_keys_only() {
    let r = rig(&this_exe());
    let p = peer(&r, &["laptop"]);
    let reply = send(&p, &[wire::REQUEST_IDENTITIES]);
    let (&kind, mut rest) = reply.split_first().expect("type");
    assert_eq!(kind, wire::IDENTITIES_ANSWER);
    let n = wire::take_u32(&mut rest).expect("count");
    let blobs: Vec<Vec<u8>> = (0..n)
        .map(|_| {
            let b = wire::take_string(&mut rest).expect("blob").to_vec();
            wire::take_string(&mut rest).expect("comment");
            b
        })
        .collect();
    assert_eq!(blobs, [blob(&r.touch), blob(&r.pin)]);
}

fn main() {
    if let Some(socket) = std::env::var_os(PEER_SOCKET) {
        relay(&socket);
        return;
    }
    let tests: [(&str, fn()); 16] = [
        (
            "caller_command_line_with_control_chars_is_escaped",
            caller_command_line_with_control_chars_is_escaped,
        ),
        (
            "huge_caller_argv_is_capped_and_the_pin_fetch_still_fits",
            huge_caller_argv_is_capped_and_the_pin_fetch_still_fits,
        ),
        (
            "unverified_caller_command_line_is_not_shown",
            unverified_caller_command_line_is_not_shown,
        ),
        (
            "local_login_card_shows_the_callers_ssh_command_line",
            local_login_card_shows_the_callers_ssh_command_line,
        ),
        (
            "two_local_logins_queue_not_refused",
            two_local_logins_queue_not_refused,
        ),
        ("verified_ssh_caller", verified_ssh_caller),
        (
            "ssh_with_a_plain_config_file_verified",
            ssh_with_a_plain_config_file_verified,
        ),
        (
            "non_ssh_caller_unverified_and_pin_key_refused",
            non_ssh_caller_unverified_and_pin_key_refused,
        ),
        (
            "ssh_with_security_key_provider_override_unverified",
            ssh_with_security_key_provider_override_unverified,
        ),
        (
            "plain_publickey_login_shows_reported_destination",
            plain_publickey_login_shows_reported_destination,
        ),
        (
            "hostbound_login_shows_verified_destination",
            hostbound_login_shows_verified_destination,
        ),
        (
            "login_not_in_key_logins_refused_without_card",
            login_not_in_key_logins_refused_without_card,
        ),
        (
            "approval_on_local_socket_refused",
            approval_on_local_socket_refused,
        ),
        (
            "listing_offers_login_keys_only",
            listing_offers_login_keys_only,
        ),
        (
            "loader_variables_make_a_caller_unverified",
            loader_variables_make_a_caller_unverified,
        ),
        (
            "a_reported_alias_is_matched_as_its_host",
            a_reported_alias_is_matched_as_its_host,
        ),
    ];
    // Arguments not starting with '-' filter by name, as libtest's do.
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let mut failed = Vec::new();
    for (name, test) in tests {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        if std::panic::catch_unwind(test).is_ok() {
            println!("test {name} ... ok");
        } else {
            println!("test {name} ... FAILED");
            failed.push(name);
        }
    }
    if !failed.is_empty() {
        println!("failed: {failed:?}");
        std::process::exit(1);
    }
}
