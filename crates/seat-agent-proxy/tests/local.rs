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
use seat_agent_proxy::{
    Caller, Deps, Limits, LockState, RelaySeats, SeatQueue, State, Turn, serve_forwarded,
    serve_local,
};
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

/// A seat that is locked or not, as the test says.
struct FakeLock(bool);
impl LockState for FakeLock {
    fn locked(&self) -> bool {
        self.0
    }
}

/// How a fake remote seat answers a sign request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Sign,
    Refuse,
    Never,
    /// Refuses a session-bind.
    FailBind,
    /// Closes the connection on the first message.
    Hangup,
}

/// A seat connected to this one, and when and how it answers.
struct FakeSeat {
    name: &'static str,
    answer: Answer,
    delay: Duration,
}

/// What a fake seat's connection heard, as `(seat, message)`; a connection shut by the relay
/// adds `CLOSED`.
type Heard = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

const CLOSED: &[u8] = b"closed";

/// Whether the other end of `stream` has closed it.
fn shut(stream: &UnixStream) -> bool {
    use rustix::io::Errno;
    use rustix::net::{RecvFlags, recv};
    match recv(stream, &mut [0u8; 1], RecvFlags::PEEK | RecvFlags::DONTWAIT) {
        Ok((0, _)) => true,
        Ok(_) | Err(Errno::AGAIN | Errno::INTR) => false,
        Err(_) => true,
    }
}

/// The relay's seats: the owner's choice, and the seats connected, each served by a thread
/// holding the far end of a socket pair.
#[derive(Default)]
struct FakeSeats {
    choice: Option<&'static str>,
    /// Why the caller cannot be placed, when it cannot.
    choice_error: Option<&'static str>,
    connected: Vec<FakeSeat>,
    heard: Heard,
    /// The auth turn's gate, once the test has a rig; asking it when a seat is connected to
    /// shows whether this seat's turn was still held then.
    gate: Mutex<Option<Arc<Gate>>>,
    /// Whether the turn was out each time a seat was connected to.
    turn_out: Mutex<Vec<bool>>,
}

impl FakeSeats {
    fn serve(&self, seat: &FakeSeat) -> UnixStream {
        if let Some(gate) = &*self.gate.lock().expect("gate") {
            let out = *gate.busy.lock().expect("busy");
            self.turn_out.lock().expect("turn_out").push(out);
        }
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let (name, answer, delay) = (seat.name.to_owned(), seat.answer, seat.delay);
        let heard = Arc::clone(&self.heard);
        std::thread::spawn(move || {
            let note = |m: &[u8]| {
                heard
                    .lock()
                    .expect("heard")
                    .push((name.clone(), m.to_vec()));
            };
            loop {
                let Ok(msg) = wire::read_message(&theirs, Instant::now() + Duration::from_secs(60))
                else {
                    note(CLOSED);
                    return;
                };
                note(&msg);
                if answer == Answer::Hangup {
                    return;
                }
                if msg[0] == wire::REQUEST_IDENTITIES {
                    if answer == Answer::Never {
                        while !shut(&theirs) {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        note(CLOSED);
                        return;
                    }
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    let mut reply = vec![wire::IDENTITIES_ANSWER];
                    reply.extend_from_slice(&1u32.to_be_bytes());
                    let mut blob = Vec::new();
                    wire::put_string(&mut blob, format!("remote-key-{name}").as_bytes())
                        .expect("put");
                    wire::put_string(&mut reply, &blob).expect("put");
                    wire::put_string(&mut reply, name.as_bytes()).expect("put");
                    let _ = wire::write_message(&theirs, &reply);
                    continue;
                }
                if msg[0] == wire::EXTENSION {
                    let ok = if answer == Answer::FailBind {
                        wire::FAILURE
                    } else {
                        wire::SUCCESS
                    };
                    let _ = wire::write_message(&theirs, &[ok]);
                    continue;
                }
                // Waits for the answer's time, or for the relay to shut the connection.
                let until = Instant::now() + delay;
                while Instant::now() < until || answer == Answer::Never {
                    if shut(&theirs) {
                        note(CLOSED);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let reply = if answer == Answer::Sign {
                    let mut body = vec![wire::SIGN_RESPONSE];
                    wire::put_string(&mut body, format!("signed by {name}").as_bytes())
                        .expect("put");
                    body
                } else {
                    vec![wire::REFUSED_BY_OWNER]
                };
                let _ = wire::write_message(&theirs, &reply);
            }
        });
        ours
    }

    /// What `seat` heard, in order, as message type bytes with the sign request whole.
    fn heard_by(&self, seat: &str) -> Vec<Vec<u8>> {
        self.heard
            .lock()
            .expect("heard")
            .iter()
            .filter(|(name, _)| name == seat)
            .map(|(_, m)| m.clone())
            .collect()
    }
}

impl RelaySeats for FakeSeats {
    fn chosen(&self, _: &Caller) -> Result<Option<String>, String> {
        match self.choice_error {
            Some(why) => Err(why.to_owned()),
            None => Ok(self.choice.map(str::to_owned)),
        }
    }

    fn connect(&self, seat: &str) -> Option<UnixStream> {
        self.connected
            .iter()
            .find(|s| s.name == seat)
            .map(|s| self.serve(s))
    }

    fn connect_all(&self) -> Vec<(String, UnixStream)> {
        self.connected
            .iter()
            .map(|s| (s.name.to_owned(), self.serve(s)))
            .collect()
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
    auth: Arc<FakeAuthenticator>,
    socket: PathBuf,
    forwarded: PathBuf,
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
    build(ssh_exe, limits, touch_after, Seat::default())
}

/// What this seat has to relay with, and whether it can sign.
#[derive(Default)]
struct Seat {
    relay: Option<Arc<dyn RelaySeats>>,
    locked: bool,
    /// Whether no key is plugged in.
    unplugged: bool,
}

fn build(ssh_exe: &Path, limits: Limits, touch_after: Duration, seat: Seat) -> Rig {
    let tmp = tempfile::tempdir().expect("tmp");
    let socket = tmp.path().join("local.sock");
    let forwarded = tmp.path().join("seat.sock");
    let (touch, pin, approval) = (
        SoftSkKey::generate(),
        SoftSkKey::generate(),
        SoftSkKey::generate(),
    );
    let auth = Arc::new(FakeAuthenticator::new());
    auth.plug(DEV, &[touch.clone(), pin.clone(), approval.clone()]);
    auth.set_touch_after(touch_after);
    if seat.unplugged {
        auth.unplug(DEV);
    }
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
        auth: auth.clone(),
        keys: Arc::new(RwLock::new(keys)),
        hosts: Arc::new(RwLock::new(HashMap::from([(
            "basement-root".to_owned(),
            "basement".to_owned(),
        )]))),
        runtime_dir: tmp.path().to_owned(),
        known_hosts: tmp.path().join("known_hosts"),
        shell: shell.clone(),
        queue: queue.clone(),
        lock: Arc::new(FakeLock(seat.locked)),
        log,
        notify: Arc::new(|_: &str, _: &str| {}),
        clear_notice: Arc::new(|| {}),
        pin_peers: seat_agent_proxy::pin::PinPeers {
            shell: PathBuf::from("/nonexistent/quickshell"),
        },
        ssh_exe: ssh_exe.to_owned(),
        relay: seat.relay,
    };
    let listener = UnixListener::bind(&socket).expect("bind");
    let fwd_listener = UnixListener::bind(&forwarded).expect("bind forwarded");
    let state = State::new(deps, limits);
    let fwd_state = Arc::clone(&state);
    std::thread::spawn(move || serve_local(&listener, &state));
    std::thread::spawn(move || serve_forwarded(&fwd_listener, &fwd_state));
    Rig {
        tmp,
        auth,
        socket,
        forwarded,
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
    peer_at(&r.socket, args, &[])
}

fn peer_forwarded(r: &Rig, args: &[&str]) -> Peer {
    peer_at(&r.forwarded, args, &[])
}

/// A caller run with `args` and, besides a clean environment, `env`. cargo sets loader
/// variables such as `LD_LIBRARY_PATH` for tests; a clean caller has none.
fn peer_with(r: &Rig, args: &[&str], env: &[(&str, &str)]) -> Peer {
    peer_at(&r.socket, args, env)
}

fn peer_at(socket: &Path, args: &[&str], env: &[(&str, &str)]) -> Peer {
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
        .env(PEER_SOCKET, socket)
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

/// A host-bound login to `laptop` as ntw with the touch key, for the caller `p`: the bind and
/// the sign request, exactly as the caller sends them. The binds are sent, answered by this
/// seat, and kept; sending the request is left to the test.
struct Login {
    bind: Vec<u8>,
    sign: Vec<u8>,
}

fn hostbound_login(r: &Rig, p: &Peer) -> Login {
    let dest = host(2);
    name_host(r, "laptop", &dest);
    let mut bind = vec![wire::EXTENSION];
    bind.extend(session_bind_with(&dest, b"sid", b"sid", false));
    assert_eq!(send(p, &bind), vec![wire::SUCCESS]);
    let data = userauth(b"sid", "ntw", SK, &blob(&r.touch), Some(&host_blob(&dest)));
    Login {
        bind,
        sign: sign_request(&r.touch, &data),
    }
}

/// A seat that answers `answer` after `delay`.
fn seat(name: &'static str, answer: Answer, delay: Duration) -> FakeSeat {
    FakeSeat {
        name,
        answer,
        delay,
    }
}

fn relay_rig(seats: &Arc<FakeSeats>, locked: bool) -> Rig {
    relay_rig_with(seats, locked, Limits::default())
}

fn relay_rig_with(seats: &Arc<FakeSeats>, locked: bool, limits: Limits) -> Rig {
    build(
        &this_exe(),
        limits,
        Duration::from_millis(50),
        Seat {
            relay: Some(Arc::clone(seats) as Arc<dyn RelaySeats>),
            locked,
            unplugged: false,
        },
    )
}

fn signed_by(name: &str) -> Vec<u8> {
    let mut body = vec![wire::SIGN_RESPONSE];
    wire::put_string(&mut body, format!("signed by {name}").as_bytes()).expect("put");
    body
}

/// Nothing happened at this seat: no card, no turn, no sign at the key.
fn assert_nothing_local(r: &Rig) {
    assert_eq!(cards(r).len(), 0, "no card here");
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 0, "no turn taken");
    assert_eq!(r.auth.signs(DEV), 0, "no sign at the key");
}

fn a_locked_seat_relays_to_the_one_connected_seat_and_it_signs() {
    let seats = Arc::new(FakeSeats {
        connected: vec![seat("legion", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let relayed = log_count("relayed to legion: signed");
    assert_eq!(send(&p, &login.sign), signed_by("legion"));
    assert_eq!(log_count("relayed to legion: signed"), relayed + 1);
    assert_nothing_local(&r);
    // The bind, then the sign request unchanged: nothing else.
    assert_eq!(seats.heard_by("legion")[..2], [login.bind, login.sign]);
}

fn a_seat_that_refuses_gives_byte_28() {
    let seats = Arc::new(FakeSeats {
        connected: vec![seat("legion", Answer::Refuse, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    assert_eq!(send(&p, &login.sign), vec![wire::REFUSED_BY_OWNER]);
    assert_nothing_local(&r);
}

fn no_connected_seat_fails_as_a_locked_seat_does() {
    let seats = Arc::new(FakeSeats::default());
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let none = log_count("no connected seat to relay to");
    let locked = log_count("refused: seat locked");
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert_eq!(log_count("no connected seat to relay to"), none + 1);
    assert_eq!(log_count("refused: seat locked"), locked + 1);
    assert_nothing_local(&r);
}

fn the_first_answer_decides_and_the_slow_seat_is_shut() {
    let seats = Arc::new(FakeSeats {
        connected: vec![
            seat("slow", Answer::Sign, Duration::from_secs(20)),
            seat("fast", Answer::Sign, Duration::from_millis(100)),
        ],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    assert_eq!(send(&p, &login.sign), signed_by("fast"));
    // Its card closes: the connection is shut.
    let until = Instant::now() + Duration::from_secs(5);
    while !seats.heard_by("slow").iter().any(|m| m == CLOSED) {
        assert!(
            Instant::now() < until,
            "the slow seat's connection was not shut"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(seats.heard_by("slow")[1], login.sign, "it was asked too");
}

fn a_plain_publickey_login_is_not_relayed() {
    let seats = Arc::new(FakeSeats {
        choice: Some("legion"),
        connected: vec![seat("legion", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer(&r, &["laptop"]);
    let why = log_count("not relayed: a plain publickey login");
    let reply = send(&p, &plain_login(&r.touch, "ntw"));
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed here");
    assert_ne!(reply, signed_by("legion"));
    assert_eq!(log_count("not relayed: a plain publickey login"), why + 1);
    assert_eq!(cards(&r).len(), 1, "this seat's own card");
    assert!(seats.heard_by("legion").is_empty(), "legion heard nothing");
}

fn a_choice_relays_even_when_this_seat_could_sign() {
    let seats = Arc::new(FakeSeats {
        choice: Some("legion"),
        connected: vec![
            seat("legion", Answer::Sign, Duration::ZERO),
            seat("asus", Answer::Sign, Duration::ZERO),
        ],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    assert_eq!(send(&p, &login.sign), signed_by("legion"));
    assert_nothing_local(&r);
    assert!(seats.heard_by("asus").is_empty(), "only the chosen seat");
}

fn a_chosen_seat_that_is_not_connected_fails_with_no_local_sign() {
    let seats = Arc::new(FakeSeats {
        choice: Some("legion"),
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let why = log_count("legion chosen but not connected");
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert_eq!(log_count("legion chosen but not connected"), why + 1);
    assert_nothing_local(&r);
    assert!(seats.heard_by("asus").is_empty(), "no other seat is asked");
}

fn an_unplugged_key_relays_after_the_turn_is_released() {
    let seats = Arc::new(FakeSeats {
        connected: vec![seat("legion", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    *seats.gate.lock().expect("gate") = Some(Arc::clone(&r.queue.gate));
    r.auth.unplug(DEV);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    assert_eq!(send(&p, &login.sign), signed_by("legion"));
    // The turn was taken, to find no key, and was free again when the seat was asked.
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 1);
    assert_eq!(*seats.turn_out.lock().expect("turn_out"), [false]);
    assert!(!*r.queue.gate.busy.lock().expect("busy"));
    assert_eq!(cards(&r).len(), 0, "no card here");
    assert_eq!(r.auth.signs(DEV), 0, "no sign at the key");
}

fn an_unplugged_key_with_no_connected_seat_fails_as_before() {
    let seats = Arc::new(FakeSeats::default());
    let r = relay_rig(&seats, false);
    r.auth.unplug(DEV);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let none = log_count("no connected seat to relay to");
    let nokey = log_count("refused: no plugged security key holds this key");
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert_eq!(log_count("no connected seat to relay to"), none + 1);
    assert_eq!(
        log_count("refused: no plugged security key holds this key"),
        nokey + 1
    );
    assert_eq!(cards(&r).len(), 0, "no card");
    assert_eq!(r.auth.signs(DEV), 0, "no sign at the key");
}

fn an_unlocked_seat_with_the_key_plugged_and_no_choice_signs_locally() {
    let seats = Arc::new(FakeSeats {
        connected: vec![seat("legion", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let reply = send(&p, &login.sign);
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed here");
    assert_ne!(reply, signed_by("legion"));
    assert_eq!(cards(&r).len(), 1, "this seat's own card");
    assert!(seats.heard_by("legion").is_empty(), "legion heard nothing");
}

fn an_unverified_caller_is_not_relayed() {
    let seats = Arc::new(FakeSeats {
        choice: Some("legion"),
        connected: vec![seat("legion", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = build(
        Path::new("/nonexistent/ssh"),
        Limits::default(),
        Duration::from_millis(50),
        Seat {
            relay: Some(Arc::clone(&seats) as Arc<dyn RelaySeats>),
            ..Seat::default()
        },
    );
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let why = log_count("not relayed: the caller is not a verified ssh");
    // The touch key still signs here, with a card that says the caller is unverified.
    let reply = send(&p, &login.sign);
    assert_eq!(reply[0], wire::SIGN_RESPONSE, "signed here");
    assert_ne!(reply, signed_by("legion"));
    assert_eq!(
        log_count("not relayed: the caller is not a verified ssh"),
        why + 1
    );
    assert!(seats.heard_by("legion").is_empty(), "legion heard nothing");
}

/// A bind message for `host`'s session `sid`, as the caller sends it.
fn bind_msg(host: &ed25519_dalek::SigningKey, sid: &[u8], forwarding: bool) -> Vec<u8> {
    let mut bind = vec![wire::EXTENSION];
    bind.extend(session_bind_with(host, sid, sid, forwarding));
    bind
}

/// Waits until `cond` holds, or fails the test.
fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(8);
    while !cond() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn has_closed(seats: &FakeSeats, seat: &str) -> bool {
    seats.heard_by(seat).iter().any(|m| m == CLOSED)
}

fn one_seat(answer: Answer, delay: Duration) -> Arc<FakeSeats> {
    Arc::new(FakeSeats {
        connected: vec![seat("legion", answer, delay)],
        ..FakeSeats::default()
    })
}

fn two_distinct_binds_arrive_in_order_before_the_sign_request() {
    let seats = one_seat(Answer::Sign, Duration::ZERO);
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let (hop, dest) = (host(3), host(2));
    name_host(&r, "laptop", &dest);
    let (first, second) = (
        bind_msg(&hop, b"sid1", true),
        bind_msg(&dest, b"sid2", false),
    );
    assert_eq!(send(&p, &first), vec![wire::SUCCESS]);
    assert_eq!(send(&p, &second), vec![wire::SUCCESS]);
    let data = userauth(b"sid2", "ntw", SK, &blob(&r.touch), Some(&host_blob(&dest)));
    let sign = sign_request(&r.touch, &data);
    assert_eq!(send(&p, &sign), signed_by("legion"));
    assert_eq!(seats.heard_by("legion")[..3], [first, second, sign]);
}

fn a_repeated_bind_is_sent_once() {
    let seats = one_seat(Answer::Sign, Duration::ZERO);
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let (hop, dest) = (host(3), host(2));
    name_host(&r, "laptop", &dest);
    let (first, last) = (
        bind_msg(&hop, b"sid1", true),
        bind_msg(&dest, b"sid2", false),
    );
    assert_eq!(send(&p, &first), vec![wire::SUCCESS]);
    assert_eq!(send(&p, &first), vec![wire::SUCCESS], "a held bind again");
    assert_eq!(send(&p, &last), vec![wire::SUCCESS]);
    let data = userauth(b"sid2", "ntw", SK, &blob(&r.touch), Some(&host_blob(&dest)));
    let sign = sign_request(&r.touch, &data);
    assert_eq!(send(&p, &sign), signed_by("legion"));
    assert_eq!(seats.heard_by("legion")[..3], [first, last, sign]);
}

fn a_failed_bind_means_nothing_is_relayed() {
    let seats = one_seat(Answer::Sign, Duration::ZERO);
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let dest = host(2);
    name_host(&r, "laptop", &dest);
    // Signed over something other than its session id.
    let mut bad = vec![wire::EXTENSION];
    bad.extend(session_bind_with(&dest, b"sid", b"other", false));
    assert_eq!(send(&p, &bad), vec![wire::FAILURE]);
    let data = userauth(b"sid", "ntw", SK, &blob(&r.touch), Some(&host_blob(&dest)));
    assert_eq!(
        send(&p, &sign_request(&r.touch, &data)),
        vec![wire::FAILURE]
    );
    assert!(seats.heard_by("legion").is_empty(), "nothing was relayed");
    assert_nothing_local(&r);
}

fn a_local_ssh_that_goes_away_withdraws_the_relay() {
    let seats = one_seat(Answer::Never, Duration::ZERO);
    let r = relay_rig(&seats, true);
    let mut p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let withdrawn = log_count("relay withdrawn");
    wire::write_message(&p.conn, &login.sign).expect("write");
    wait_for("the seat to be asked", || {
        seats.heard_by("legion").len() >= 2
    });
    p.child.kill().expect("kill");
    wait_for("the seat's connection to be shut", || {
        has_closed(&seats, "legion")
    });
    assert_eq!(log_count("relay withdrawn"), withdrawn + 1);
}

fn no_answer_by_the_deadline_fails_and_shuts_every_seat() {
    let seats = Arc::new(FakeSeats {
        connected: vec![
            seat("legion", Answer::Never, Duration::ZERO),
            seat("asus", Answer::Never, Duration::ZERO),
        ],
        ..FakeSeats::default()
    });
    // A card that waits no time, so the deadline is the five seconds of grace.
    let limits = Limits {
        card_secs: 0,
        ..Limits::default()
    };
    let r = relay_rig_with(&seats, true, limits);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let started = Instant::now();
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "waited for the grace"
    );
    wait_for("both seats to be shut", || {
        has_closed(&seats, "legion") && has_closed(&seats, "asus")
    });
    assert_nothing_local(&r);
}

fn every_seat_dropping_out_fails() {
    let seats = Arc::new(FakeSeats {
        connected: vec![
            seat("legion", Answer::FailBind, Duration::ZERO),
            seat("asus", Answer::Hangup, Duration::ZERO),
        ],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let none = log_count("no seat signed");
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert_eq!(log_count("no seat signed"), none + 1);
    assert_nothing_local(&r);
}

fn the_local_cap_refuses_an_extra_relay() {
    let seats = one_seat(Answer::Sign, Duration::from_millis(1500));
    let limits = Limits {
        local_total: 1,
        ..Limits::default()
    };
    let r = relay_rig_with(&seats, true, limits);
    let (first, second) = (peer(&r, &["laptop"]), peer(&r, &["laptop"]));
    let login = hostbound_login(&r, &first);
    let other = hostbound_login(&r, &second);
    wire::write_message(&first.conn, &login.sign).expect("write");
    wait_for("the first relay to ask", || {
        seats.heard_by("legion").len() >= 2
    });
    let refused = log_count("refused: too many requests");
    assert_eq!(send(&second, &other.sign), vec![wire::FAILURE]);
    assert_eq!(log_count("refused: too many requests"), refused + 1);
    // The first relay was not disturbed, and its place is free again afterwards.
    let reply =
        wire::read_message(&first.conn, Instant::now() + Duration::from_secs(10)).expect("reply");
    assert_eq!(reply, signed_by("legion"));
    let third = peer(&r, &["laptop"]);
    let again = hostbound_login(&r, &third);
    assert_eq!(send(&third, &again.sign), signed_by("legion"));
}

fn a_caller_that_cannot_be_placed_fails_with_no_local_sign() {
    let seats = Arc::new(FakeSeats {
        choice_error: Some("the caller's process cannot be read"),
        connected: vec![seat("legion", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    // Unlocked, key plugged: this seat could sign, and must not.
    let r = relay_rig(&seats, false);
    let p = peer(&r, &["laptop"]);
    let login = hostbound_login(&r, &p);
    let why = log_count("refused: the caller's process cannot be read");
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert_eq!(
        log_count("refused: the caller's process cannot be read"),
        why + 1
    );
    assert_nothing_local(&r);
    assert!(seats.heard_by("legion").is_empty(), "legion heard nothing");
}

fn approval_sign_request_at(key_blob: &[u8], expires_unix: u64) -> Vec<u8> {
    let challenge = encode(&Challenge {
        host_key_fingerprint: "SHA256:legionhost".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true APPROVE-RELAY".to_owned()],
        reported_chain: vec!["bash".to_owned()],
        nonce: [2; 32],
        expires_unix,
    })
    .expect("encodes");
    let mut req = vec![wire::SIGN_REQUEST];
    wire::put_string(&mut req, key_blob).expect("put");
    wire::put_string(&mut req, &challenge).expect("put");
    req.extend_from_slice(&0u32.to_be_bytes());
    req
}

fn approval_sign_request(key_blob: &[u8]) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    approval_sign_request_at(key_blob, now + 25)
}

fn first_listed_key_blob(reply: &[u8]) -> Vec<u8> {
    let (&wire::IDENTITIES_ANSWER, mut rest) = reply.split_first().expect("identities answer")
    else {
        panic!("expected IDENTITIES_ANSWER, got {reply:?}");
    };
    let count = wire::take_u32(&mut rest).expect("count");
    assert!(count >= 1, "expected at least one key");
    wire::take_string(&mut rest).expect("blob").to_vec()
}

fn forwarded_approval_with_choice_relays_identities_and_signs() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    // Unlocked, local keys plugged: choice still relays and uses asus's key (not in main's config).
    let r = relay_rig(&seats, false);
    let p = peer_forwarded(&r, &["legion"]);
    let ids = send(&p, &[wire::REQUEST_IDENTITIES]);
    let remote_blob = first_listed_key_blob(&ids);
    assert!(
        String::from_utf8_lossy(&remote_blob).contains("remote-key-asus"),
        "expected asus's key from relayed REQUEST_IDENTITIES"
    );
    let legion_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let bind = session_bind_with(&legion_key, b"sess-legion", b"sess-legion", true);
    let mut bind_msg = vec![wire::EXTENSION];
    bind_msg.extend_from_slice(&bind);
    assert_eq!(send(&p, &bind_msg), vec![wire::SUCCESS]);

    let sign = approval_sign_request(&remote_blob);
    let relayed = log_count("relayed to asus: signed");
    assert_eq!(send(&p, &sign), signed_by("asus"));
    assert_eq!(log_count("relayed to asus: signed"), relayed + 1);
    assert_nothing_local(&r);
    let heard: Vec<Vec<u8>> = seats
        .heard_by("asus")
        .into_iter()
        .filter(|m| m != CLOSED)
        .collect();
    assert_eq!(heard, [vec![wire::REQUEST_IDENTITIES], bind_msg, sign]);
}

fn forwarded_approval_with_disconnected_choice_fails_closed() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer_forwarded(&r, &["legion"]);
    let disconnected = log_count("asus chosen but not connected");
    assert_eq!(send(&p, &[wire::REQUEST_IDENTITIES]), vec![wire::FAILURE]);
    let sign = approval_sign_request(&r.approval.public().to_bytes().expect("blob"));
    assert_eq!(send(&p, &sign), vec![wire::FAILURE]);
    assert_eq!(log_count("asus chosen but not connected"), disconnected + 2);
    assert_nothing_local(&r);
}

fn forwarded_approval_refused_by_chosen_seat_returns_byte_28() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Refuse, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer_forwarded(&r, &["legion"]);
    let sign = approval_sign_request(&r.approval.public().to_bytes().expect("blob"));
    assert_eq!(send(&p, &sign), vec![wire::REFUSED_BY_OWNER]);
    assert_nothing_local(&r);
}

fn forwarded_approval_without_choice_never_relays_even_when_locked() {
    let seats = Arc::new(FakeSeats {
        choice: None,
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer_forwarded(&r, &["legion"]);
    let ids = send(&p, &[wire::REQUEST_IDENTITIES]);
    assert_eq!(ids.first(), Some(&wire::IDENTITIES_ANSWER));
    assert!(
        seats.heard_by("asus").is_empty(),
        "asus should not hear REQUEST_IDENTITIES without a choice"
    );
    let sign = approval_sign_request(&r.approval.public().to_bytes().expect("blob"));
    assert_eq!(send(&p, &sign), vec![wire::FAILURE]);
    assert!(
        seats.heard_by("asus").is_empty(),
        "asus should not hear SIGN_REQUEST without a choice"
    );
    assert_nothing_local(&r);
}

fn forwarded_approval_withdrawn_shuts_chosen_seat() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Never, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer_forwarded(&r, &["legion"]);
    let sign = approval_sign_request(&r.approval.public().to_bytes().expect("blob"));
    wire::write_message(&p.conn, &sign).expect("write");
    let wait = Instant::now() + Duration::from_secs(2);
    while seats.heard_by("asus").is_empty() && Instant::now() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(seats.heard_by("asus"), [sign]);
    drop(p);
    let wait = Instant::now() + Duration::from_secs(2);
    while !seats.heard_by("asus").iter().any(|m| m == CLOSED) && Instant::now() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        seats.heard_by("asus").iter().any(|m| m == CLOSED),
        "asus connection should be shut when requester withdraws"
    );
    assert_nothing_local(&r);
}

fn forwarded_login_with_choice_relays_and_replays_binds() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer_forwarded(&r, &["legion"]);
    let login = hostbound_login(&r, &p);
    let relayed = log_count("relayed to asus: signed");
    assert_eq!(send(&p, &login.sign), signed_by("asus"));
    assert_eq!(log_count("relayed to asus: signed"), relayed + 1);
    assert_nothing_local(&r);
    assert_eq!(seats.heard_by("asus")[..2], [login.bind, login.sign]);
}

fn forwarded_login_without_choice_never_relays_even_when_locked() {
    let seats = Arc::new(FakeSeats {
        choice: None,
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, true);
    let p = peer_forwarded(&r, &["legion"]);
    let login = hostbound_login(&r, &p);
    assert_eq!(send(&p, &login.sign), vec![wire::FAILURE]);
    assert!(
        seats.heard_by("asus").is_empty(),
        "forwarded login must not relay without an explicit choice"
    );
    assert_nothing_local(&r);
}

fn concurrent_forwarded_identity_relay_is_refused() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Never, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p1 = peer_forwarded(&r, &["legion"]);
    wire::write_message(&p1.conn, &[wire::REQUEST_IDENTITIES]).expect("write");
    let wait = Instant::now() + Duration::from_secs(2);
    while seats.heard_by("asus").is_empty() && Instant::now() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    let p2 = peer_forwarded(&r, &["legion"]);
    let busy = log_count("refused: identity relay already in flight");
    assert_eq!(send(&p2, &[wire::REQUEST_IDENTITIES]), vec![wire::FAILURE]);
    assert_eq!(
        log_count("refused: identity relay already in flight"),
        busy + 1
    );
    drop(p1);
}

fn forwarded_approval_with_huge_expiry_is_capped_not_panicking() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Never, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let limits = Limits {
        card_secs: 1,
        pin_card_secs: 1,
        ..Limits::default()
    };
    let r = relay_rig_with(&seats, false, limits);
    let p = peer_forwarded(&r, &["legion"]);
    let sign = approval_sign_request_at(&r.approval.public().to_bytes().expect("blob"), u64::MAX);
    let start = Instant::now();
    assert_eq!(send(&p, &sign), vec![wire::FAILURE]);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "huge expires_unix should be capped to configured card wait"
    );
    assert_nothing_local(&r);
}

fn forwarded_relay_holds_forwarded_cap_and_refuses_second_request() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Never, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p1 = peer_forwarded(&r, &["legion"]);
    let sign = approval_sign_request(&r.approval.public().to_bytes().expect("blob"));
    wire::write_message(&p1.conn, &sign).expect("write");
    let wait = Instant::now() + Duration::from_secs(2);
    while seats.heard_by("asus").is_empty() && Instant::now() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    let p2 = peer_forwarded(&r, &["legion"]);
    let capped = log_count("refused: too many requests");
    assert_eq!(send(&p2, &sign), vec![wire::FAILURE]);
    assert_eq!(log_count("refused: too many requests"), capped + 1);
    drop(p1);
}

fn forwarded_choice_error_and_unverified_peer_do_not_leak_or_relay() {
    // choice_error fails closed on both REQUEST_IDENTITIES and SIGN_REQUEST.
    let err_seats = Arc::new(FakeSeats {
        choice_error: Some("the caller's process cannot be read"),
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&err_seats, false);
    let p = peer_forwarded(&r, &["legion"]);
    assert_eq!(send(&p, &[wire::REQUEST_IDENTITIES]), vec![wire::FAILURE]);
    let sign = approval_sign_request(&r.approval.public().to_bytes().expect("blob"));
    assert_eq!(send(&p, &sign), vec![wire::FAILURE]);
    assert!(
        err_seats.heard_by("asus").is_empty(),
        "asus should hear nothing on choice_error"
    );
    assert_nothing_local(&r);

    // Unverified peer on seat.sock does not relay REQUEST_IDENTITIES or SIGN_REQUEST.
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Sign, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r2 = relay_rig(&seats, true);
    let unverified = peer_at(
        &r2.forwarded,
        &["legion"],
        &[("LD_PRELOAD", "/nonexistent")],
    );
    let ids = send(&unverified, &[wire::REQUEST_IDENTITIES]);
    assert_eq!(ids.first(), Some(&wire::IDENTITIES_ANSWER));
    let sign2 = approval_sign_request(&r2.approval.public().to_bytes().expect("blob"));
    assert_eq!(send(&unverified, &sign2), vec![wire::FAILURE]);
    assert!(
        seats.heard_by("asus").is_empty(),
        "unverified peer must not relay"
    );
    assert_nothing_local(&r2);
}

fn forwarded_identities_remote_hangup_fails_closed() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Hangup, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p = peer_forwarded(&r, &["legion"]);
    let logged = log_count("relayed identities to asus: no answer");
    assert_eq!(send(&p, &[wire::REQUEST_IDENTITIES]), vec![wire::FAILURE]);
    assert_eq!(
        log_count("relayed identities to asus: no answer"),
        logged + 1
    );
    assert_nothing_local(&r);
}

fn withdrawn_forwarded_identity_relay_releases_slot_promptly() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Never, Duration::ZERO)],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p1 = peer_forwarded(&r, &["legion"]);
    wire::write_message(&p1.conn, &[wire::REQUEST_IDENTITIES]).expect("write");
    let wait = Instant::now() + Duration::from_secs(2);
    while seats.heard_by("asus").is_empty() && Instant::now() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Dropping p1 should shut the remote identity connection well before the 5s timeout.
    drop(p1);
    let start = Instant::now();
    while !seats.heard_by("asus").iter().any(|m| m == CLOSED)
        && start.elapsed() < Duration::from_secs(2)
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        seats.heard_by("asus").iter().any(|m| m == CLOSED),
        "remote identity relay should close promptly when requester withdraws"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "withdrawal should not wait for 5s timeout"
    );
}

fn concurrent_forwarded_identity_relay_waits_and_succeeds() {
    let seats = Arc::new(FakeSeats {
        choice: Some("asus"),
        connected: vec![seat("asus", Answer::Sign, Duration::from_millis(100))],
        ..FakeSeats::default()
    });
    let r = relay_rig(&seats, false);
    let p1 = peer_forwarded(&r, &["legion"]);
    let p2 = peer_forwarded(&r, &["basement"]);
    wire::write_message(&p1.conn, &[wire::REQUEST_IDENTITIES]).expect("write p1");
    wire::write_message(&p2.conn, &[wire::REQUEST_IDENTITIES]).expect("write p2");
    let r1 = wire::read_message(&p1.conn, Instant::now() + Duration::from_secs(2)).expect("r1");
    let r2 = wire::read_message(&p2.conn, Instant::now() + Duration::from_secs(2)).expect("r2");
    assert_eq!(r1.first(), Some(&wire::IDENTITIES_ANSWER));
    assert_eq!(r2.first(), Some(&wire::IDENTITIES_ANSWER));
    assert!(
        String::from_utf8_lossy(&first_listed_key_blob(&r1)).contains("remote-key-asus"),
        "p1 should get asus's key"
    );
    assert!(
        String::from_utf8_lossy(&first_listed_key_blob(&r2)).contains("remote-key-asus"),
        "p2 should wait for the slot and get asus's key"
    );
}

/// Every test, named as its function is.
fn tests() -> Vec<(&'static str, fn())> {
    macro_rules! named {
        ($($test:ident),* $(,)?) => {
            vec![$((stringify!($test), $test as fn())),*]
        };
    }
    named![
        caller_command_line_with_control_chars_is_escaped,
        huge_caller_argv_is_capped_and_the_pin_fetch_still_fits,
        unverified_caller_command_line_is_not_shown,
        local_login_card_shows_the_callers_ssh_command_line,
        two_local_logins_queue_not_refused,
        verified_ssh_caller,
        ssh_with_a_plain_config_file_verified,
        non_ssh_caller_unverified_and_pin_key_refused,
        ssh_with_security_key_provider_override_unverified,
        plain_publickey_login_shows_reported_destination,
        hostbound_login_shows_verified_destination,
        login_not_in_key_logins_refused_without_card,
        approval_on_local_socket_refused,
        listing_offers_login_keys_only,
        loader_variables_make_a_caller_unverified,
        a_reported_alias_is_matched_as_its_host,
        a_locked_seat_relays_to_the_one_connected_seat_and_it_signs,
        a_seat_that_refuses_gives_byte_28,
        no_connected_seat_fails_as_a_locked_seat_does,
        the_first_answer_decides_and_the_slow_seat_is_shut,
        a_plain_publickey_login_is_not_relayed,
        a_choice_relays_even_when_this_seat_could_sign,
        a_chosen_seat_that_is_not_connected_fails_with_no_local_sign,
        an_unplugged_key_relays_after_the_turn_is_released,
        an_unplugged_key_with_no_connected_seat_fails_as_before,
        an_unlocked_seat_with_the_key_plugged_and_no_choice_signs_locally,
        an_unverified_caller_is_not_relayed,
        two_distinct_binds_arrive_in_order_before_the_sign_request,
        a_repeated_bind_is_sent_once,
        a_failed_bind_means_nothing_is_relayed,
        a_local_ssh_that_goes_away_withdraws_the_relay,
        no_answer_by_the_deadline_fails_and_shuts_every_seat,
        every_seat_dropping_out_fails,
        the_local_cap_refuses_an_extra_relay,
        a_caller_that_cannot_be_placed_fails_with_no_local_sign,
        forwarded_approval_with_choice_relays_identities_and_signs,
        forwarded_approval_with_disconnected_choice_fails_closed,
        forwarded_approval_refused_by_chosen_seat_returns_byte_28,
        forwarded_approval_without_choice_never_relays_even_when_locked,
        forwarded_approval_withdrawn_shuts_chosen_seat,
        forwarded_login_with_choice_relays_and_replays_binds,
        forwarded_login_without_choice_never_relays_even_when_locked,
        concurrent_forwarded_identity_relay_is_refused,
        forwarded_approval_with_huge_expiry_is_capped_not_panicking,
        forwarded_relay_holds_forwarded_cap_and_refuses_second_request,
        forwarded_choice_error_and_unverified_peer_do_not_leak_or_relay,
        forwarded_identities_remote_hangup_fails_closed,
        withdrawn_forwarded_identity_relay_releases_slot_promptly,
        concurrent_forwarded_identity_relay_waits_and_succeeds,
    ]
}

fn main() {
    if let Some(socket) = std::env::var_os(PEER_SOCKET) {
        relay(&socket);
        return;
    }
    let tests = tests();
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
