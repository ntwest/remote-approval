//! The PIN channel: from the card to the key service and on to the key, nowhere else. Every
//! test runs on the fake authenticator; no security key is touched.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use approval_msg::{Challenge, encode};
use card_client::{Card, CardState, Shell};
use fido::{FidoError, PinBuf};
use seat_agent_proxy::auth::Authenticator;
use seat_agent_proxy::pin::{PinChannel, PinPeers};
use seat_agent_proxy::testkit::{FakeAuthenticator, enrolled, enrolled_found_by};
use seat_agent_proxy::{Deps, Limits, LockState, SeatQueue, Turn, serve};
use trust::testkit::SoftSkKey;

/// The fake key's PIN, and wrong ones. Distinct enough never to appear by chance in a log.
const PIN: &str = "pin-7319-zq";
const WRONG: &str = "wrong-PIN-x8";
const WRONG2: &str = "wrong-PIN-y9";
const OVERSIZED: &str = "oversized-pin-oversized-pin-oversized-pin-oversized-pin-oversize";

const DEV: &str = "/dev/fake-key-0";

/// The helper's process name.
const CARD_PIN: &str = "card-pin";

/// Every log line from every test in this binary.
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn log(line: &str) {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(line.to_owned());
}

fn logged(what: &str) -> bool {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|l| l.contains(what))
}

/// Names this process `comm`, as the kernel lists it in `/proc/<pid>/stat`. The name belongs
/// to the process's first thread; writing `/proc/<pid>/comm` sets it from any thread.
fn name_process(comm: &str) {
    let pid = std::process::id();
    std::fs::write(format!("/proc/{pid}/comm"), comm).expect("sets the process name");
}

/// Names this process as the card helper, once, for the tests that connect from it.
fn play_card_helper() {
    static NAMED: std::sync::Once = std::sync::Once::new();
    NAMED.call_once(|| name_process(CARD_PIN));
}

/// This test binary as the card helper and whatever started it as the desktop shell: a
/// connection from this process passes the service's peer check.
fn this_process_peers() -> PinPeers {
    play_card_helper();
    let parent = rustix::process::getppid().expect("a parent");
    PinPeers {
        shell: std::fs::read_link(format!("/proc/{}/exe", parent.as_raw_nonzero()))
            .expect("parent exe"),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn challenge() -> Vec<u8> {
    challenge_with(vec!["/usr/bin/true PIN-TEST".to_owned()])
}

fn challenge_with(argv: Vec<String>) -> Vec<u8> {
    encode(&Challenge {
        host_key_fingerprint: "SHA256:x".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv,
        reported_chain: vec![],
        nonce: [2; 32],
        expires_unix: now() + 25,
    })
    .expect("encodes")
}

/// The plugin: reports every shown card on screen, records payloads.
#[derive(Default)]
struct FakeShell {
    seen: Mutex<Vec<serde_json::Value>>,
}

impl Shell for FakeShell {
    fn summon(&self, payload: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(payload).expect("json");
        if v["action"] == "show"
            && let Some(reply) = v["reply"].as_str()
        {
            write_reply(reply, "SHOWN");
        }
        self.seen.lock().expect("seen").push(v);
        true
    }
}

fn write_reply(fifo: &str, line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(fifo) {
        let _ = f.write_all(format!("{line}\n").as_bytes());
    }
}

struct FakeLock(AtomicBool);
impl LockState for FakeLock {
    fn locked(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct FreeQueue;
struct FreeTurn;
impl Turn for FreeTurn {}
impl SeatQueue for FreeQueue {
    fn take(&self, _: &str, _: Instant, _: &dyn Fn() -> bool) -> Option<Box<dyn Turn>> {
        Some(Box::new(FreeTurn))
    }
}

struct Rig {
    _tmp: tempfile::TempDir,
    proxy: PathBuf,
    shell: Arc<FakeShell>,
    lock: Arc<FakeLock>,
    key: SoftSkKey,
    auth: Arc<FakeAuthenticator>,
    /// Desktop notifications: title and body.
    notes: Arc<Mutex<Vec<(String, String)>>>,
}

/// A service whose one listed key needs its PIN and a touch, with the PIN [`PIN`], and whose
/// cards wait `card_secs`.
fn rig(peers: PinPeers, card_secs: u64) -> Rig {
    rig_with(
        peers,
        Limits {
            total: 4,
            local_total: 8,
            card_secs,
            pin_card_secs: card_secs,
            connections: 16,
            hello_secs: 30,
        },
    )
}

fn rig_with(peers: PinPeers, limits: Limits) -> Rig {
    let tmp = tempfile::tempdir().expect("tmp");
    let proxy = tmp.path().join("seat.sock");
    let key = SoftSkKey::generate();
    let auth = Arc::new(FakeAuthenticator::new());
    // A PIN key hides from the probe, so the device also holds the touch key that finds it.
    let touch = SoftSkKey::generate();
    auth.plug(DEV, &[key.clone(), touch.clone()]);
    auth.set_pin(Some(PIN));
    let shell = Arc::new(FakeShell::default());
    let lock = Arc::new(FakeLock(AtomicBool::new(false)));
    let notes: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let note_list = Arc::clone(&notes);
    let listener = UnixListener::bind(&proxy).expect("bind");
    let deps = Deps {
        auth: auth.clone(),
        keys: Arc::new(RwLock::new(vec![enrolled_found_by(&key, 0x05, &touch)])),
        runtime_dir: tmp.path().to_owned(),
        hosts: Arc::default(),
        known_hosts: tmp.path().join("known_hosts"),
        shell: shell.clone(),
        queue: Arc::new(FreeQueue),
        lock: lock.clone(),
        log,
        notify: Arc::new(move |title: &str, body: &str| {
            note_list
                .lock()
                .expect("notes")
                .push((title.to_owned(), body.to_owned()));
        }),
        clear_notice: Arc::new(|| {}),
        pin_peers: peers,
        ssh_exe: PathBuf::from("/nonexistent/ssh"),
        relay: None,
    };
    std::thread::spawn(move || serve(&listener, deps, limits));
    Rig {
        _tmp: tmp,
        proxy,
        shell,
        lock,
        key,
        auth,
        notes,
    }
}

impl Rig {
    /// Sends an approval sign request; the thread answers with the proxy's reply.
    fn ask(&self) -> JoinHandle<Vec<u8>> {
        self.ask_challenge(&challenge())
    }

    fn ask_challenge(&self, challenge: &[u8]) -> JoinHandle<Vec<u8>> {
        let mut body = Vec::new();
        wire::put_string(&mut body, &self.key.public().to_bytes().expect("blob")).expect("put");
        wire::put_string(&mut body, challenge).expect("put");
        body.extend_from_slice(&0u32.to_be_bytes());
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let s = UnixStream::connect(proxy).expect("connect");
            wire::exchange(
                &s,
                wire::SIGN_REQUEST,
                &body,
                Instant::now() + Duration::from_secs(30),
            )
            .expect("reply")
        })
    }

    fn shows(&self) -> Vec<serde_json::Value> {
        self.shell
            .seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|v| v["action"] == "show")
            .cloned()
            .collect()
    }

    /// The `n`th PIN socket a card was shown with (from 0), once it is there.
    fn pin_card(&self, n: usize) -> serde_json::Value {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let mut sockets: Vec<serde_json::Value> = Vec::new();
            for v in self.shows() {
                if v["state"] == "pin" && !sockets.iter().any(|s| s["pinSocket"] == v["pinSocket"])
                {
                    sockets.push(v);
                }
            }
            if let Some(v) = sockets.into_iter().nth(n) {
                return v;
            }
            assert!(Instant::now() < until, "no PIN card {n}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn last_show(&self) -> serde_json::Value {
        self.shows().pop().expect("a card")
    }
}

fn socket_of(card: &serde_json::Value) -> PathBuf {
    PathBuf::from(card["pinSocket"].as_str().expect("pinSocket"))
}

/// The card helper's `fetch`, from this process: the text, or `None` if refused.
fn fetch(socket: &Path) -> Option<String> {
    let mut s = UnixStream::connect(socket).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.write_all(b"FETCH\n").ok()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).ok()?;
    line.ends_with('\n').then_some(line)
}

/// The card helper's `send`, from this process: whether the service took the PIN.
fn send_pin(socket: &Path, pin: &str) -> bool {
    let Ok(mut s) = UnixStream::connect(socket) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if s.write_all(format!("PIN\n{pin}\n").as_bytes()).is_err() {
        return false;
    }
    let mut reply = Vec::new();
    let _ = s.read_to_end(&mut reply);
    reply == b"OK\n"
}

fn rows_have(card: &serde_json::Value, text: &str) -> bool {
    card["rows"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|r| r["value"] == text))
}

fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
    let until = Instant::now() + limit;
    while Instant::now() < until {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    done()
}

#[test]
fn a_withdrawn_request_at_the_pin_card_tells_the_owner() {
    let r = rig(this_process_peers(), 5);
    let mut body = vec![wire::SIGN_REQUEST];
    wire::put_string(&mut body, &r.key.public().to_bytes().expect("blob")).expect("put");
    wire::put_string(&mut body, &challenge()).expect("put");
    body.extend_from_slice(&0u32.to_be_bytes());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    wire::write_message(&s, &body).expect("send");
    let _ = r.pin_card(0);
    drop(s);
    assert!(
        within(Duration::from_secs(2), || r
            .notes
            .lock()
            .expect("notes")
            .len()
            == 1),
        "the owner is told"
    );
    std::thread::sleep(Duration::from_millis(300));
    let notes = r.notes.lock().expect("notes");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].0, "Login gave up before the touch", "{notes:?}");
    assert!(
        notes[0].1.contains("'/usr/bin/true PIN-TEST'")
            && notes[0].1.contains("a touch now does nothing"),
        "{notes:?}"
    );
    assert_eq!(r.auth.signs(DEV), 0, "the key was never asked");
}

#[test]
fn pin_from_the_card_signs() {
    let r = rig(this_process_peers(), 5);
    let reply = r.ask();
    let card = r.pin_card(0);
    assert_eq!(card["pinTries"], 8, "tries asked before the card");
    assert_eq!(
        card["look"], "remote-approval",
        "the PIN card looks like an approval"
    );
    assert!(
        card.get("pinHelper").is_none(),
        "the card picks its own helper"
    );
    let socket = socket_of(&card);
    let name = socket.file_name().and_then(|n| n.to_str()).expect("name");
    let key = name.strip_suffix(".sock").expect(".sock");
    assert!((8..=64).contains(&key.len()), "{key}");
    assert!(
        key.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    );
    let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(mode(socket.parent().expect("dir")), 0o700);

    let text: serde_json::Value =
        serde_json::from_str(&fetch(&socket).expect("fetched")).expect("json");
    assert_eq!(
        text["title"], card["title"],
        "the card's text over the channel"
    );
    assert!(send_pin(&socket, PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    assert_eq!(r.auth.signs(DEV), 1);
    assert!(!socket.exists(), "socket removed");
}

/// Seconds from now to a card's deadline.
fn deadline_in(card: &serde_json::Value) -> u64 {
    card["deadlineUnix"]
        .as_u64()
        .expect("deadlineUnix")
        .saturating_sub(now())
}

#[test]
fn a_pin_key_card_waits_longer_than_a_touch_key_card() {
    let r = rig_with(
        this_process_peers(),
        Limits {
            card_secs: 2,
            pin_card_secs: 9,
            ..Limits::default()
        },
    );
    let reply = r.ask();
    let card = r.pin_card(0);
    // The PIN key's own deadline, rounded up by at most a second, not the touch key's.
    assert!((8..=10).contains(&deadline_in(&card)), "{card}");
    assert!(send_pin(&socket_of(&card), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

#[test]
fn a_pin_key_card_never_outlives_its_challenge() {
    // The challenge expires 25 s from now; the PIN key's card would wait 40.
    let r = rig_with(
        this_process_peers(),
        Limits {
            pin_card_secs: 40,
            ..Limits::default()
        },
    );
    let reply = r.ask();
    let card = r.pin_card(0);
    assert!((24..=26).contains(&deadline_in(&card)), "{card}");
    assert!(send_pin(&socket_of(&card), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

/// The forwarded request's command is the far host's text: the card's fetched text, which
/// card-pin reads through a 64 KiB limit, stays under it however long the argv is.
#[test]
fn a_huge_forwarded_argv_is_cleaned_once_with_its_true_count() {
    play_card_helper();
    let r = rig(this_process_peers(), 5);
    // 15 arguments of 4000 characters: 60 KB, the most the wire's 64 KiB message limit carries,
    // each argument within the message's own limit. Command is on the card twice (box and row).
    let argv = vec!["x".repeat(4000); 15];
    let reply = r.ask_challenge(&challenge_with(argv));
    let card = r.pin_card(0);
    let text = fetch(&socket_of(&card)).expect("fetched");
    assert!(text.len() < 64 * 1024, "{}", text.len());
    let text: serde_json::Value = serde_json::from_str(&text).expect("json");
    let command = text["command"].as_str().expect("command");
    // The final text, cleaned once: 512 characters, then one marker counted on the original argv
    // (15 x 4000 characters and 14 spaces). The plugin keeps it whole.
    assert_eq!(
        command,
        format!("{}… 59502 more characters", "x".repeat(512)),
        "{command}"
    );
    assert_eq!(
        text["rows"].to_string().matches("more characters").count(),
        1
    );
    assert!(send_pin(&socket_of(&card), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

/// `reported_chain` is the far host's text too. Ten strings of quotes fit the agent's 64 KiB
/// message and, once JSON escapes each quote, pass card-pin's 64 KiB read unless the row is capped.
#[test]
fn a_long_reported_chain_stays_inside_the_pin_fetch() {
    play_card_helper();
    let r = rig(this_process_peers(), 5);
    let chain = vec!["\"".repeat(4096); 10];
    let bytes = encode(&Challenge {
        host_key_fingerprint: "SHA256:x".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned()],
        reported_chain: chain,
        nonce: [2; 32],
        expires_unix: now() + 25,
    })
    .expect("encodes");
    assert!(bytes.len() < 60 * 1024, "{}", bytes.len());
    let reply = r.ask_challenge(&bytes);
    let card = r.pin_card(0);
    let text = fetch(&socket_of(&card)).expect("fetched");
    assert!(text.len() < 64 * 1024, "{}", text.len());
    let text: serde_json::Value = serde_json::from_str(&text).expect("json");
    let asked = text["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == "Asked by")
        .expect("Asked by");
    // 10 x 4096 quotes and 9 joins of " ← " (3 characters each): 40987, then the 512 cap.
    assert_eq!(
        asked["value"].as_str().expect("value"),
        format!("{}… 40475 more characters", "\"".repeat(512))
    );
    assert!(send_pin(&socket_of(&card), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

#[test]
fn wrong_shell_refused() {
    play_card_helper();
    let peers = PinPeers {
        shell: PathBuf::from("/nonexistent/quickshell"),
    };
    let r = rig(peers, 2);
    let reply = r.ask();
    let socket = socket_of(&r.pin_card(0));
    assert!(!send_pin(&socket, PIN));
    assert!(logged("not started by the desktop shell"));
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
    assert_eq!(r.auth.signs(DEV), 0);
}

/// A channel in `dir`, open for 5 s, with the test text.
fn channel(dir: &Path, peers: &PinPeers) -> PinChannel {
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
    PinChannel::open(dir, "test-key-0001", &card, peers, log).expect("opens")
}

#[test]
fn second_pin_refused() {
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &this_process_peers());
    let socket = ch.path().to_owned();
    let client = std::thread::spawn(move || {
        let mut s = UnixStream::connect(&socket).expect("connect");
        s.write_all(format!("PIN\n{PIN}\nPIN\n{WRONG}\n").as_bytes())
            .expect("write");
        let mut reply = Vec::new();
        let _ = s.read_to_end(&mut reply);
        (reply, send_pin(&socket, WRONG2))
    });
    let pin = ch
        .take(Instant::now() + Duration::from_secs(5), &|| true)
        .expect("the first PIN");
    assert_eq!(pin.expose(), PIN.as_bytes());
    let (reply, second) = client.join().expect("client");
    assert_eq!(reply, b"OK\n");
    assert!(!second, "a second connection gets nowhere");
    let start = Instant::now();
    assert!(
        ch.take(Instant::now() + Duration::from_secs(2), &|| true)
            .is_none(),
        "one PIN per channel"
    );
    assert!(start.elapsed() < Duration::from_millis(500));
    assert!(!ch.path().exists());
}

#[test]
fn oversized_pin_refused() {
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &this_process_peers());
    let socket = ch.path().to_owned();
    let client = std::thread::spawn(move || {
        let refused = !send_pin(&socket, OVERSIZED);
        let mut garbage = UnixStream::connect(&socket).expect("connect");
        garbage.write_all(b"HELLO-THERE\n").expect("write");
        let mut out = Vec::new();
        let _ = garbage.read_to_end(&mut out);
        (refused, out.is_empty(), send_pin(&socket, PIN))
    });
    let pin = ch.take(Instant::now() + Duration::from_secs(5), &|| true);
    let (refused, garbage_closed, then_ok) = client.join().expect("client");
    assert!(refused, "64 bytes is no PIN");
    assert!(garbage_closed, "a message outside the protocol closes");
    assert!(then_ok);
    assert_eq!(pin.expect("the good PIN").expose(), PIN.as_bytes());
    assert!(logged(
        "PIN channel: refused a PIN: PIN longer than 63 bytes"
    ));
    assert!(logged(
        "PIN channel: closed a connection: a message outside the protocol"
    ));
}

#[test]
fn closed_card_refuses_pin() {
    let r = rig(this_process_peers(), 5);
    let reply = r.ask();
    let card = r.pin_card(0);
    let socket = socket_of(&card);
    write_reply(card["reply"].as_str().expect("reply"), "CLOSED");
    assert!(within(Duration::from_secs(2), || !socket.exists()));
    assert!(!send_pin(&socket, PIN));
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
    assert_eq!(r.auth.signs(DEV), 0);

    // Escape on the PIN card is the owner's no.
    let reply = r.ask();
    let card = r.pin_card(1);
    write_reply(card["reply"].as_str().expect("reply"), "CANCEL");
    assert_eq!(reply.join().expect("reply"), vec![wire::REFUSED_BY_OWNER]);
    assert!(!socket_of(&card).exists());
}

#[test]
fn lock_during_pin_entry_discards_pin() {
    let r = rig(this_process_peers(), 5);
    let reply = r.ask();
    let socket = socket_of(&r.pin_card(0));
    assert!(fetch(&socket).is_some());
    r.lock.0.store(true, Ordering::SeqCst);
    assert!(within(Duration::from_secs(2), || !socket.exists()));
    assert!(!send_pin(&socket, PIN));
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
    assert_eq!(r.auth.signs(DEV), 0);
    assert_eq!(r.last_show()["state"], "pin", "no touch asked");

    // On the channel itself: the PIN is already waiting on an accepted connection when the
    // seat locks, after the first look; it is never taken.
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &this_process_peers());
    let mut s = UnixStream::connect(ch.path()).expect("connect");
    s.write_all(format!("PIN\n{PIN}\n").as_bytes())
        .expect("write");
    let looks = std::cell::Cell::new(0);
    let got = ch.take(Instant::now() + Duration::from_secs(3), &|| {
        looks.set(looks.get() + 1);
        looks.get() == 1
    });
    assert!(got.is_none());
    assert!(looks.get() >= 2, "the lock was seen at the PIN");
    assert!(logged(
        "a PIN came after the request ended, and was discarded"
    ));
    drop(ch);
    let mut reply = Vec::new();
    let _ = s.read_to_end(&mut reply);
    assert!(reply.is_empty(), "no OK");
}

#[test]
fn shell_restart_ends_the_request_and_removes_socket() {
    // The shell fetched the card, then went away: nothing answers on the card any more.
    let r = rig(this_process_peers(), 2);
    let start = Instant::now();
    let reply = r.ask();
    let socket = socket_of(&r.pin_card(0));
    assert!(fetch(&socket).is_some());
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "ended by the deadline"
    );
    assert!(!socket.exists());
    assert!(!send_pin(&socket, PIN));
    assert_eq!(r.auth.signs(DEV), 0);
}

#[test]
fn a_new_shell_cannot_send_to_the_old_shells_card() {
    // Children of this test process play the card helper; this process plays the shell.
    let exe = std::env::current_exe().expect("exe");
    let peers = PinPeers { shell: exe };
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &peers);
    let socket = ch.path().to_owned();
    let client = std::thread::spawn(move || {
        let fetched = helper(&socket, "fetch");
        // A process this one started, so its card helper's parent is another "shell".
        let other_shell = helper(&socket, "relay");
        let same_shell = helper(&socket, "send");
        (fetched, other_shell, same_shell)
    });
    let pin = ch.take(Instant::now() + Duration::from_secs(20), &|| true);
    let (fetched, other_shell, same_shell) = client.join().expect("client");
    assert!(fetched, "the first shell's helper fetches");
    assert!(!other_shell, "another shell's helper is refused");
    assert!(same_shell, "the first shell's next helper sends");
    assert_eq!(pin.expect("pin").expose(), PIN.as_bytes());
    assert!(logged("not the shell that first used this card"));
}

#[test]
fn peer_with_other_comm_is_refused() {
    // Everything but the process name is right: this user, started by the "shell" (this
    // process), and so the program file is this test binary's too.
    let exe = std::env::current_exe().expect("exe");
    let peers = PinPeers { shell: exe };
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &peers);
    let socket = ch.path().to_owned();
    let client = std::thread::spawn(move || {
        (
            helper_named(&socket, "fetch", "not-card-pin"),
            helper_named(&socket, "send", "card-pin-x"),
            helper(&socket, "send"),
        )
    });
    let pin = ch.take(Instant::now() + Duration::from_secs(20), &|| true);
    let (other, longer, card_pin) = client.join().expect("client");
    assert!(!other, "another name is refused");
    assert!(!longer, "a name that only starts with card-pin is refused");
    assert!(card_pin, "the right name sends");
    assert_eq!(pin.expect("pin").expose(), PIN.as_bytes());
    assert!(logged("not the card helper"));
}

/// Runs this test binary as a card helper doing `role` on `socket`; whether it succeeded.
fn helper(socket: &Path, role: &str) -> bool {
    helper_named(socket, role, CARD_PIN)
}

/// [`helper`], with the process named `comm`.
fn helper_named(socket: &Path, role: &str, comm: &str) -> bool {
    std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "helper_process",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PIN_TEST_ROLE", role)
        .env("PIN_TEST_COMM", comm)
        .env("PIN_TEST_SOCKET", socket)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Not a test of its own: the body of [`helper`]'s child processes.
#[test]
fn helper_process() {
    let (Some(role), Some(socket)) = (
        std::env::var_os("PIN_TEST_ROLE"),
        std::env::var_os("PIN_TEST_SOCKET"),
    ) else {
        return;
    };
    let socket = PathBuf::from(socket);
    name_process(&std::env::var("PIN_TEST_COMM").unwrap_or_else(|_| CARD_PIN.to_owned()));
    let ok = match role.to_str() {
        Some("fetch") => fetch(&socket).is_some(),
        Some("send") => send_pin(&socket, PIN),
        Some("relay") => helper(&socket, "send"),
        _ => false,
    };
    std::process::exit(i32::from(!ok));
}

/// Sends `pin` on the `n`th PIN card and returns the card shown next.
fn enter(r: &Rig, n: usize, pin: &str) -> serde_json::Value {
    let socket = socket_of(&r.pin_card(n));
    assert!(send_pin(&socket, pin), "the service takes PIN {n}");
    assert!(within(Duration::from_secs(2), || !socket.exists()));
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let last = r.last_show();
        if last["state"] == "error" || (last["state"] == "pin" && socket_of(&last) != socket) {
            return last;
        }
        assert!(Instant::now() < until, "no card after PIN {n}: {last}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn wrong_pin_with_tries_left_asks_again_within_the_deadline() {
    let r = rig(this_process_peers(), 6);
    let reply = r.ask();
    let first = r.pin_card(0);
    let next = enter(&r, 0, WRONG);
    assert_eq!(next["state"], "pin");
    assert_eq!(next["pinTries"], 7);
    assert!(rows_have(&next, "Wrong PIN, 7 tries left"), "{next}");
    assert_eq!(next["deadlineUnix"], first["deadlineUnix"], "same deadline");
    let text = fetch(&socket_of(&next)).expect("text");
    assert!(
        text.contains("Wrong PIN, 7 tries left"),
        "the text says why"
    );
    assert!(send_pin(&socket_of(&next), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

/// The state of every card payload shown or updated so far, in order.
fn states(r: &Rig) -> Vec<String> {
    r.shows()
        .iter()
        .map(|v| v["state"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[test]
fn wrong_pin_never_shows_the_touch_state() {
    let r = rig(this_process_peers(), 6);
    let reply = r.ask();
    let next = enter(&r, 0, WRONG);
    assert!(rows_have(&next, "Wrong PIN, 7 tries left"), "{next}");
    assert!(
        !states(&r).iter().any(|s| s == "touch"),
        "the key icon showed for a wrong PIN: {:?}",
        states(&r)
    );
    assert_eq!(r.auth.signs(DEV), 0, "a wrong PIN never reaches the sign");
    assert_eq!(r.auth.calls(), ["check_pin"]);
    assert!(send_pin(&socket_of(&next), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

#[test]
fn right_pin_shows_touch_only_after_the_check() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_check_delay(Duration::from_millis(600));
    let reply = r.ask();
    assert!(send_pin(&socket_of(&r.pin_card(0)), PIN));
    // Mid-check: the card still says the PIN is being checked, and no sign has started.
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(states(&r).last().map(String::as_str), Some("pin"));
    assert!(!states(&r).iter().any(|s| s == "touch"), "{:?}", states(&r));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    let states = states(&r);
    let pin = states.iter().position(|s| s == "pin").expect("pin card");
    let touch = states
        .iter()
        .position(|s| s == "touch")
        .expect("touch card");
    assert!(pin < touch, "{states:?}");
    assert_eq!(r.auth.calls(), ["check_pin", "sign"]);
}

#[test]
fn key_without_credman_still_signs() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_credman(false);
    let reply = r.ask();
    assert!(send_pin(&socket_of(&r.pin_card(0)), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    assert!(states(&r).iter().any(|s| s == "touch"), "{:?}", states(&r));
    assert_eq!(r.auth.calls(), ["check_pin", "sign"]);
}

#[test]
fn key_without_credman_option_skips_check_without_spending_a_try() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_credman(false);
    r.auth.set_retries(DEV, 5);
    let wrong = PinBuf::from_reader(&mut WRONG.as_bytes()).expect("pin");
    assert_eq!(r.auth.check_pin(DEV, &wrong), Err(FidoError::CouldNotCheck));
    assert_eq!(r.auth.retries(DEV), Ok(5), "no try spent");
    let reply = r.ask();
    assert!(send_pin(&socket_of(&r.pin_card(0)), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    assert_eq!(r.auth.signs(DEV), 1);
}

#[test]
fn check_error_other_than_pin_falls_back_to_sign() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_check_error(Some(FidoError::CouldNotCheck));
    let reply = r.ask();
    assert!(send_pin(&socket_of(&r.pin_card(0)), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    let states = states(&r);
    let touch = states
        .iter()
        .position(|s| s == "touch")
        .expect("touch card");
    assert!(touch > 0, "{states:?}");
    assert_eq!(r.auth.calls(), ["check_pin", "sign"]);
    assert_eq!(r.auth.retries(DEV), Ok(8));
}

#[test]
fn check_pin_wrong_pin_costs_one_try() {
    let r = rig(this_process_peers(), 6);
    let reply = r.ask();
    let next = enter(&r, 0, WRONG);
    assert_eq!(next["pinTries"], 7);
    assert_eq!(r.auth.retries(DEV), Ok(7), "one try gone, not two");
    assert!(send_pin(&socket_of(&next), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    assert_eq!(r.auth.retries(DEV), Ok(8), "a right PIN restores them");
}

#[test]
fn wrong_pin_with_one_try_left_warns() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_retries(DEV, 2);
    let reply = r.ask();
    assert_eq!(r.pin_card(0)["pinTries"], 2);
    let next = enter(&r, 0, WRONG);
    assert_eq!(next["pinTries"], 1);
    assert!(rows_have(
        &next,
        "Wrong PIN. One try left: a wrong PIN now blocks the key"
    ));
    assert!(send_pin(&socket_of(&next), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
}

#[test]
fn three_wrong_pins_in_a_row_ask_for_a_replug() {
    let r = rig(this_process_peers(), 8);
    let reply = r.ask();
    enter(&r, 0, WRONG);
    enter(&r, 1, WRONG2);
    let last = enter(&r, 2, WRONG);
    assert_eq!(last["state"], "error");
    assert!(rows_have(&last, "Unplug and replug the key to try again"));
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
}

#[test]
fn an_unknown_pin_try_count_opens_no_pin_card() {
    let r = rig(this_process_peers(), 2);
    r.auth.set_retries_error(Some(FidoError::Timeout));
    let reply = r.ask();
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
    assert!(
        r.shows().iter().all(|card| card["state"] != "pin"),
        "no PIN card: {:?}",
        r.shows()
    );
    assert_eq!(r.auth.signs(DEV), 0, "the key is not asked");
}

#[test]
fn a_blocked_pin_refuses_without_retry() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_retries(DEV, 1);
    let reply = r.ask();
    let last = enter(&r, 0, WRONG);
    assert_eq!(last["state"], "error");
    let blocked =
        "This key's PIN is blocked. Only a FIDO reset, which erases its credentials, unblocks it.";
    assert!(rows_have(&last, blocked));
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);

    // Already blocked: no PIN field at all, and the key is never asked to sign.
    let signs = r.auth.signs(DEV);
    let reply = r.ask();
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
    let last = r.last_show();
    assert_eq!(last["state"], "error");
    assert!(rows_have(&last, blocked));
    assert_eq!(r.auth.signs(DEV), signs);
}

#[test]
fn a_key_with_no_pin_set_refuses() {
    let r = rig(this_process_peers(), 6);
    r.auth.set_pin(None);
    let reply = r.ask();
    let last = enter(&r, 0, PIN);
    assert_eq!(last["state"], "error");
    assert!(rows_have(&last, "This key has no PIN set"));
    assert_eq!(reply.join().expect("reply"), vec![wire::FAILURE]);
}

#[test]
fn fake_key_blocks_pin_auth_after_three_wrong_in_a_row() {
    let soft = SoftSkKey::generate();
    let fake = FakeAuthenticator::new();
    fake.plug(DEV, std::slice::from_ref(&soft));
    let key = enrolled(&soft, 0x04);
    let pin = |p: &str| PinBuf::from_reader(&mut p.as_bytes()).expect("pin");
    let sign = |p: &str| fake.sign(DEV, &key, b"data", Some(&pin(p))).map(|_| ());
    assert_eq!(sign("0000"), Err(FidoError::PinInvalid));
    assert_eq!(sign("0000"), Err(FidoError::PinInvalid));
    assert_eq!(sign("1234"), Ok(()), "a right PIN resets the run");
    assert_eq!(sign("0000"), Err(FidoError::PinInvalid));
    assert_eq!(sign("0000"), Err(FidoError::PinInvalid));
    assert_eq!(sign("0000"), Err(FidoError::PinAuthBlocked));
    assert_eq!(
        sign("1234"),
        Err(FidoError::PinAuthBlocked),
        "until replugged"
    );
    fake.plug(DEV, std::slice::from_ref(&soft));
    assert_eq!(sign("1234"), Ok(()));
}

#[test]
fn pin_never_logged() {
    // A full run of its own, with a wrong PIN, an oversized one and the right one, on top of
    // whatever the other tests in this binary have logged so far.
    let r = rig(this_process_peers(), 6);
    let reply = r.ask();
    let socket = socket_of(&r.pin_card(0));
    assert!(!send_pin(&socket, OVERSIZED));
    enter(&r, 0, WRONG);
    assert!(send_pin(&socket_of(&r.pin_card(1)), PIN));
    assert_eq!(reply.join().expect("reply")[0], wire::SIGN_RESPONSE);
    let payloads = r.shell.seen.lock().expect("seen").clone();
    for pin in [PIN, WRONG, WRONG2, OVERSIZED] {
        assert!(!logged(pin), "PIN in the log");
        assert!(
            !payloads.iter().any(|p| p.to_string().contains(pin)),
            "PIN in a card payload"
        );
    }
}

#[test]
fn a_pin_finished_after_the_deadline_is_discarded() {
    // An accepted helper trickles the PIN a byte at a time, finishing after the deadline.
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &this_process_peers());
    let path = ch.path().to_owned();
    let client = std::thread::spawn(move || {
        let mut s = UnixStream::connect(&path).expect("connect");
        s.write_all(b"PIN\n").expect("write");
        for b in format!("{PIN}\n").bytes() {
            std::thread::sleep(Duration::from_millis(120));
            if s.write_all(&[b]).is_err() {
                break;
            }
        }
        let mut reply = Vec::new();
        let _ = s.read_to_end(&mut reply);
        reply
    });
    let start = Instant::now();
    let got = ch.take(start + Duration::from_millis(500), &|| true);
    assert!(got.is_none(), "no PIN after the deadline");
    assert!(
        start.elapsed() < Duration::from_millis(800),
        "take ended at the deadline, not when the helper finished: {:?}",
        start.elapsed()
    );
    drop(ch);
    assert_eq!(client.join().expect("client"), b"", "no OK");
}

#[test]
fn repeated_fetch_cannot_hold_take_past_the_deadline() {
    let tmp = tempfile::tempdir().expect("tmp");
    let ch = channel(tmp.path(), &this_process_peers());
    let path = ch.path().to_owned();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_there = Arc::clone(&stop);
    let client = std::thread::spawn(move || {
        let mut s = UnixStream::connect(&path).expect("connect");
        let mut fetched = 0;
        while !stop_there.load(Ordering::SeqCst) {
            if s.write_all(b"FETCH\n").is_err() {
                break;
            }
            fetched += 1;
            std::thread::sleep(Duration::from_millis(100));
        }
        fetched
    });
    let start = Instant::now();
    let got = ch.take(start + Duration::from_millis(500), &|| true);
    let took = start.elapsed();
    stop.store(true, Ordering::SeqCst);
    drop(ch);
    let fetched = client.join().expect("client");
    assert!(got.is_none());
    assert!(fetched >= 2, "the helper was served: {fetched}");
    assert!(
        took < Duration::from_millis(800),
        "take ended at the deadline: {took:?}"
    );
}
