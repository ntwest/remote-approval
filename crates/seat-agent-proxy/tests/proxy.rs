use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use approval_msg::{Challenge, encode};
use card_client::Shell;
use seat_agent_proxy::{Deps, Limits, LockState, SeatQueue, Turn, serve};
use trust::testkit::SoftSkKey;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn challenge(fp: &str) -> Vec<u8> {
    encode(&Challenge {
        host_key_fingerprint: fp.to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true APPROVE-1".to_owned()],
        reported_chain: vec!["bash".to_owned(), "codex".to_owned()],
        nonce: [2; 32],
        expires_unix: now() + 25,
    })
    .expect("encodes")
}

/// Answers each `show` by writing `answer` into its FIFO after `delay`; records payloads.
struct FakeShell {
    answer: Mutex<Option<&'static str>>,
    delay: Duration,
    seen: Mutex<Vec<serde_json::Value>>,
}

impl Shell for FakeShell {
    fn summon(&self, payload: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(payload).expect("json");
        let answer = *self.answer.lock().expect("lock");
        if v["action"] == "show"
            && v["state"] == "touch"
            && let (Some(answer), Some(reply)) = (answer, v["reply"].as_str())
        {
            let reply = reply.to_owned();
            let delay = self.delay;
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(reply) {
                    let _ = std::io::Write::write_all(&mut f, format!("{answer}\n").as_bytes());
                }
            });
        }
        self.seen.lock().expect("lock").push(v);
        true
    }
}

struct FakeLock(AtomicBool);
impl LockState for FakeLock {
    fn locked(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct FakeQueue {
    active: Arc<AtomicUsize>,
    taken: AtomicUsize,
}
struct FakeTurn(Arc<AtomicUsize>);
impl Turn for FakeTurn {}
impl Drop for FakeTurn {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl SeatQueue for FakeQueue {
    fn take(&self, _label: &str, _deadline: Instant) -> Option<Box<dyn Turn>> {
        self.active.fetch_add(1, Ordering::SeqCst);
        self.taken.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(FakeTurn(Arc::clone(&self.active))))
    }
}

/// The dedicated agent: lists `key`, signs with touch, and counts sign requests.
fn fake_signer(s: &UnixStream, key: &SoftSkKey, signs: &AtomicUsize, touch_after: Duration) {
    while let Ok(msg) = wire::read_message(s, Instant::now() + Duration::from_secs(30)) {
        let reply = match msg.split_first() {
            Some((&11, _)) => {
                let mut out = vec![12, 0, 0, 0, 1];
                wire::put_string(&mut out, &key.public().to_bytes().expect("blob")).expect("put");
                wire::put_string(&mut out, b"test").expect("put");
                out
            }
            Some((&13, mut rest)) => {
                signs.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(touch_after);
                let _blob = wire::take_string(&mut rest).expect("blob");
                let data = wire::take_string(&mut rest).expect("data");
                let mut out = vec![14];
                wire::put_string(&mut out, &key.sign(data, 0x01)).expect("put");
                out
            }
            _ => vec![5],
        };
        if wire::write_message(s, &reply).is_err() {
            return;
        }
    }
}

struct Rig {
    _tmp: tempfile::TempDir,
    proxy: PathBuf,
    shell: Arc<FakeShell>,
    lock: Arc<FakeLock>,
    queue: Arc<FakeQueue>,
    key: SoftSkKey,
    signs: Arc<AtomicUsize>,
}

fn rig(answer: Option<&'static str>, delay_ms: u64, limits: Limits) -> Rig {
    rig_touch(answer, delay_ms, limits, Duration::from_millis(100))
}

/// `touch_after`: how long the dedicated agent takes to sign, as if waiting for a touch.
fn rig_touch(
    answer: Option<&'static str>,
    delay_ms: u64,
    limits: Limits,
    touch_after: Duration,
) -> Rig {
    let tmp = tempfile::tempdir().expect("tmp");
    let key = SoftSkKey::generate();
    // The dedicated agent, counting sign requests it receives.
    let signer = tmp.path().join("signer.sock");
    let signer_listener = UnixListener::bind(&signer).expect("bind signer");
    let signs = Arc::new(AtomicUsize::new(0));
    let agent_key = key.clone();
    let counter = Arc::clone(&signs);
    std::thread::spawn(move || {
        for s in signer_listener.incoming().flatten() {
            let k = agent_key.clone();
            let c = Arc::clone(&counter);
            std::thread::spawn(move || fake_signer(&s, &k, &c, touch_after));
        }
    });
    let shell = Arc::new(FakeShell {
        answer: Mutex::new(answer),
        delay: Duration::from_millis(delay_ms),
        seen: Mutex::default(),
    });
    let lock = Arc::new(FakeLock(AtomicBool::new(false)));
    let queue = Arc::new(FakeQueue {
        active: Arc::default(),
        taken: AtomicUsize::new(0),
    });
    let proxy = tmp.path().join("seat.sock");
    let listener = UnixListener::bind(&proxy).expect("bind proxy");
    let deps = Deps {
        signer,
        runtime_dir: tmp.path().to_owned(),
        known_hosts: tmp.path().join("known_hosts"),
        shell: shell.clone(),
        queue: queue.clone(),
        lock: lock.clone(),
        log: |_| {},
    };
    std::thread::spawn(move || serve(&listener, deps, limits));
    Rig {
        _tmp: tmp,
        proxy,
        shell,
        lock,
        queue,
        key,
        signs,
    }
}

fn limits() -> Limits {
    Limits {
        total: 4,
        card_secs: 3,
        sign_secs: 3,
    }
}

fn sign_request(key: &SoftSkKey, data: &[u8]) -> Vec<u8> {
    let mut body = vec![13];
    wire::put_string(&mut body, &key.public().to_bytes().expect("blob")).expect("put");
    wire::put_string(&mut body, data).expect("put");
    body.extend_from_slice(&0u32.to_be_bytes());
    body
}

fn ask(r: &Rig, body: &[u8]) -> Vec<u8> {
    let s = UnixStream::connect(&r.proxy).expect("connect");
    let (t, p) = body.split_first().expect("type");
    wire::exchange(&s, *t, p, Instant::now() + Duration::from_secs(10)).expect("reply")
}

fn shows(r: &Rig) -> usize {
    r.shell
        .seen
        .lock()
        .expect("lock")
        .iter()
        .filter(|v| v["action"] == "show")
        .count()
}

#[test]
fn identities_pass_through() {
    let r = rig(None, 0, limits());
    let reply = ask(&r, &[11]);
    assert_eq!(reply[0], 12);
}

#[test]
fn non_approval_sign_is_refused_without_card() {
    let r = rig(Some("APPROVE"), 0, limits());
    let mut sshsig = b"SSHSIG".to_vec();
    wire::put_string(&mut sshsig, b"file").expect("put");
    assert_eq!(ask(&r, &sign_request(&r.key, &sshsig)), vec![5]);
    assert_eq!(shows(&r), 0);
    assert_eq!(r.signs.load(Ordering::SeqCst), 0);
}

#[test]
fn locked_seat_refuses_without_card() {
    let r = rig(Some("APPROVE"), 0, limits());
    r.lock.0.store(true, Ordering::SeqCst);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
}

#[test]
fn touch_alone_approves_without_any_key_press() {
    // No answer from the card at all: the touch on the key is the approval.
    let r = rig(None, 0, limits());
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    assert_eq!(r.signs.load(Ordering::SeqCst), 1);
    let seen = r.shell.seen.lock().expect("lock");
    let first = seen.iter().find(|v| v["action"] == "show").expect("card");
    assert_eq!(
        first["state"], "touch",
        "the card asks for the touch at once"
    );
    assert_eq!(seen.last().expect("close")["action"], "close");
}

#[test]
fn cancel_before_touch_refuses_and_discards_a_late_signature() {
    // The key would sign after 1.5 s; Escape comes after 50 ms.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    let start = Instant::now();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert!(
        start.elapsed() < Duration::from_millis(1000),
        "cancel answers at once"
    );
    // The next request waits for the abandoned sign to finish, then works.
    *r.shell.answer.lock().expect("lock") = None;
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
}

#[test]
fn lock_during_card_closes_and_refuses() {
    let r = rig_touch(None, 0, limits(), Duration::from_millis(2000));
    let lock = Arc::clone(&r.lock);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        lock.0.store(true, Ordering::SeqCst);
    });
    let start = Instant::now();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert!(
        start.elapsed() < Duration::from_millis(1800),
        "refused before the touch"
    );
}

#[test]
fn fifth_concurrent_request_refused() {
    let r = Arc::new(rig_touch(
        Some("CANCEL"),
        1500,
        limits(),
        Duration::from_millis(100),
    ));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let rr = Arc::clone(&r);
        handles.push(std::thread::spawn(move || {
            ask(&rr, &sign_request(&rr.key, &challenge("SHA256:x")))
        }));
    }
    std::thread::sleep(Duration::from_millis(400));
    let start = Instant::now();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "refused at once"
    );
    for h in handles {
        let _ = h.join().expect("join");
    }
}

#[test]
fn turn_released_on_every_path() {
    for answer in [Some("APPROVE"), Some("CANCEL"), None] {
        let r = rig(answer, 50, limits());
        let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
        assert_eq!(r.queue.taken.load(Ordering::SeqCst), 1);
        assert_eq!(r.queue.active.load(Ordering::SeqCst), 0, "{answer:?}");
    }
}

#[test]
fn card_rows_warn_about_unverified_unknown_host() {
    let r = rig(Some("CANCEL"), 50, limits());
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    let seen = r.shell.seen.lock().expect("lock");
    let card = seen.iter().find(|v| v["action"] == "show").expect("card");
    assert_eq!(card["rows"][0]["kind"], "warning");
    assert!(
        card["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|row| row["label"] == "Command" && row["value"] == "/usr/bin/true APPROVE-1")
    );
}

#[test]
fn unknown_message_type_fails() {
    let r = rig(None, 0, limits());
    assert_eq!(ask(&r, &[99]), vec![5]);
}

#[test]
fn oversized_message_closes_connection() {
    let r = rig(None, 0, limits());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    std::io::Write::write_all(&mut &s, &(1u32 << 24).to_be_bytes()).expect("write");
    let got = wire::read_message(&s, Instant::now() + Duration::from_secs(2));
    assert!(got.is_err());
}

#[test]
fn expired_challenge_refused_without_card() {
    let r = rig(Some("APPROVE"), 0, limits());
    let mut c = approval_msg::decode(&challenge("SHA256:x")).expect("decodes");
    c.expires_unix = now() - 1;
    assert_eq!(
        ask(&r, &sign_request(&r.key, &encode(&c).expect("encodes"))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
}
