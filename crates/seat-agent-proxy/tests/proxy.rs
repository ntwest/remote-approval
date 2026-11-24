use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use approval_msg::{Challenge, encode};
use card_client::Shell;
use classify::testkit::{fingerprint, host_blob};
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
    /// Whether the plugin reports the card as on screen.
    ack: AtomicBool,
    delay: Duration,
    seen: Mutex<Vec<serde_json::Value>>,
}

impl Shell for FakeShell {
    fn summon(&self, payload: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(payload).expect("json");
        let answer = *self.answer.lock().expect("lock");
        if v["action"] == "show"
            && (v["state"] == "touch" || v["state"] == "busy")
            && let Some(reply) = v["reply"].as_str()
        {
            let reply = reply.to_owned();
            let delay = self.delay;
            let ack = self.ack.load(Ordering::SeqCst);
            std::thread::spawn(move || {
                let write = |line: &str| {
                    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&reply) {
                        let _ = std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes());
                    }
                };
                if ack {
                    write("SHOWN");
                }
                if let Some(answer) = answer {
                    std::thread::sleep(delay);
                    write(answer);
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
    /// While set, nobody gets a turn: `take` waits, as behind another prompt.
    hold: AtomicBool,
    /// Requests waiting for a turn now.
    waiting: AtomicUsize,
}
struct FakeTurn(Arc<AtomicUsize>);
impl Turn for FakeTurn {}
impl Drop for FakeTurn {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl SeatQueue for FakeQueue {
    fn take(
        &self,
        _label: &str,
        deadline: Instant,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Box<dyn Turn>> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        while self.hold.load(Ordering::SeqCst) {
            if !keep_going() || Instant::now() >= deadline {
                self.waiting.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        self.taken.fetch_add(1, Ordering::SeqCst);
        Some(Box::new(FakeTurn(Arc::clone(&self.active))))
    }
}

/// What the fake dedicated agent shares with the test.
struct FakeAgent {
    signs: Arc<AtomicUsize>,
    /// Held while answering, like `ssh-agent` with a security key.
    busy: Mutex<()>,
    /// Sign requests refused at once before it signs again.
    fails_left: Arc<AtomicUsize>,
    /// Lists no keys, as right after a restart.
    empty: Arc<AtomicBool>,
    /// When each sign request arrived.
    starts: Arc<Mutex<Vec<Instant>>>,
}

/// The dedicated agent: lists `key`, signs with touch, and counts sign requests. Like
/// `ssh-agent` with a security key, it answers nothing else while a sign waits for the touch.
fn fake_signer(s: &UnixStream, key: &SoftSkKey, touch_after: Duration, agent: &FakeAgent) {
    let (signs, busy, fails_left, empty) =
        (&agent.signs, &agent.busy, &agent.fails_left, &agent.empty);
    while let Ok(msg) = wire::read_message(s, Instant::now() + Duration::from_secs(30)) {
        let _busy = busy.lock().expect("busy");
        let reply = match msg.split_first() {
            // Just restarted, before its key handles are loaded again.
            Some((&11, _)) if empty.load(Ordering::SeqCst) => vec![12, 0, 0, 0, 0],
            Some((&11, _)) => {
                let mut out = vec![12, 0, 0, 0, 1];
                wire::put_string(&mut out, &key.public().to_bytes().expect("blob")).expect("put");
                wire::put_string(&mut out, b"test").expect("put");
                out
            }
            Some((&13, _))
                if {
                    agent.starts.lock().expect("starts").push(Instant::now());
                    false
                } =>
            {
                unreachable!()
            }
            Some((&13, _))
                if fails_left
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok() =>
            {
                // A key still busy with an abandoned sign: refused at once, no touch asked.
                signs.fetch_add(1, Ordering::SeqCst);
                vec![5]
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
    tmp: tempfile::TempDir,
    proxy: PathBuf,
    shell: Arc<FakeShell>,
    lock: Arc<FakeLock>,
    queue: Arc<FakeQueue>,
    key: SoftSkKey,
    signs: Arc<AtomicUsize>,
    resets: Arc<AtomicUsize>,
    /// Sign requests the fake agent refuses at once before it signs again.
    fails_left: Arc<AtomicUsize>,
    /// The fake agent lists no keys, as right after a restart.
    empty: Arc<AtomicBool>,
    /// When each sign request reached the fake agent.
    starts: Arc<Mutex<Vec<Instant>>>,
    /// How long the fake agent reset takes, and when the last one finished.
    reset_ms: Arc<std::sync::atomic::AtomicU64>,
    reset_done: Arc<Mutex<Option<Instant>>>,
    /// Desktop notifications: title and body.
    notes: Arc<Mutex<Vec<(String, String)>>>,
    /// Times the notification was closed.
    cleared: Arc<AtomicUsize>,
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
    let agent = Arc::new(FakeAgent {
        signs: Arc::default(),
        busy: Mutex::new(()),
        fails_left: Arc::default(),
        empty: Arc::default(),
        starts: Arc::default(),
    });
    let (signs, fails_left, empty, starts) = (
        Arc::clone(&agent.signs),
        Arc::clone(&agent.fails_left),
        Arc::clone(&agent.empty),
        Arc::clone(&agent.starts),
    );
    let agent_key = key.clone();
    std::thread::spawn(move || {
        for stream in signer_listener.incoming().flatten() {
            let key = agent_key.clone();
            let agent = Arc::clone(&agent);
            std::thread::spawn(move || fake_signer(&stream, &key, touch_after, &agent));
        }
    });
    let resets = Arc::new(AtomicUsize::new(0));
    let reset_count = Arc::clone(&resets);
    let reset_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let reset_done: Arc<Mutex<Option<Instant>>> = Arc::default();
    let (reset_takes, reset_finished) = (Arc::clone(&reset_ms), Arc::clone(&reset_done));
    let notes: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let note_list = Arc::clone(&notes);
    let cleared = Arc::new(AtomicUsize::new(0));
    let clear_count = Arc::clone(&cleared);
    let shell = Arc::new(FakeShell {
        answer: Mutex::new(answer),
        ack: AtomicBool::new(true),
        delay: Duration::from_millis(delay_ms),
        seen: Mutex::default(),
    });
    let lock = Arc::new(FakeLock(AtomicBool::new(false)));
    let queue = Arc::new(FakeQueue {
        active: Arc::default(),
        taken: AtomicUsize::new(0),
        hold: AtomicBool::new(false),
        waiting: AtomicUsize::new(0),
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
        reset_signer: Arc::new(move || {
            reset_count.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(reset_takes.load(Ordering::SeqCst)));
            *reset_finished.lock().expect("reset") = Some(Instant::now());
        }),
        notify: Arc::new(move |title: &str, body: &str| {
            note_list
                .lock()
                .expect("notes")
                .push((title.to_owned(), body.to_owned()));
        }),
        clear_notice: Arc::new(move || {
            clear_count.fetch_add(1, Ordering::SeqCst);
        }),
    };
    std::thread::spawn(move || serve(&listener, deps, limits));
    Rig {
        tmp,
        proxy,
        shell,
        lock,
        queue,
        key,
        signs,
        resets,
        fails_left,
        empty,
        starts,
        reset_ms,
        reset_done,
        notes,
        cleared,
    }
}

fn limits() -> Limits {
    Limits {
        total: 4,
        card_secs: 3,
        sign_secs: 3,
        connections: 16,
        hello_secs: 30,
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
    assert_eq!(
        r.resets.load(Ordering::SeqCst),
        0,
        "a signed request leaves the agent alone"
    );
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
        vec![wire::REFUSED_BY_OWNER]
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
    // No touch comes while the four wait, so all four stay pending.
    let r = Arc::new(rig_touch(
        Some("CANCEL"),
        1500,
        limits(),
        Duration::from_secs(5),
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

/// A valid session-bind for host `k`, as anyone who connects to that host can make.
fn bind(k: &ed25519_dalek::SigningKey, sid: &[u8]) -> Vec<u8> {
    let mut body = vec![wire::EXTENSION];
    body.extend(classify::testkit::session_bind(k, sid, sid));
    body
}

fn send(s: &UnixStream, body: &[u8]) -> Vec<u8> {
    let (t, p) = body.split_first().expect("type");
    wire::exchange(s, *t, p, Instant::now() + Duration::from_secs(10)).expect("reply")
}

#[test]
fn a_later_bind_cannot_make_a_claimed_host_trusted() {
    let r = rig(Some("CANCEL"), 50, limits());
    let first = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let evil = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let line = |name: &str, k: &ed25519_dalek::SigningKey| {
        let key = ssh_key::PublicKey::from_bytes(&host_blob(k)).expect("key");
        format!("{name} {}\n", key.to_openssh().expect("openssh"))
    };
    std::fs::write(
        r.tmp.path().join("known_hosts"),
        line("first-host", &first) + &line("evil-host", &evil),
    )
    .expect("known_hosts");
    let s = UnixStream::connect(&r.proxy).expect("connect");
    // The seat's own ssh binds first; something on B then binds to the host it wants shown.
    assert_eq!(send(&s, &bind(&first, b"sid-1")), vec![6]);
    let _ = send(&s, &bind(&evil, b"sid-2"));
    let _ = send(&s, &sign_request(&r.key, &challenge(&fingerprint(&evil))));
    let seen = r.shell.seen.lock().expect("lock");
    let card = seen.iter().find(|v| v["action"] == "show").expect("card");
    assert_ne!(card["rows"][0]["kind"], "trusted", "{card}");
    assert!(
        card["rows"][0]["value"]
            .as_str()
            .is_some_and(|v| v.contains("first-host")),
        "{card}"
    );
}

#[test]
fn a_card_never_reported_on_screen_never_asks_the_key() {
    let r = rig(
        None,
        0,
        Limits {
            card_secs: 1,
            ..limits()
        },
    );
    r.shell.ack.store(false, Ordering::SeqCst);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert_eq!(r.signs.load(Ordering::SeqCst), 0);
    assert_eq!(
        r.resets.load(Ordering::SeqCst),
        0,
        "the key was never asked"
    );
}

#[test]
fn an_abandoned_sign_waiting_its_turn_never_reaches_the_key() {
    // The first sign holds the key for 1.5 s. Both cards are cancelled after 50 ms.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    for _ in 0..2 {
        assert_eq!(
            ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
            vec![wire::REFUSED_BY_OWNER]
        );
    }
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(r.signs.load(Ordering::SeqCst), 1);
}

#[test]
fn a_second_request_while_one_is_pending_is_refused_at_once() {
    let r = Arc::new(rig_touch(
        None,
        0,
        Limits::default(),
        Duration::from_millis(1500),
    ));
    let rr = Arc::clone(&r);
    let first =
        std::thread::spawn(move || ask(&rr, &sign_request(&rr.key, &challenge("SHA256:x"))));
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "refused at once"
    );
    assert_eq!(first.join().expect("join")[0], 14);
    assert_eq!(shows(&r), 1, "one card only");
}

#[test]
fn host_key_row_is_not_trusted_for_an_unknown_host() {
    let r = rig(Some("CANCEL"), 50, limits());
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    let seen = r.shell.seen.lock().expect("lock");
    let card = seen.iter().find(|v| v["action"] == "show").expect("card");
    let row = card["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == "Host key")
        .expect("host key row");
    assert_eq!(row["kind"], "warning", "{row}");
}

#[test]
fn connections_past_the_cap_are_closed_at_once() {
    let r = rig(
        Some("CANCEL"),
        50,
        Limits {
            connections: 2,
            ..limits()
        },
    );
    let held: Vec<UnixStream> = (0..2)
        .map(|_| {
            let s = UnixStream::connect(&r.proxy).expect("connect");
            assert_eq!(
                send(&s, &[wire::REQUEST_IDENTITIES])[0],
                wire::IDENTITIES_ANSWER
            );
            s
        })
        .collect();
    let extra = UnixStream::connect(&r.proxy).expect("connect");
    extra
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    assert!(
        wire::exchange(
            &extra,
            wire::REQUEST_IDENTITIES,
            &[],
            Instant::now() + Duration::from_secs(2)
        )
        .is_err(),
        "a third connection was served"
    );
    drop(held);
    std::thread::sleep(Duration::from_millis(200));
    let again = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(
        send(&again, &[wire::REQUEST_IDENTITIES])[0],
        wire::IDENTITIES_ANSWER
    );
}

#[test]
fn a_cancelled_sign_at_the_key_resets_the_agent() {
    // The key would sign after 1.5 s; Escape comes after 50 ms, while the sign is at the key.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
    // The reset runs on a thread of its own.
    let start = Instant::now();
    while r.resets.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(r.resets.load(Ordering::SeqCst), 1);
}

#[test]
fn a_key_listing_is_answered_while_a_sign_waits_at_the_key() {
    let r = Arc::new(rig_touch(None, 0, limits(), Duration::from_millis(2500)));
    let first = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(
        send(&first, &[wire::REQUEST_IDENTITIES])[0],
        wire::IDENTITIES_ANSWER
    );

    let signing = Arc::clone(&r);
    let sign = std::thread::spawn(move || {
        ask(
            &signing,
            &sign_request(&signing.key, &challenge("SHA256:x")),
        )
    });
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(r.signs.load(Ordering::SeqCst), 1, "the sign is at the key");

    let start = Instant::now();
    let other = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(
        send(&other, &[wire::REQUEST_IDENTITIES])[0],
        wire::IDENTITIES_ANSWER
    );
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "listing waited {:?}",
        start.elapsed()
    );
    let _ = sign.join();
}

#[test]
fn a_sign_the_key_refuses_at_once_is_tried_again_while_the_card_is_up() {
    let r = rig(None, 0, limits());
    r.fails_left.store(2, Ordering::SeqCst);
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    assert_eq!(r.signs.load(Ordering::SeqCst), 3);
}

#[test]
fn a_retried_sign_stops_when_the_card_is_cancelled() {
    let r = rig(Some("CANCEL"), 300, limits());
    r.fails_left.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
    let after = r.signs.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        r.signs.load(Ordering::SeqCst),
        after,
        "no retry after the card closed"
    );
}

#[test]
fn a_cancel_at_the_key_says_the_key_is_still_waiting() {
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
    let notes = r.notes.lock().expect("notes");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].0, "Security key still waiting");
    assert!(
        notes[0].1.contains("'/usr/bin/true APPROVE-1'")
            && notes[0].1.contains("Touch to release it")
            && notes[0].1.contains("wait ~30 s"),
        "{notes:?}"
    );
}

#[test]
fn a_card_while_the_key_is_held_says_so_then_asks_for_the_touch() {
    let long = Limits {
        card_secs: 8,
        sign_secs: 8,
        ..limits()
    };
    let r = rig_touch(Some("CANCEL"), 50, long, Duration::from_millis(2500));
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
    // The key refuses twice at once while it waits out the cancelled touch, then asks again.
    *r.shell.answer.lock().expect("lock") = None;
    r.fails_left.store(2, Ordering::SeqCst);
    r.shell.seen.lock().expect("lock").clear();
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    let seen = r.shell.seen.lock().expect("lock");
    let states: Vec<&str> = seen
        .iter()
        .filter(|v| v["action"] == "show")
        .filter_map(|v| v["state"].as_str())
        .collect();
    // Every card opens asking for the touch; it says busy only once the key has refused this
    // request, and asks for the touch again once the key is asking.
    assert_eq!(states, ["touch", "busy", "touch"], "{seen:?}");
    let busy = seen
        .iter()
        .find(|v| v["state"] == "busy")
        .expect("busy card");
    assert_eq!(busy["heldBy"], "/usr/bin/true APPROVE-1");
    assert!(
        r.cleared.load(Ordering::SeqCst) >= 1,
        "the busy card replaces the notification"
    );
}

#[test]
fn an_empty_listing_after_a_restart_answers_the_last_good_one() {
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    let s = UnixStream::connect(&r.proxy).expect("connect");
    let good = send(&s, &[wire::REQUEST_IDENTITIES]);
    assert_eq!(&good[..5], [12, 0, 0, 0, 1]);
    // A cancel with the sign at the key: the proxy resets the agent.
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    std::thread::sleep(Duration::from_millis(1600));
    assert_eq!(r.resets.load(Ordering::SeqCst), 1);
    r.empty.store(true, Ordering::SeqCst);
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &[wire::REQUEST_IDENTITIES]), good);
}

#[test]
fn escape_is_the_owners_no() {
    let r = rig(Some("CANCEL"), 50, limits());
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
}

#[test]
fn a_timeout_is_not_the_owners_no() {
    // The card's own deadline (the plugin answers EXPIRED) and the proxy's are both a plain
    // failure: nobody answered.
    let r = rig(Some("EXPIRED"), 50, limits());
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    let short = Limits {
        card_secs: 1,
        ..limits()
    };
    let r = rig_touch(None, 0, short, Duration::from_millis(3000));
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
}

#[test]
fn a_lock_during_the_card_is_not_the_owners_no() {
    let r = rig_touch(None, 0, limits(), Duration::from_millis(2000));
    let lock = Arc::clone(&r.lock);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        lock.0.store(true, Ordering::SeqCst);
    });
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
}

#[test]
fn an_agent_emptied_on_purpose_lists_no_keys() {
    let r = rig(None, 0, limits());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(
        &send(&s, &[wire::REQUEST_IDENTITIES])[..5],
        [12, 0, 0, 0, 1]
    );
    r.empty.store(true, Ordering::SeqCst);
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &[wire::REQUEST_IDENTITIES]), [12, 0, 0, 0, 0]);
}

#[test]
fn a_card_after_a_cancel_never_says_busy_while_the_key_has_not_refused() {
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    *r.shell.answer.lock().expect("lock") = None;
    r.shell.seen.lock().expect("lock").clear();
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    let seen = r.shell.seen.lock().expect("lock");
    assert!(
        seen.iter().all(|v| v["state"] != "busy"),
        "the key never refused, so no card may call a touch harmless: {seen:?}"
    );
}

#[test]
fn a_cancel_just_before_the_deadline_counts_as_a_timeout() {
    // An older plugin answers CANCEL at the deadline; that is nobody answering, not a no.
    let r = rig_touch(Some("CANCEL"), 2000, limits(), Duration::from_secs(5));
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
}

#[test]
fn no_sign_reaches_the_agent_while_it_is_being_reset() {
    // The cancelled sign comes back on its own at 300 ms; the reset takes until about 850 ms.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(300));
    r.reset_ms.store(800, Ordering::SeqCst);
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    *r.shell.answer.lock().expect("lock") = None;
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    let done = r.reset_done.lock().expect("reset").expect("a reset ran");
    let starts = r.starts.lock().expect("starts");
    assert_eq!(starts.len(), 2, "{starts:?}");
    assert!(
        starts[1] >= done,
        "the next sign started before the reset finished"
    );
}

#[test]
fn connections_that_never_speak_are_closed() {
    let r = rig(
        None,
        0,
        Limits {
            connections: 2,
            hello_secs: 1,
            ..limits()
        },
    );
    let _silent: Vec<UnixStream> = (0..2)
        .map(|_| UnixStream::connect(&r.proxy).expect("connect"))
        .collect();
    std::thread::sleep(Duration::from_millis(1500));
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(
        send(&s, &[wire::REQUEST_IDENTITIES])[0],
        wire::IDENTITIES_ANSWER
    );
}

#[test]
fn the_still_waiting_notice_cannot_be_rewritten_by_the_command() {
    let body = seat_agent_proxy::still_waiting_body("<b>x</b> & \u{202e}evil\u{1b}[2J");
    assert!(
        !body.contains('<') && !body.contains('\u{202e}') && !body.contains('\u{1b}'),
        "{body}"
    );
    assert!(
        body.contains("&lt;b&gt;x&lt;/b&gt; &amp; \\u202eevil\\x1b[2J"),
        "{body}"
    );
}

#[test]
fn default_limits_order() {
    let l = Limits::default();
    // A card closes before the agent's own limit, and the key's wait outlasts both.
    assert!(l.card_secs < l.sign_secs, "{l:?}");
    assert!(seat_agent_proxy::KEY_WAIT > Duration::from_secs(l.sign_secs));
    assert!(
        seat_agent_proxy::still_waiting_body("x")
            .contains(&format!("wait ~{} s", seat_agent_proxy::KEY_TOUCH_SECS))
    );
}

/// Sends a sign request on a new connection without waiting for the answer.
fn send_only(r: &Rig, body: &[u8]) -> UnixStream {
    let s = UnixStream::connect(&r.proxy).expect("connect");
    wire::write_message(&s, body).expect("send");
    s
}

/// Waits up to `limit` for `done`.
fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
    let until = Instant::now() + limit;
    while !done() {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn closes(r: &Rig) -> usize {
    r.shell
        .seen
        .lock()
        .expect("lock")
        .iter()
        .filter(|v| v["action"] == "close")
        .count()
}

#[test]
fn a_withdrawn_request_closes_its_card() {
    // Nobody answers the card and the key would take 10 s.
    let r = rig_touch(None, 0, limits(), Duration::from_secs(10));
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || shows(&r) == 1),
        "card shown"
    );
    drop(s);
    assert!(
        within(Duration::from_secs(1), || closes(&r) == 1),
        "the card closes once its asker is gone"
    );
}

#[test]
fn a_withdrawn_request_at_the_key_resets_the_signer() {
    let r = rig_touch(None, 0, limits(), Duration::from_secs(10));
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || r.signs.load(Ordering::SeqCst)
            == 1),
        "the key was asked"
    );
    std::thread::sleep(Duration::from_millis(400));
    drop(s);
    assert!(
        within(Duration::from_secs(2), || r.resets.load(Ordering::SeqCst)
            == 1),
        "the sign still at the key is ended"
    );
}

#[test]
fn a_withdrawn_request_in_the_queue_never_shows_a_card() {
    let one = Limits {
        total: 1,
        ..limits()
    };
    let r = rig(None, 0, one);
    r.queue.hold.store(true, Ordering::SeqCst);
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || r
            .queue
            .waiting
            .load(Ordering::SeqCst)
            == 1),
        "waiting for a turn"
    );
    drop(s);
    assert!(
        within(Duration::from_secs(2), || r
            .queue
            .waiting
            .load(Ordering::SeqCst)
            == 0),
        "the withdrawn request stops waiting"
    );
    r.queue.hold.store(false, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(shows(&r), 0, "no card for a request nobody waits for");
    // Its pending slot is free again.
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
}
