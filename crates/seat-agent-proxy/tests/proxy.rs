use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_wire as wire;
use approval_msg::{Challenge, encode};
use card_client::Shell;
use classify::testkit::{fingerprint, host_blob};
use fido::{FidoError, PinBuf};
use machine_config::{SecurityKey, UserHost};
use seat_agent_proxy::auth::Authenticator;
use seat_agent_proxy::keys::EnrolledKey;
use seat_agent_proxy::testkit::{FakeAuthenticator, enrolled};
use seat_agent_proxy::{Deps, Limits, LockState, SeatQueue, Turn, serve};
use trust::testkit::SoftSkKey;

/// Every proxy log line from every test in this binary.
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn logged(what: &str) -> bool {
    LOG.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|l| l.contains(what))
}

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
    /// When each payload in `seen` arrived.
    seen_at: Mutex<Vec<Instant>>,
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
        self.seen_at.lock().expect("lock").push(Instant::now());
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

/// The device every rig plugs its key into.
const DEV: &str = "/dev/fake-key-0";

/// The fake security keys, noting when each sign reaches a key.
struct Recording {
    fake: FakeAuthenticator,
    starts: Mutex<Vec<Instant>>,
}

impl Authenticator for Recording {
    fn devices(&self) -> Vec<String> {
        self.fake.devices()
    }

    fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError> {
        self.fake.holds(dev, key)
    }

    fn retries(&self, dev: &str) -> Result<u32, FidoError> {
        self.fake.retries(dev)
    }

    fn check_pin(&self, dev: &str, pin: &PinBuf) -> Result<(), FidoError> {
        self.fake.check_pin(dev, pin)
    }

    fn sign(
        &self,
        dev: &str,
        key: &EnrolledKey,
        data: &[u8],
        pin: Option<&PinBuf>,
    ) -> Result<Vec<u8>, FidoError> {
        self.starts.lock().expect("starts").push(Instant::now());
        self.fake.sign(dev, key, data, pin)
    }

    fn cancel(&self, dev: &str) {
        self.fake.cancel(dev);
    }
}

struct Rig {
    tmp: tempfile::TempDir,
    proxy: PathBuf,
    shell: Arc<FakeShell>,
    lock: Arc<FakeLock>,
    queue: Arc<FakeQueue>,
    key: SoftSkKey,
    /// The plugged security keys: `key` on [`DEV`].
    auth: Arc<Recording>,
    /// The keys the seat config lists: `key`, as [`listed`].
    keys: Arc<RwLock<Vec<EnrolledKey>>>,
    /// Desktop notifications: title and body.
    notes: Arc<Mutex<Vec<(String, String)>>>,
    /// Times the notification was closed.
    cleared: Arc<AtomicUsize>,
}

impl Rig {
    fn fake(&self) -> &FakeAuthenticator {
        &self.auth.fake
    }

    /// Signs that reached the key on [`DEV`].
    fn signs(&self) -> usize {
        self.fake().signs(DEV)
    }
}

/// `user@host` entries for a key's `logins`.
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

/// `key` as the rig's seat config lists it: touch only, for approvals, and for logging in as
/// ntw to laptop or asus, or as root to laptop.
fn listed(key: &SoftSkKey) -> EnrolledKey {
    EnrolledKey {
        logins: logins(&["ntw@laptop", "ntw@asus", "root@laptop"]),
        ..enrolled(key, 0x01)
    }
}

fn rig(answer: Option<&'static str>, delay_ms: u64, limits: Limits) -> Rig {
    rig_touch(answer, delay_ms, limits, Duration::from_millis(100))
}

/// `touch_after`: how long the key takes to sign, as if waiting for a touch.
fn rig_touch(
    answer: Option<&'static str>,
    delay_ms: u64,
    limits: Limits,
    touch_after: Duration,
) -> Rig {
    let tmp = tempfile::tempdir().expect("tmp");
    let proxy = tmp.path().join("seat.sock");
    rig_in(tmp, &proxy, answer, delay_ms, limits, touch_after)
}

/// A rig whose runtime dir is `tmp` and whose proxy listens on `proxy`.
fn rig_in(
    tmp: tempfile::TempDir,
    proxy: &Path,
    answer: Option<&'static str>,
    delay_ms: u64,
    limits: Limits,
    touch_after: Duration,
) -> Rig {
    let key = SoftSkKey::generate();
    let auth = Arc::new(Recording {
        fake: FakeAuthenticator::new(),
        starts: Mutex::default(),
    });
    auth.fake.plug(DEV, std::slice::from_ref(&key));
    auth.fake.set_touch_after(touch_after);
    let keys = Arc::new(RwLock::new(vec![listed(&key)]));
    let notes: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let note_list = Arc::clone(&notes);
    let cleared = Arc::new(AtomicUsize::new(0));
    let clear_count = Arc::clone(&cleared);
    let shell = Arc::new(FakeShell {
        answer: Mutex::new(answer),
        ack: AtomicBool::new(true),
        delay: Duration::from_millis(delay_ms),
        seen: Mutex::default(),
        seen_at: Mutex::default(),
    });
    let lock = Arc::new(FakeLock(AtomicBool::new(false)));
    let queue = Arc::new(FakeQueue {
        active: Arc::default(),
        taken: AtomicUsize::new(0),
        hold: AtomicBool::new(false),
        waiting: AtomicUsize::new(0),
    });
    let listener = UnixListener::bind(proxy).expect("bind proxy");
    let deps = Deps {
        auth: auth.clone(),
        keys: Arc::clone(&keys),
        runtime_dir: tmp.path().to_owned(),
        hosts: Arc::default(),
        known_hosts: tmp.path().join("known_hosts"),
        shell: shell.clone(),
        queue: queue.clone(),
        lock: lock.clone(),
        log: |line| {
            LOG.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(line.to_owned());
        },
        notify: Arc::new(move |title: &str, body: &str| {
            note_list
                .lock()
                .expect("notes")
                .push((title.to_owned(), body.to_owned()));
        }),
        clear_notice: Arc::new(move || {
            clear_count.fetch_add(1, Ordering::SeqCst);
        }),
        pin_peers: seat_agent_proxy::pin::PinPeers {
            shell: PathBuf::from("/nonexistent/quickshell"),
        },
        ssh_exe: PathBuf::from("/nonexistent/ssh"),
        relay: None,
    };
    std::thread::spawn(move || serve(&listener, deps, limits));
    Rig {
        tmp,
        proxy: proxy.to_owned(),
        shell,
        lock,
        queue,
        key,
        auth,
        keys,
        notes,
        cleared,
    }
}

fn limits() -> Limits {
    Limits {
        total: 4,
        local_total: 8,
        card_secs: 3,
        pin_card_secs: 45,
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
    assert_eq!(r.signs(), 0);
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
    assert_eq!(r.signs(), 1);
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
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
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
fn a_further_hop_cannot_claim_the_first_hop_as_trusted() {
    let r = rig(Some("CANCEL"), 50, limits());
    let first = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let second = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let line = |name: &str, k: &ed25519_dalek::SigningKey| {
        let key = ssh_key::PublicKey::from_bytes(&host_blob(k)).expect("key");
        format!("{name} {}\n", key.to_openssh().expect("openssh"))
    };
    std::fs::write(
        r.tmp.path().join("known_hosts"),
        line("first-host", &first) + &line("second-host", &second),
    )
    .expect("known_hosts");
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &bind(&first, b"sid-1")), vec![6]);
    assert_eq!(send(&s, &bind(&second, b"sid-2")), vec![6]);
    // Downstream host claims the first hop's fingerprint; must be Observed, not Trusted.
    let _ = send(&s, &sign_request(&r.key, &challenge(&fingerprint(&first))));
    let seen = r.shell.seen.lock().expect("lock");
    let card = seen.iter().find(|v| v["action"] == "show").expect("card");
    assert_eq!(card["rows"][0]["kind"], "observed", "{card}");
    assert_eq!(
        card["rows"][0]["value"],
        "first-host, claimed from beyond first-host"
    );
}

#[test]
fn a_card_never_reported_on_screen_never_asks_the_key() {
    let r = rig(
        None,
        0,
        Limits {
            card_secs: 1,
            pin_card_secs: 45,
            ..limits()
        },
    );
    r.shell.ack.store(false, Ordering::SeqCst);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert_eq!(r.signs(), 0);
}

#[test]
fn an_abandoned_sign_waiting_its_turn_never_reaches_the_key() {
    // The first sign holds the key for 1.5 s. Both cards are cancelled after 50 ms.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
    for _ in 0..2 {
        assert_eq!(
            ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
            vec![wire::REFUSED_BY_OWNER]
        );
    }
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(r.signs(), 1);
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
fn seat_socket_still_refuses_a_second_request() {
    // The cap for the local socket does not raise the seat socket's: one request at a time.
    let r = Arc::new(rig_touch(
        None,
        0,
        Limits::default(),
        Duration::from_millis(1500),
    ));
    let rr = Arc::clone(&r);
    let first =
        std::thread::spawn(move || ask(&rr, &sign_request(&rr.key, &challenge("SHA256:x"))));
    assert!(
        within(Duration::from_secs(2), || shows(&r) == 1),
        "the first request's card"
    );
    let start = Instant::now();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::FAILURE]
    );
    assert!(start.elapsed() < Duration::from_millis(500), "at once");
    assert_eq!(first.join().expect("join")[0], wire::SIGN_RESPONSE);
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
fn the_notice_closes_once_the_key_lets_go() {
    // The key would sign after 1.5 s; Escape comes after 50 ms, while the sign is at the key.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
    assert_eq!(r.notes.lock().expect("notes").len(), 1, "still waiting");
    // The card itself cleared any older notice when it showed.
    let before = r.cleared.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        r.cleared.load(Ordering::SeqCst),
        before,
        "still held at 0.5 s"
    );
    // The release touch (here the fake key answering at 1.5 s) closes the notice at once; the
    // agent is left alone, and the signature is thrown away.
    assert!(
        within(Duration::from_secs(3), || r.cleared.load(Ordering::SeqCst)
            == before + 1),
        "the notice closes when the key lets go"
    );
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
    assert_eq!(r.signs(), 1, "the sign is at the key");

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
fn a_cancel_at_the_key_says_the_key_is_still_waiting() {
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(1500));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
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
        pin_card_secs: 45,
        ..limits()
    };
    // The cancelled sign keeps the key until 2.5 s.
    let r = rig_touch(Some("CANCEL"), 50, long, Duration::from_millis(2500));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
    *r.shell.answer.lock().expect("lock") = None;
    r.shell.seen.lock().expect("lock").clear();
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    let seen = r.shell.seen.lock().expect("lock");
    let states: Vec<&str> = seen
        .iter()
        .filter(|v| v["action"] == "show")
        .filter_map(|v| v["state"].as_str())
        .collect();
    // Every card opens asking for the touch; it says busy while the cancelled sign holds the
    // key, and asks for the touch again once the key is asking for this request.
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
fn escape_is_the_owners_no() {
    let r = rig(Some("CANCEL"), 50, limits());
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![wire::REFUSED_BY_OWNER]
    );
}

#[test]
fn a_cancel_refuses_a_later_request_on_the_same_connection_without_a_card() {
    let r = rig(Some("CANCEL"), 50, limits());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    let body = sign_request(&r.key, &challenge("SHA256:x"));
    assert_eq!(send(&s, &body), vec![wire::REFUSED_BY_OWNER]);
    let shown = shows(&r);
    assert!(shown >= 1, "the owner's card was shown");
    assert_eq!(send(&s, &body), vec![wire::FAILURE]);
    assert_eq!(
        shows(&r),
        shown,
        "the next key on this connection gets no card"
    );
    // A different connection is a different ask. This shell still answers cancel.
    let other = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&other, &body), vec![wire::REFUSED_BY_OWNER]);
    assert!(shows(&r) > shown, "the other connection still gets a card");
}

#[test]
fn a_timeout_does_not_refuse_the_connections_next_request() {
    let r = rig(Some("EXPIRED"), 50, limits());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    let body = sign_request(&r.key, &challenge("SHA256:x"));
    assert_eq!(send(&s, &body), vec![wire::FAILURE]);
    let shown = shows(&r);
    assert_eq!(send(&s, &body), vec![wire::FAILURE]);
    assert!(
        shows(&r) > shown,
        "a timeout is not the owner's no, so the next request still gets a card"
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
        pin_card_secs: 45,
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
fn a_listing_names_the_keys_loaded_now() {
    let r = rig(None, 0, limits());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(
        &send(&s, &[wire::REQUEST_IDENTITIES])[..5],
        [12, 0, 0, 0, 1]
    );
    // As after a reload of a seat config that lists no keys.
    r.keys.write().expect("keys").clear();
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &[wire::REQUEST_IDENTITIES]), [12, 0, 0, 0, 0]);
}

#[test]
fn a_card_after_the_key_let_go_is_not_busy() {
    // The key lets go at 0.8 s, after the cancel's grace, so it was held.
    let r = rig_touch(Some("CANCEL"), 50, limits(), Duration::from_millis(800));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    let before = r.cleared.load(Ordering::SeqCst);
    assert!(
        within(Duration::from_secs(2), || r.cleared.load(Ordering::SeqCst)
            == before + 1),
        "released"
    );
    *r.shell.answer.lock().expect("lock") = None;
    r.shell.seen.lock().expect("lock").clear();
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    let seen = r.shell.seen.lock().expect("lock");
    assert!(
        seen.iter().all(|v| v["state"] != "busy"),
        "the key was free, so no card may say it is held: {seen:?}"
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
    // The card already cleaned this command. The notice must keep that count.
    let cleaned = card_client::clean_text(&"x".repeat(60_014));
    let again = seat_agent_proxy::still_waiting_body(&cleaned);
    assert!(again.contains("… 59502 more characters"), "{again}");
}

#[test]
fn a_touch_key_card_keeps_the_touch_deadline() {
    // limits(): 3 s for a touch key's card, 45 for a PIN key's.
    let r = rig(None, 0, limits());
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14, "signed");
    let card = first_card(&r);
    let left = card["deadlineUnix"]
        .as_u64()
        .expect("deadlineUnix")
        .saturating_sub(now());
    assert!((2..=4).contains(&left), "{card}");
}

#[test]
fn default_limits_order() {
    let l = Limits::default();
    // A card closes before the key's own wait for a touch is over, and a held key is named
    // until that wait is surely over.
    assert!(
        Duration::from_secs(l.card_secs) < seat_agent_proxy::KEY_WAIT,
        "{l:?}"
    );
    // A PIN key's card also takes the PIN, so it waits longer.
    assert_eq!((l.card_secs, l.pin_card_secs), (20, 45));
    assert!(seat_agent_proxy::KEY_WAIT > Duration::from_secs(seat_agent_proxy::KEY_TOUCH_SECS));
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
fn a_withdrawn_request_at_the_key_holds_the_key_and_says_so() {
    let r = rig_touch(None, 0, limits(), Duration::from_secs(10));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || r.signs() == 1),
        "the key was asked"
    );
    std::thread::sleep(Duration::from_millis(400));
    drop(s);
    assert!(
        within(Duration::from_secs(2), || r
            .notes
            .lock()
            .expect("notes")
            .len()
            == 1),
        "the owner is told the key still waits"
    );
    // That notice says more than a "gave up" one would, so it is the only one.
    std::thread::sleep(Duration::from_millis(300));
    let notes = r.notes.lock().expect("notes");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].0, "Security key still waiting");
}

/// The notice for a login that gave up, once it is the only one.
fn only_gave_up_notice(r: &Rig) -> bool {
    within(Duration::from_secs(2), || {
        r.notes.lock().expect("notes").len() == 1
    }) && {
        std::thread::sleep(Duration::from_millis(300));
        let notes = r.notes.lock().expect("notes");
        notes.len() == 1
            && notes[0].0 == "Login gave up before the touch"
            && notes[0].1.contains("'/usr/bin/true APPROVE-1'")
            && notes[0].1.contains("a touch now does nothing")
    }
}

#[test]
fn a_withdrawn_request_at_the_key_tells_the_owner_it_gave_up() {
    // The key honors the cancel, so it is not held and no "still waiting" notice comes.
    let r = rig_touch(None, 0, limits(), Duration::from_secs(10));
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || r.signs() == 1),
        "the key was asked"
    );
    drop(s);
    assert!(
        only_gave_up_notice(&r),
        "{:?}",
        r.notes.lock().expect("notes")
    );
}

#[test]
fn a_withdrawn_request_while_another_holds_the_key_keeps_the_still_waiting_notice() {
    let r = rig_touch(None, 0, limits(), Duration::from_secs(10));
    r.fake().set_ignores_cancel(true);
    let a = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || r.signs() == 1),
        "the key was asked"
    );
    std::thread::sleep(Duration::from_millis(400));
    drop(a);
    assert!(
        within(Duration::from_secs(2), || !r
            .notes
            .lock()
            .expect("notes")
            .is_empty()),
        "the key is held and named"
    );
    let b = send_only(&r, &sign_request(&r.key, &challenge("SHA256:y")));
    assert!(
        within(Duration::from_secs(2), || shows(&r) >= 2),
        "the later request has its card"
    );
    drop(b);
    std::thread::sleep(Duration::from_millis(800));
    let notes = r.notes.lock().expect("notes");
    assert!(
        notes.iter().all(|n| n.0 == "Security key still waiting"),
        "{notes:?}"
    );
}

#[test]
fn a_withdrawn_request_whose_card_was_never_confirmed_tells_the_owner() {
    let r = rig(None, 0, limits());
    r.shell.ack.store(false, Ordering::SeqCst);
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || shows(&r) == 1),
        "card summoned"
    );
    drop(s);
    assert!(
        only_gave_up_notice(&r),
        "{:?}",
        r.notes.lock().expect("notes")
    );
    assert_eq!(r.signs(), 0, "the key was never asked");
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
    assert!(
        r.notes.lock().expect("notes").is_empty(),
        "no card was up, so there is nothing to explain"
    );
    // Its pending slot is free again.
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
}

// Onward logins.

const SK: &str = "sk-ssh-ed25519@openssh.com";

fn host(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

/// A session-bind for host `k` with the forwarding flag given.
fn bind_as(k: &ed25519_dalek::SigningKey, sid: &[u8], forwarding: bool) -> Vec<u8> {
    let mut body = vec![wire::EXTENSION];
    body.extend(classify::testkit::session_bind_with(
        k, sid, sid, forwarding,
    ));
    body
}

/// The data `ssh` signs to log in as ntw with the rig's key on session `sid` to host `dest`.
fn login_data(r: &Rig, sid: &[u8], dest: &ed25519_dalek::SigningKey) -> Vec<u8> {
    login_as(&r.key, "ntw", sid, dest)
}

/// The data `ssh` signs to log in as `user` with `key` on session `sid` to host `dest`.
fn login_as(key: &SoftSkKey, user: &str, sid: &[u8], dest: &ed25519_dalek::SigningKey) -> Vec<u8> {
    classify::testkit::userauth(
        sid,
        user,
        SK,
        &key.public().to_bytes().expect("blob"),
        Some(&host_blob(dest)),
    )
}

/// Names hosts in the rig's `known_hosts`.
fn name_hosts(r: &Rig, hosts: &[(&str, &ed25519_dalek::SigningKey)]) {
    let mut text = String::new();
    for (name, k) in hosts {
        let key = ssh_key::PublicKey::from_bytes(&host_blob(k)).expect("key");
        let line = key.to_openssh().expect("openssh");
        text.push_str(name);
        text.push(' ');
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(r.tmp.path().join("known_hosts"), text).expect("known_hosts");
}

/// A connection as an onward `ssh` makes it: the seat's bind to B, then B's bind to `dest`.
fn onward(r: &Rig, b: &ed25519_dalek::SigningKey, dest: &ed25519_dalek::SigningKey) -> UnixStream {
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &bind_as(b, b"sid-ab", true)), vec![6]);
    assert_eq!(send(&s, &bind_as(dest, b"sid-bc", false)), vec![6]);
    s
}

fn first_card(r: &Rig) -> serde_json::Value {
    r.shell
        .seen
        .lock()
        .expect("lock")
        .iter()
        .find(|v| v["action"] == "show")
        .cloned()
        .expect("card")
}

#[test]
fn an_onward_login_shows_a_login_card_and_signs_on_touch() {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    let s = onward(&r, &b, &c);
    let reply = send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c)));
    assert_eq!(reply[0], 14, "signed");
    assert_eq!(r.signs(), 1);
    let card = first_card(&r);
    assert_eq!(card["title"], "Log in to laptop as ntw", "{card}");
    assert_eq!(card["subtitle"], "asked from legion", "{card}");
    assert_eq!(card["command"], "ssh ntw@laptop", "{card}");
    assert_eq!(card["rows"][0]["kind"], "trusted", "{card}");
}

fn row_value(card: &serde_json::Value, label: &str) -> Option<String> {
    card["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == label)
        .map(|row| row["value"].as_str().expect("text").to_owned())
}

fn nano(maker: Option<&str>, model: Option<&str>, serial: Option<u64>) -> SecurityKey {
    SecurityKey {
        name: "ntw-nano-a".to_owned(),
        maker: maker.map(str::to_owned),
        model: model.map(str::to_owned),
        serial,
    }
}

/// The login card the rig's key shows when its security key is `on`.
fn login_card_on(on: Option<SecurityKey>) -> serde_json::Value {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    r.keys.write().expect("keys")[0].security_key = on;
    let s = onward(&r, &b, &c);
    let _ = send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c)));
    first_card(&r)
}

#[test]
fn card_details_show_the_security_key() {
    let card = login_card_on(Some(nano(
        Some("Yubico"),
        Some("YubiKey 5 Nano (USB-A)"),
        Some(12_345_678),
    )));
    assert_eq!(
        row_value(&card, "Security key").as_deref(),
        Some("ntw-nano-a \u{b7} Yubico YubiKey 5 Nano (USB-A) \u{b7} serial 12345678")
    );
    let row = card["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == "Security key")
        .expect("row");
    assert_eq!(row["kind"], "trusted");
    assert_eq!(row_value(&card, "Key"), None, "it replaces the Key row");
    for (key, want) in [
        (nano(None, None, None), "ntw-nano-a"),
        (nano(Some("Yubico"), None, None), "ntw-nano-a \u{b7} Yubico"),
        (
            nano(None, Some("Nano"), Some(7)),
            "ntw-nano-a \u{b7} Nano \u{b7} serial 7",
        ),
    ] {
        let card = login_card_on(Some(key));
        assert_eq!(row_value(&card, "Security key").as_deref(), Some(want));
    }
}

#[test]
fn the_login_card_shows_the_fingerprint_without_a_security_key() {
    let card = login_card_on(None);
    assert!(
        row_value(&card, "Key")
            .expect("key row")
            .starts_with("SHA256:")
    );
    assert_eq!(row_value(&card, "Security key"), None);
}

#[test]
fn payload_carries_key_name_only_with_on() {
    let on = login_card_on(Some(nano(None, None, None)));
    assert_eq!(on["keyName"], "ntw-nano-a", "{on}");
    let off = login_card_on(None);
    assert!(off.get("keyName").is_none(), "{off}");
    // A forwarded request never shows a caller's command line.
    assert_eq!(on["command"], "ssh ntw@laptop", "{on}");
}

#[test]
fn a_login_matches_any_name_the_host_key_has_in_known_hosts() {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    // The key's first name is not the one `logins` uses ("ntw@laptop"); a later line has it.
    name_hosts(
        &r,
        &[
            ("legion", &b),
            ("omarchy-legion-laptop,100.64.0.9", &c),
            ("laptop", &c),
        ],
    );
    let s = onward(&r, &b, &c);
    let reply = send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c)));
    assert_eq!(reply[0], 14, "signed");
    assert_eq!(r.signs(), 1);
}

#[test]
fn a_login_without_a_bind_is_refused_without_a_card() {
    let r = rig(None, 0, limits());
    let data = login_data(&r, b"sid-bc", &host(2));
    assert_eq!(ask(&r, &sign_request(&r.key, &data)), vec![5]);
    assert_eq!(shows(&r), 0);
}

#[test]
fn escape_on_a_login_card_answers_28() {
    let r = rig(Some("CANCEL"), 50, limits());
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    let s = onward(&r, &b, &c);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))),
        vec![wire::REFUSED_BY_OWNER]
    );
}

#[test]
fn a_login_to_a_host_known_hosts_does_not_name_is_refused_without_a_card() {
    // The seat config's `logins` name hosts; a host key with no name matches none of them.
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(3));
    name_hosts(&r, &[("legion", &b)]);
    let s = onward(&r, &b, &c);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 0);
}

#[test]
fn binds_past_eight_are_refused() {
    let r = rig(None, 0, limits());
    let s = UnixStream::connect(&r.proxy).expect("connect");
    for i in 0..8u8 {
        assert_eq!(
            send(&s, &bind_as(&host(1), &[b's', i], true)),
            vec![6],
            "bind {i}"
        );
    }
    // A repeat of one already held takes no place.
    assert_eq!(send(&s, &bind_as(&host(1), &[b's', 0], true)), vec![6]);
    assert_eq!(send(&s, &bind_as(&host(1), b"s9", true)), vec![5]);
}

#[test]
fn a_bind_after_an_authentication_bind_is_refused() {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    let s = onward(&r, &b, &c);
    assert_eq!(send(&s, &bind_as(&host(4), b"sid-cd", false)), vec![5]);
    assert_eq!(send(&s, &bind_as(&host(4), b"sid-cd", true)), vec![5]);
    // The same session id with another host key is refused too.
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &bind_as(&b, b"sid-ab", true)), vec![6]);
    assert_eq!(send(&s, &bind_as(&c, b"sid-ab", true)), vec![5]);
}

#[test]
fn a_login_whose_sign_key_differs_from_its_data_is_refused() {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    let s = onward(&r, &b, &c);
    let other = SoftSkKey::generate();
    let data = classify::testkit::userauth(
        b"sid-bc",
        "ntw",
        SK,
        &other.public().to_bytes().expect("blob"),
        Some(&host_blob(&c)),
    );
    assert_eq!(send(&s, &sign_request(&r.key, &data)), vec![5]);
    assert_eq!(shows(&r), 0);
}

/// A session-bind for an ECDSA host key, which this proxy cannot verify.
fn ecdsa_bind(sid: &[u8], forwarding: bool) -> Vec<u8> {
    let put = |out: &mut Vec<u8>, b: &[u8]| wire::put_string(out, b).expect("put");
    let mut key = Vec::new();
    put(&mut key, b"ecdsa-sha2-nistp256");
    put(&mut key, b"nistp256");
    put(&mut key, &[4; 65]);
    let mut sig = Vec::new();
    put(&mut sig, b"ecdsa-sha2-nistp256");
    put(&mut sig, &[1; 72]);
    let mut body = vec![wire::EXTENSION];
    put(&mut body, b"session-bind@openssh.com");
    put(&mut body, &key);
    put(&mut body, sid);
    put(&mut body, &sig);
    body.push(u8::from(forwarding));
    body
}

#[test]
fn a_failed_bind_refuses_logins_and_says_why() {
    let r = rig(None, 0, limits());
    let c = host(2);
    // B's own host key is ECDSA: the seat's bind fails, and the login's bind is C's.
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &ecdsa_bind(b"sid-ab", true)), vec![5]);
    assert_eq!(send(&s, &bind_as(&c, b"sid-bc", false)), vec![6]);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))),
        vec![5]
    );
    // The destination's host key is ECDSA.
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &bind_as(&host(1), b"sid-ab", true)), vec![6]);
    assert_eq!(send(&s, &ecdsa_bind(b"sid-bc", false)), vec![5]);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
    assert!(
        logged("login on a connection with an unverified hop: host key is not ssh-ed25519"),
        "the refusal names the failed bind"
    );
}

#[test]
fn a_login_while_locked_is_refused() {
    let r = rig(None, 0, limits());
    r.lock.0.store(true, Ordering::SeqCst);
    let (b, c) = (host(1), host(2));
    let s = onward(&r, &b, &c);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
}

#[test]
fn an_approval_is_refused_while_a_login_holds_the_slot() {
    let one = Limits {
        total: 1,
        ..limits()
    };
    let r = rig_touch(None, 0, one, Duration::from_secs(2));
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    let s = onward(&r, &b, &c);
    wire::write_message(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))).expect("send");
    assert!(
        within(Duration::from_secs(2), || shows(&r) == 1),
        "login card"
    );
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
}

#[test]
fn a_two_hop_login_lists_both_hops() {
    let r = rig(None, 0, limits());
    let (legion, basement, asus) = (host(1), host(2), host(5));
    name_hosts(
        &r,
        &[
            ("legion", &legion),
            ("basement", &basement),
            ("asus", &asus),
        ],
    );
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &bind_as(&legion, b"sid-ab", true)), vec![6]);
    assert_eq!(send(&s, &bind_as(&basement, b"sid-bc", true)), vec![6]);
    assert_eq!(send(&s, &bind_as(&asus, b"sid-cd", false)), vec![6]);
    let reply = send(&s, &sign_request(&r.key, &login_data(&r, b"sid-cd", &asus)));
    assert_eq!(reply[0], 14);
    let card = first_card(&r);
    assert_eq!(card["title"], "Log in to asus as ntw", "{card}");
    let hops = card["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == "Hops")
        .expect("hops row")
        .clone();
    assert_eq!(hops["value"], "legion → basement", "{card}");
}

#[test]
fn a_login_with_no_first_hop_bind_warns() {
    // Only the login's own bind: no forwarder said where it came from.
    let r = rig(None, 0, limits());
    let c = host(2);
    name_hosts(&r, &[("laptop", &c)]);
    let s = UnixStream::connect(&r.proxy).expect("connect");
    assert_eq!(send(&s, &bind_as(&c, b"sid-bc", false)), vec![6]);
    let _ = send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c)));
    let card = first_card(&r);
    assert_eq!(
        card["subtitle"], "asked from an unknown first hop",
        "{card}"
    );
    let hops = card["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["label"] == "Hops")
        .expect("hops row")
        .clone();
    assert_eq!(hops["kind"], "warning", "{card}");
}

#[test]
fn a_busy_card_asks_for_the_touch_as_soon_as_its_sign_is_at_the_key() {
    let long = Limits {
        card_secs: 8,
        pin_card_secs: 45,
        ..limits()
    };
    // The cancelled sign holds the key until 1.5 s; the next sign then waits 1.5 s for a touch.
    let r = rig_touch(Some("CANCEL"), 50, long, Duration::from_millis(1500));
    // A key that keeps waiting for its touch after the cancel, so it is held.
    r.fake().set_ignores_cancel(true);
    let _ = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    *r.shell.answer.lock().expect("lock") = None;
    r.shell.seen.lock().expect("lock").clear();
    r.shell.seen_at.lock().expect("lock").clear();
    let reply = ask(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert_eq!(reply[0], 14);
    let seen = r.shell.seen.lock().expect("lock");
    let at = r.shell.seen_at.lock().expect("lock");
    let touch_again = seen
        .iter()
        .zip(at.iter())
        .filter(|(v, _)| v["action"] == "show" && v["state"] == "touch")
        .nth(1)
        .map(|(_, t)| *t)
        .expect("the card turns back to touch");
    let starts = r.auth.starts.lock().expect("starts");
    let sent = *starts.last().expect("the second sign");
    // Once this request's sign is at the key a touch signs it, so the card may not still say
    // the touch only releases the old one.
    assert!(
        touch_again <= sent + Duration::from_millis(290),
        "the card said busy for {:?} after the sign reached the key",
        touch_again.saturating_duration_since(sent)
    );
}

// The seat config and the plugged keys.

/// The key blobs a listing names, in order.
fn listed_blobs(reply: &[u8]) -> Vec<Vec<u8>> {
    let (&kind, mut rest) = reply.split_first().expect("type");
    assert_eq!(kind, wire::IDENTITIES_ANSWER);
    let n = wire::take_u32(&mut rest).expect("count");
    let blobs = (0..n)
        .map(|_| {
            let blob = wire::take_string(&mut rest).expect("blob").to_vec();
            let _comment = wire::take_string(&mut rest).expect("comment");
            blob
        })
        .collect();
    assert!(rest.is_empty(), "trailing bytes");
    blobs
}

#[test]
fn key_listing_comes_from_config() {
    let r = rig(None, 0, limits());
    let other = SoftSkKey::generate();
    r.keys.write().expect("keys").push(listed(&other));
    let blobs = listed_blobs(&ask(&r, &[wire::REQUEST_IDENTITIES]));
    let blob = |k: &SoftSkKey| k.public().to_bytes().expect("blob");
    assert_eq!(blobs, [blob(&r.key), blob(&other)]);
    assert_eq!(r.signs(), 0, "listing asks no key");
}

#[test]
fn key_not_allowed_for_purpose_refused_without_card() {
    let r = rig(Some("APPROVE"), 0, limits());
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    // An approval with a login-only key.
    r.keys.write().expect("keys")[0].purposes.approval = false;
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    // A login with an approval-only key.
    {
        let mut keys = r.keys.write().expect("keys");
        keys[0].purposes.approval = true;
        keys[0].purposes.login = false;
    }
    let s = onward(&r, &b, &c);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c))),
        vec![5]
    );
    // A login as a user the key's `logins` do not name.
    r.keys.write().expect("keys")[0].purposes.login = true;
    let s = onward(&r, &b, &c);
    assert_eq!(
        send(
            &s,
            &sign_request(&r.key, &login_as(&r.key, "admin", b"sid-bc", &c))
        ),
        vec![5]
    );
    // A key the seat config does not list.
    r.keys.write().expect("keys").clear();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
    assert_eq!(r.queue.taken.load(Ordering::SeqCst), 0, "no turn taken");
    assert_eq!(r.signs(), 0);
}

#[test]
fn a_refused_login_says_why() {
    let r = rig(None, 0, limits());
    let (legion, laptop, printer) = (host(1), host(2), host(6));
    name_hosts(
        &r,
        &[
            ("legion", &legion),
            ("laptop", &laptop),
            ("printer", &printer),
        ],
    );
    // A host key known_hosts does not name.
    let unnamed = host(7);
    let s = onward(&r, &legion, &unnamed);
    let data = login_data(&r, b"sid-bc", &unnamed);
    assert_eq!(send(&s, &sign_request(&r.key, &data)), vec![5]);
    assert!(
        logged(&format!(
            "no known_hosts name for the destination host key {}",
            fingerprint(&unnamed)
        )),
        "names the unnamed host key"
    );
    // A named host no `logins` entry names.
    let s = onward(&r, &legion, &printer);
    let data = login_data(&r, b"sid-bc", &printer);
    assert_eq!(send(&s, &sign_request(&r.key, &data)), vec![5]);
    assert!(
        logged("no logins entry of this key is \"ntw\"@printer"),
        "names the login asked for"
    );
    assert_eq!(shows(&r), 0);
}

#[test]
fn unplugged_key_refused_without_card_and_turn_released() {
    let r = rig(Some("APPROVE"), 0, limits());
    r.fake().unplug(DEV);
    let start = Instant::now();
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "refused at once"
    );
    assert_eq!(shows(&r), 0);
    // The probe runs in the seat's turn, so no other authentication is at the key meanwhile.
    assert_eq!(
        r.queue.taken.load(Ordering::SeqCst),
        1,
        "probed in the turn"
    );
    assert_eq!(r.queue.active.load(Ordering::SeqCst), 0, "turn released");
    // A device that holds other keys only is no better.
    r.fake().plug(DEV, &[SoftSkKey::generate()]);
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x"))),
        vec![5]
    );
    assert_eq!(shows(&r), 0);
    assert_eq!(r.queue.active.load(Ordering::SeqCst), 0, "turn released");
}

#[test]
fn three_keys_one_plugged_one_card() {
    // ssh offers each of a host's three login keys in turn; only the second is plugged in.
    let r = rig(None, 0, limits());
    let keys = [
        SoftSkKey::generate(),
        SoftSkKey::generate(),
        SoftSkKey::generate(),
    ];
    *r.keys.write().expect("keys") = keys.iter().map(listed).collect();
    r.fake().plug(DEV, std::slice::from_ref(&keys[1]));
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    let s = onward(&r, &b, &c);
    let replies: Vec<u8> = keys
        .iter()
        .map(|k| send(&s, &sign_request(k, &login_as(k, "ntw", b"sid-bc", &c)))[0])
        .collect();
    assert_eq!(replies, [5, 14, 5]);
    assert_eq!(shows(&r), 1, "exactly one card");
    // The probe runs in the seat's turn: one turn per offered key.
    assert_eq!(
        r.queue.taken.load(Ordering::SeqCst),
        3,
        "one turn per offered key"
    );
    assert_eq!(
        r.queue.active.load(Ordering::SeqCst),
        0,
        "every turn released"
    );
}

#[test]
fn unplug_between_probe_and_touch_refuses_in_time() {
    let r = rig_touch(None, 0, limits(), Duration::from_secs(10));
    let s = send_only(&r, &sign_request(&r.key, &challenge("SHA256:x")));
    assert!(
        within(Duration::from_secs(2), || r.fake().signing(DEV)),
        "the sign is at the key"
    );
    let unplugged = Instant::now();
    r.fake().unplug(DEV);
    let reply = wire::read_message(&s, Instant::now() + Duration::from_secs(5)).expect("reply");
    assert_eq!(reply, vec![5]);
    assert!(
        unplugged.elapsed() < Duration::from_millis(2500),
        "refused within the card's deadline: {:?}",
        unplugged.elapsed()
    );
    let seen = r.shell.seen.lock().expect("lock").clone();
    assert!(
        seen.iter().any(|v| v["state"] == "error"),
        "the card shows the failure: {seen:?}"
    );
    assert_eq!(seen.last().expect("close")["action"], "close");
    // Plugged in again, the next request works.
    r.fake().plug(DEV, std::slice::from_ref(&r.key));
    r.fake().set_touch_after(Duration::from_millis(100));
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x")))[0],
        14
    );
}

#[test]
fn an_approval_card_has_the_remote_approval_look() {
    let r = rig(None, 0, limits());
    assert_eq!(
        ask(&r, &sign_request(&r.key, &challenge("SHA256:x")))[0],
        14
    );
    let card = first_card(&r);
    assert_eq!(card["look"], "remote-approval", "{card}");
    assert!(card.get("rootLogin").is_none(), "{card}");
}

#[test]
fn hop_root_login_card_says_the_hop_controls_the_session() {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    let s = onward(&r, &b, &c);
    let reply = send(
        &s,
        &sign_request(&r.key, &login_as(&r.key, "root", b"sid-bc", &c)),
    );
    assert_eq!(reply[0], 14);
    let card = first_card(&r);
    assert_eq!(card["title"], "Log in to laptop as root", "{card}");
    assert_eq!(card["look"], "ssh-login", "{card}");
    assert_eq!(card["rootLogin"], true, "{card}");
    let rows = card["rows"].as_array().expect("rows");
    assert!(
        rows.iter().any(
            |row| row["value"] == "legion will control this root session"
                && row["kind"] == "warning"
        ),
        "{card}"
    );
}

#[test]
fn a_login_as_another_user_has_no_root_warning() {
    let r = rig(None, 0, limits());
    let (b, c) = (host(1), host(2));
    name_hosts(&r, &[("legion", &b), ("laptop", &c)]);
    let s = onward(&r, &b, &c);
    assert_eq!(
        send(&s, &sign_request(&r.key, &login_data(&r, b"sid-bc", &c)))[0],
        14
    );
    let card = first_card(&r);
    assert!(
        !card.to_string().contains("will control this root session"),
        "{card}"
    );
    assert_eq!(card["look"], "ssh-login", "{card}");
    assert!(card.get("rootLogin").is_none(), "{card}");
}

/// Names the directory a child proxy serves in; see [`child_proxy_for_restart_test`].
const CHILD_DIR: &str = "SEAT_AGENT_PROXY_TEST_CHILD_DIR";

/// Set for a child proxy whose turn comes; unset, it never does.
const CHILD_TURNS: &str = "SEAT_AGENT_PROXY_TEST_CHILD_TURNS";

/// Run only as a child process of `restart_while_waiting_for_turn_leaves_no_card`: a proxy on
/// `<CHILD_DIR>/seat.sock`, replacing a dead one's socket there as `main` does. It writes a sign
/// request to `request`, then `up`; then marks `waiting` once a request waits for its turn and
/// `shown` once a card was shown, until it is killed.
#[test]
#[ignore = "a child process of restart_while_waiting_for_turn_leaves_no_card"]
fn child_proxy_for_restart_test() {
    let Some(dir) = std::env::var_os(CHILD_DIR).map(PathBuf::from) else {
        return;
    };
    let tmp = tempfile::tempdir_in(&dir).expect("tmp");
    let socket = dir.join("seat.sock");
    let _ = std::fs::remove_file(&socket);
    let r = rig_in(tmp, &socket, None, 0, limits(), Duration::from_millis(100));
    r.queue
        .hold
        .store(std::env::var_os(CHILD_TURNS).is_none(), Ordering::SeqCst);
    let write = |name: &str, bytes: &[u8]| {
        let part = dir.join(format!("{name}.part"));
        std::fs::write(&part, bytes).expect("write");
        std::fs::rename(&part, dir.join(name)).expect("rename");
    };
    write("request", &sign_request(&r.key, &challenge("SHA256:x")));
    write("up", b"");
    // A bound on the loop, so a child whose parent died does not run forever.
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if r.queue.waiting.load(Ordering::SeqCst) > 0 {
            write("waiting", b"");
        }
        if shows(&r) > 0 {
            write("shown", b"");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Starts [`child_proxy_for_restart_test`] in `dir`, with its turn coming if `turns`.
fn child_proxy(dir: &Path, turns: bool) -> std::process::Child {
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("test binary"));
    cmd.args([
        "child_proxy_for_restart_test",
        "--exact",
        "--ignored",
        "--test-threads=1",
    ])
    .env(CHILD_DIR, dir)
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null());
    if turns {
        cmd.env(CHILD_TURNS, "1");
    }
    let child = cmd.spawn().expect("child proxy");
    assert!(
        within(Duration::from_secs(10), || dir.join("up").exists()),
        "the child proxy is up"
    );
    child
}

#[test]
fn restart_while_waiting_for_turn_leaves_no_card() {
    let dir = tempfile::tempdir().expect("tmp");
    let at = |name: &str| dir.path().join(name);
    let socket = at("seat.sock");
    let mut child = child_proxy(dir.path(), false);
    let s = UnixStream::connect(&socket).expect("connect");
    wire::write_message(&s, &std::fs::read(at("request")).expect("request")).expect("send");
    let waiting = within(Duration::from_secs(5), || at("waiting").exists());
    // The service dies while the request waits for its turn.
    child.kill().expect("kill");
    child.wait().expect("reap");
    assert!(waiting, "the request waited for its turn");
    assert!(
        wire::read_message(&s, Instant::now() + Duration::from_secs(2)).is_err(),
        "the client gets a failure: its connection closes with no answer"
    );
    assert!(!at("shown").exists(), "no card was ever shown");
    assert!(!cards_left(dir.path()), "no card reply channel is left");

    // The service starts again on the same socket: a new request gets its card and is signed.
    for marker in ["up", "request", "waiting"] {
        let _ = std::fs::remove_file(at(marker));
    }
    let mut child = child_proxy(dir.path(), true);
    let s = UnixStream::connect(&socket).expect("connect again");
    let reply = send(&s, &std::fs::read(at("request")).expect("request"));
    let shown = within(Duration::from_secs(2), || at("shown").exists());
    child.kill().expect("kill");
    child.wait().expect("reap");
    assert_eq!(reply[0], 14, "signed after the restart");
    assert!(shown, "its card was shown");
}

/// Whether a card's reply FIFO is left in any child's runtime dir under `dir`.
fn cards_left(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            let cards = e
                .path()
                .join(layout::RUNTIME_SUBDIR)
                .join(layout::CARDS_SUBDIR);
            std::fs::read_dir(cards).is_ok_and(|mut d| d.next().is_some())
        })
    })
}
