//! The payloads `card-client` builds must equal auth-cards' contract examples.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use card_client::{
    Card, CardState, Look, PinPrompt, Reply, Row, RowKind, Shell, close_payload, open, payload,
    text_json,
};

fn examples() -> PathBuf {
    std::env::var_os("AUTH_CARDS_PROTOCOL").map_or_else(
        || PathBuf::from("/mnt/work/projects/auth-cards/protocol/examples"),
        PathBuf::from,
    )
}

fn example(name: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(examples().join(name)).expect("example exists");
    serde_json::from_str(&text).expect("example is JSON")
}

fn row(label: &str, value: &str, kind: RowKind) -> Row {
    Row {
        label: label.to_owned(),
        value: value.to_owned(),
        kind,
    }
}

#[test]
fn payload_matches_contract_examples() {
    let card = Card {
        title: "Approve root on omarchy-legion-laptop".to_owned(),
        subtitle: "as ntw (uid 1000)".to_owned(),
        command: "/usr/bin/true APPROVE-1".to_owned(),
        state: CardState::Waiting,
        rows: vec![
            row("Host", "omarchy-legion-laptop", RowKind::Trusted),
            row("User", "ntw (uid 1000)", RowKind::Trusted),
            row("Action", "org.freedesktop.policykit.exec", RowKind::Trusted),
            row("Program", "/usr/bin/true", RowKind::Trusted),
            row("Command", "/usr/bin/true APPROVE-1", RowKind::Trusted),
            row("Asked by", "bash ← codex ← herdr", RowKind::Reported),
            row("Via", "ssh to omarchy-legion-laptop", RowKind::Observed),
        ],
        deadline_unix: 1_800_000_020,
        held_by: None,
        pin: None,
        key_name: None,
        look: Some(Look::RemoteApproval),
        root_login: false,
    };
    let reply = "/run/user/1000/remote-approval/cards/r.a1b2c3d4e5f6";
    let got: serde_json::Value =
        serde_json::from_str(&payload(&card, "a1b2c3d4e5f6", reply)).expect("json");
    assert_eq!(got, example("approval.json"));

    let mut touch = card.clone();
    touch.state = CardState::Touch;
    touch.key_name = Some("ntw-nano-a".to_owned());
    touch.title = "Log in to omarchy-legion-laptop as ntw".to_owned();
    touch.subtitle = "asked by this seat's ssh".to_owned();
    touch.command = "ssh ntw@omarchy-legion-laptop".to_owned();
    touch.rows = vec![row(
        "Destination",
        "omarchy-legion-laptop",
        RowKind::Reported,
    )];
    touch.look = Some(Look::SshLogin);
    let got: serde_json::Value = serde_json::from_str(&payload(
        &touch,
        "t1t2t3t4t5t6",
        "/run/user/1000/remote-approval/cards/r.t1t2t3t4t5t6",
    ))
    .expect("json");
    assert_eq!(got, example("touch.json"));

    let mut busy = touch.clone();
    busy.state = CardState::Busy;
    busy.key_name = None;
    busy.look = None;
    busy.title = "Approve root on omarchy-legion-laptop".to_owned();
    busy.subtitle = "as ntw (uid 1000)".to_owned();
    busy.command = "/usr/bin/true APPROVE-1".to_owned();
    busy.rows = vec![row("Command", "/usr/bin/true", RowKind::Trusted)];
    busy.held_by = Some("/usr/bin/true PRESS-ESCAPE-1".to_owned());
    let got: serde_json::Value = serde_json::from_str(&payload(
        &busy,
        "b1b2b3b4b5b6",
        "/run/user/1000/remote-approval/cards/r.b1b2b3b4b5b6",
    ))
    .expect("json");
    assert_eq!(got, example("busy.json"));

    let got: serde_json::Value =
        serde_json::from_str(&close_payload("a1b2c3d4e5f6")).expect("json");
    assert_eq!(got, example("close.json"));
}

#[test]
fn pin_payload_matches_contract_example() {
    let card = Card {
        title: "Sign in to omarchy-basement".to_owned(),
        subtitle: "ssh from this seat".to_owned(),
        command: "ssh omarchy-basement".to_owned(),
        state: CardState::Pin { tries: Some(7) },
        rows: vec![row("Key", "id_ed25519_sk_yk1", RowKind::Trusted)],
        deadline_unix: 1_800_000_020,
        held_by: None,
        pin: Some(PinPrompt {
            socket: "/run/user/1000/remote-approval/pin/p1p2p3p4p5p6.sock".into(),
        }),
        key_name: Some("ntw-nano-a".to_owned()),
        look: Some(Look::SshLogin),
        root_login: false,
    };
    let got: serde_json::Value = serde_json::from_str(&payload(
        &card,
        "p1p2p3p4p5p6",
        "/run/user/1000/remote-approval/cards/r.p1p2p3p4p5p6",
    ))
    .expect("json");
    assert_eq!(got, example("pin.json"));

    let mut root = card.clone();
    root.title = "Sign in to omarchy-basement as root".to_owned();
    root.command = "ssh root@omarchy-basement".to_owned();
    root.root_login = true;
    if let Some(pin) = root.pin.as_mut() {
        pin.socket = "/run/user/1000/remote-approval/pin/r1r2r3r4r5r6.sock".into();
    }
    let got: serde_json::Value = serde_json::from_str(&payload(
        &root,
        "r1r2r3r4r5r6",
        "/run/user/1000/remote-approval/cards/r.r1r2r3r4r5r6",
    ))
    .expect("json");
    assert_eq!(got, example("pin-root.json"));
}

#[test]
fn look_and_root_login_are_in_the_payload_only_when_set() {
    let mut c = card();
    let plain: serde_json::Value =
        serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert!(plain.get("look").is_none() && plain.get("rootLogin").is_none());
    c.look = Some(Look::RemoteApproval);
    let v: serde_json::Value = serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert_eq!(v["look"], "remote-approval");
    assert!(v.get("rootLogin").is_none(), "false is left out");
    c.look = Some(Look::SshLogin);
    c.root_login = true;
    let v: serde_json::Value = serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert_eq!(
        (v["look"].as_str(), v["rootLogin"].as_bool()),
        (Some("ssh-login"), Some(true))
    );
    let text: serde_json::Value = serde_json::from_str(&text_json(&c)).expect("json");
    assert!(
        text.get("look").is_none(),
        "the fetched text carries no look"
    );
}

/// A fake shell: records payloads, and answers a `show` by writing `answer` into the reply FIFO.
struct FakeShell {
    answer: Option<&'static str>,
    seen: std::sync::Mutex<Vec<serde_json::Value>>,
}

impl Shell for FakeShell {
    fn summon(&self, payload: &str) -> bool {
        let v: serde_json::Value = serde_json::from_str(payload).expect("json");
        if v["action"] == "show"
            && let (Some(answer), Some(reply)) = (self.answer, v["reply"].as_str())
        {
            {
                let reply = reply.to_owned();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .open(reply)
                        .expect("fifo");
                    std::io::Write::write_all(&mut f, format!("{answer}\n").as_bytes())
                        .expect("write");
                });
            }
        }
        self.seen.lock().expect("lock").push(v);
        true
    }
}

fn card() -> Card {
    Card {
        title: "t".to_owned(),
        subtitle: String::new(),
        command: String::new(),
        state: CardState::Waiting,
        rows: vec![],
        deadline_unix: 0,
        held_by: None,
        pin: None,
        key_name: None,
        look: None,
        root_login: false,
    }
}

fn shell(answer: Option<&'static str>) -> FakeShell {
    FakeShell {
        answer,
        seen: std::sync::Mutex::default(),
    }
}

#[test]
fn show_returns_approve_on_reply() {
    let dir = tempfile::tempdir().expect("tmp");
    let sh = shell(Some("APPROVE"));
    let shown = open(&sh, dir.path(), &card()).expect("opens");
    let reply = shown.wait(Instant::now() + Duration::from_secs(2), &|| true);
    assert_eq!(reply, Reply::Approve);
}

#[test]
fn show_returns_deadline_and_closes() {
    let dir = tempfile::tempdir().expect("tmp");
    let sh = shell(None);
    let shown = open(&sh, dir.path(), &card()).expect("opens");
    let start = Instant::now();
    let reply = shown.wait(start + Duration::from_millis(300), &|| true);
    assert_eq!(reply, Reply::Deadline);
    assert!(start.elapsed() < Duration::from_secs(1));
    shown.close(&sh);
    let seen = sh.seen.lock().expect("lock");
    assert_eq!(seen.last().expect("close")["action"], "close");
}

#[test]
fn wait_stops_when_condition_fails() {
    let dir = tempfile::tempdir().expect("tmp");
    let sh = shell(None);
    let shown = open(&sh, dir.path(), &card()).expect("opens");
    let start = Instant::now();
    let reply = shown.wait(start + Duration::from_secs(5), &|| false);
    assert_eq!(reply, Reply::Stopped);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn fifo_is_removed_after_close() {
    let dir = tempfile::tempdir().expect("tmp");
    let sh = shell(Some("CANCEL"));
    let shown = open(&sh, dir.path(), &card()).expect("opens");
    let path = shown.reply_path().to_owned();
    assert_eq!(
        shown.wait(Instant::now() + Duration::from_secs(2), &|| true),
        Reply::Cancel
    );
    shown.close(&sh);
    assert!(!path.exists());
}

#[test]
fn reply_path_is_0600_fifo_in_0700_dir() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let dir = tempfile::tempdir().expect("tmp");
    let sh = shell(None);
    let shown = open(&sh, dir.path(), &card()).expect("opens");
    let meta = std::fs::metadata(shown.reply_path()).expect("meta");
    assert!(meta.file_type().is_fifo());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let parent = shown.reply_path().parent().expect("parent");
    assert_eq!(
        std::fs::metadata(parent).expect("dir").permissions().mode() & 0o777,
        0o700
    );
    assert!(parent.ends_with("remote-approval/cards"));
}

#[test]
fn shown_is_reported_once_then_the_answer() {
    // One write carrying several lines, and a repeated SHOWN, as a re-summoned card sends.
    let dir = tempfile::tempdir().expect("tmp");
    let sh = shell(Some("SHOWN\nSHOWN\nCANCEL"));
    let shown = open(&sh, dir.path(), &card()).expect("opens");
    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(shown.wait(deadline, &|| true), Reply::Shown);
    assert_eq!(shown.wait(deadline, &|| true), Reply::Cancel);
}

#[test]
fn expired_is_a_timeout_not_a_cancel() {
    let tmp = tempfile::tempdir().expect("tmp");
    let sh = shell(Some("EXPIRED"));
    let shown = open(&sh, tmp.path(), &card()).expect("open");
    let got = shown.wait(Instant::now() + Duration::from_secs(5), &|| true);
    assert_eq!(got, Reply::Deadline);
}

/// The same cases as auth-cards' `plugin/test-card-model.js`, so the proxy's text and the
/// plugin's agree.
#[test]
fn clean_text_matches_the_plugin() {
    use card_client::clean_text;
    assert_eq!(clean_text("a\u{1b}b\u{202e}c"), "a\\x1bb\\u202ec");
    assert_eq!(clean_text("tab\there"), "tab\\x09here");
    let long = clean_text(&"x".repeat(600));
    assert!(
        long.starts_with(&"x".repeat(512)) && long.ends_with("… 88 more characters"),
        "{long}"
    );
    assert_eq!(clean_text("plain ← text"), "plain ← text");
    assert_eq!(clean_text("a\u{200b}b"), "a\\u200bb");
    assert_eq!(
        clean_text("a\u{200c}b\u{200d}c\u{200e}b\u{200f}"),
        "a\\u200cb\\u200dc\\u200eb\\u200f"
    );
    assert_eq!(
        clean_text("\u{2060}\u{2061}\u{2062}\u{2063}\u{2064}\u{2065}\u{2066}\u{2069}"),
        "\\u2060\\u2061\\u2062\\u2063\\u2064\\u2065\\u2066\\u2069"
    );
    assert_eq!(clean_text("a\u{feff}b"), "a\\ufeffb");
    assert_eq!(clean_text("a\u{200b}b"), "a\\u200bb");
    assert_eq!(clean_text("a\u{61c}b"), "a\\u061cb");
    assert_eq!(clean_text("a\u{80}b\u{9f}c\u{85}"), "a\\x80b\\x9fc\\x85");
    assert_eq!(
        clean_text("caf\u{e9} \u{a0} \u{ad} \u{a1}"),
        "caf\u{e9} \u{a0} \u{ad} \u{a1}"
    );
    // A second pass must not invent a new count. Format characters expand when escaped, and a
    // marker's number is the original length, so either one shrinks if it is cleaned again.
    let formats = clean_text(&"\u{200b}".repeat(86));
    assert_eq!(clean_text(&formats), formats, "{formats}");
    assert!(!formats.contains("more characters"), "{formats}");
    let marked = clean_text(&"x".repeat(60_014));
    assert_eq!(clean_text(&marked), marked, "{marked}");
    assert!(marked.ends_with("… 59502 more characters"), "{marked}");
    // A trailing newline is part of the text. The plugin's `$` would otherwise treat the
    // marker as finished and drop the newline.
    assert_eq!(
        clean_text("hello\u{2026} 5 more characters\n"),
        "hello\u{2026} 5 more characters\\x0a"
    );
}

#[test]
fn pin_fields_only_in_the_pin_state() {
    let mut c = card();
    c.rows = vec![row("PIN", "Wrong PIN, 7 tries left", RowKind::Warning)];
    c.pin = Some(PinPrompt {
        socket: "/run/user/1000/remote-approval/pin/abcdef0123456789.sock".into(),
    });
    let touch: serde_json::Value =
        serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert_eq!(touch["state"], "waiting");
    for field in ["pinSocket", "pinHelper", "pinTries"] {
        assert!(touch.get(field).is_none(), "{field} outside the pin state");
    }
    c.state = CardState::Pin { tries: Some(7) };
    let pin: serde_json::Value =
        serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert_eq!(pin["state"], "pin");
    assert_eq!(
        pin["pinSocket"],
        "/run/user/1000/remote-approval/pin/abcdef0123456789.sock"
    );
    // The card runs its own helper; a payload never names one.
    assert!(pin.get("pinHelper").is_none());
    assert_eq!(pin["pinTries"], 7);
    c.state = CardState::Pin { tries: None };
    let unknown: serde_json::Value =
        serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert!(unknown.get("pinTries").is_none());
}

#[test]
fn fetch_text_is_the_card_content() {
    let mut c = card();
    c.subtitle = "asked from b".to_owned();
    c.rows = vec![row("Host", "h", RowKind::Trusted)];
    let text: serde_json::Value = serde_json::from_str(&text_json(&c)).expect("json");
    assert_eq!(
        text,
        serde_json::json!({
            "title": "t",
            "subtitle": "asked from b",
            "command": "",
            "rows": [{"label": "Host", "value": "h", "kind": "trusted"}],
        })
    );
    assert!(!text_json(&c).contains('\n'), "one line");
}

#[test]
fn key_name_is_in_the_payload_and_the_text_only_when_set() {
    let mut c = card();
    let plain: serde_json::Value =
        serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert!(plain.get("keyName").is_none());
    let text: serde_json::Value = serde_json::from_str(&text_json(&c)).expect("json");
    assert!(text.get("keyName").is_none());
    c.key_name = Some("ntw-nano-a".to_owned());
    let named: serde_json::Value =
        serde_json::from_str(&payload(&c, "k1k2k3k4", "/r")).expect("json");
    assert_eq!(named["keyName"], "ntw-nano-a");
    let text: serde_json::Value = serde_json::from_str(&text_json(&c)).expect("json");
    assert_eq!(text["keyName"], "ntw-nano-a");
}
