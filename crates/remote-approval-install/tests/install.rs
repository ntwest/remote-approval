use std::fs;
use std::path::{Path, PathBuf};

use machine_config::{SeatConfig, TargetConfig, load_seat, load_target};
use remote_approval_install::seat::{self, BLOCK_BEGIN, BLOCK_END, GENERATED, SeatOptions};
use remote_approval_install::target::{
    self, PAM_LINE, PAM_LINE_WITHOUT_QUIET, PAM_REFUSED_LINE, RC_MARK,
};
use remote_approval_install::{Paths, doctor};

const PAM: &str = "auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam\nauth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\naccount   required pam_unix.so\n";

const SK_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAABHNzaDo=";

/// A host key line, as `known_hosts` holds one.
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";

fn tcfg() -> TargetConfig {
    load_target(&format!(
        "trusted = [\"{SK_KEY} approval-a\"]\nseats = [\"main\"]\n"
    ))
    .expect("target config")
}

struct Env {
    _tmp: tempfile::TempDir,
    p: Paths,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().join("root");
    let home = tmp.path().join("home");
    let bins = tmp.path().join("bins");
    for d in [&root, &home, &bins] {
        fs::create_dir_all(d).expect("dir");
    }
    fs::create_dir_all(root.join("etc/pam.d")).expect("pam dir");
    fs::write(root.join("etc/pam.d/polkit-1"), PAM).expect("pam");
    for b in [
        "approve-pam",
        "approval-record",
        "session-agent",
        "seat-agent-proxy",
        "card-pin",
        "approval-seat",
    ] {
        fs::write(bins.join(b), format!("#!{b}")).expect("bin");
    }
    Env {
        p: Paths {
            root,
            home,
            bin_dir: bins,
        },
        _tmp: tmp,
    }
}

fn quiet() -> impl FnMut(&str) {
    |_| {}
}

fn sha(path: &Path) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(fs::read(path).expect("read"));
    d.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                out.extend(files(&path));
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn target_install_writes_every_file() {
    let e = env();
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    target::install_user(&e.p, &mut quiet()).expect("user");
    let checks = doctor::target(&e.p);
    assert!(
        checks.iter().all(|c| c.status == doctor::Status::Ok),
        "{checks:?}"
    );
    assert!(e.p.sys("/etc/tmpfiles.d/remote-approval.conf").is_file());
    assert!(
        e.p.sys("/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf")
            .is_file()
    );
}

#[test]
fn pam_line_is_first_auth_line() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("root");
    let text = fs::read_to_string(e.p.sys("/etc/pam.d/polkit-1")).expect("pam");
    assert_eq!(text.lines().next(), Some(PAM_LINE));
    assert_eq!(text.lines().filter(|l| l.trim() == PAM_LINE).count(), 1);
}

#[test]
fn target_install_is_idempotent() {
    let e = env();
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    let pam_after_first = fs::read(e.p.sys("/etc/pam.d/polkit-1")).expect("pam");
    let mut changes = Vec::new();
    target::install_root(&e.p, Some(&tcfg()), &mut |l| {
        // The commands run on every install; only file changes count.
        if !l.starts_with("run ") {
            changes.push(l.to_owned());
        }
    })
    .expect("again");
    assert_eq!(
        fs::read(e.p.sys("/etc/pam.d/polkit-1")).expect("pam"),
        pam_after_first
    );
    assert!(changes.is_empty(), "{changes:?}");
}

#[test]
fn uninstall_restores_pam_checksum() {
    let e = env();
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let before = sha(&pam);
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    target::install_user(&e.p, &mut quiet()).expect("user");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall root");
    target::uninstall_user(&e.p, &mut quiet()).expect("uninstall user");
    assert_eq!(sha(&pam), before);
    let left: Vec<PathBuf> = files(&e.p.root).into_iter().filter(|f| f != &pam).collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(files(&e.p.home).is_empty(), "{:?}", files(&e.p.home));
}

#[test]
fn uninstall_after_partial_install_restores_and_cleans() {
    let e = env();
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let before = sha(&pam);
    // A first install that stopped right after the PAM edit: no binaries, rule or config.
    target::install_root(&e.p, None, &mut quiet()).expect("root");
    fs::remove_dir_all(e.p.sys("/usr/local/lib/remote-approval")).expect("rm");
    fs::remove_file(e.p.sys("/etc/polkit-1/rules.d/90-remote-approval.rules")).expect("rm");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    assert_eq!(sha(&pam), before);
}

#[test]
fn uninstall_without_backup_removes_only_our_line() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("root");
    fs::remove_file(e.p.sys("/etc/pam.d/polkit-1.remote-approval-backup")).expect("rm");
    // Someone else also edited the file since.
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let edited = fs::read_to_string(&pam).expect("pam") + "session   optional pam_echo.so\n";
    fs::write(&pam, &edited).expect("edit");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    let text = fs::read_to_string(&pam).expect("pam");
    assert!(!text.contains(PAM_LINE));
    assert!(text.contains("pam_echo.so"));
}

#[test]
fn refuses_foreign_ssh_rc() {
    let e = env();
    fs::create_dir_all(e.p.user(".ssh")).expect("dir");
    fs::write(e.p.user(".ssh/rc"), "xauth stuff\n").expect("rc");
    let err = target::install_user(&e.p, &mut quiet()).expect_err("refused");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read_to_string(e.p.user(".ssh/rc")).expect("rc"),
        "xauth stuff\n"
    );
}

#[test]
fn ssh_rc_is_ours_and_starts_session_agent() {
    let e = env();
    target::install_user(&e.p, &mut quiet()).expect("user");
    let rc = fs::read_to_string(e.p.user(".ssh/rc")).expect("rc");
    assert!(rc.starts_with(RC_MARK));
    assert!(rc.contains(".local/lib/remote-approval/session-agent"));
}

fn seat_env() -> (Env, SeatOptions) {
    let e = env();
    fs::create_dir_all(e.p.user(".ssh")).expect("dir");
    fs::write(e.p.user(".ssh/config"), "Host laptop\n    User ntw\n").expect("config");
    fs::write(
        e.p.user(".ssh/known_hosts"),
        format!("100.64.0.9,laptop {HOST_KEY}\n"),
    )
    .expect("known_hosts");
    // Where the owner's seat.toml lives; the install itself writes nothing there.
    fs::create_dir_all(e.p.user(".config/remote-approval")).expect("dir");
    fs::create_dir_all(e.p.user(".config/omarchy")).expect("dir");
    fs::write(
        e.p.user(".config/omarchy/shell.json"),
        "{\"plugins\": [{\"id\": \"ntw.polkit\"}], \"other\": 1}\n",
    )
    .expect("json");
    let key = e.p.user(".ssh/id_test_sk");
    fs::write(&key, "handle").expect("key");
    let plugin = e.p.user("auth-cards/plugin");
    fs::create_dir_all(&plugin).expect("plugin");
    let cfg = load_seat(
        &format!(
            "[[key]]\nfile = \"{k}\"\npurposes = [\"login\", \"approval\"]\nlogins = [\"root@laptop\"]\n\
             [[host]]\nalias = \"laptop\"\nforward = true\n\
             [[host]]\nalias = \"omarchy-legion-laptop\"\n",
            k = key.display()
        ),
        &e.p.home,
    )
    .expect("seat config");
    let o = SeatOptions {
        cfg,
        cards_plugin: Some(plugin),
    };
    (e, o)
}

/// Every upgrade is a second install over the first: it must leave every file as it was.
#[test]
fn a_second_seat_install_changes_no_file() {
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let first: Vec<(PathBuf, String)> = files(&e.p.home)
        .into_iter()
        .map(|f| {
            let h = sha(&f);
            (f, h)
        })
        .collect();
    seat::install(&e.p, &o, &mut quiet()).expect("again");
    let second: Vec<(PathBuf, String)> = files(&e.p.home)
        .into_iter()
        .map(|f| {
            let h = sha(&f);
            (f, h)
        })
        .collect();
    assert_eq!(first, second);
}

#[test]
fn seat_install_writes_units_and_ssh_block() {
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let checks = doctor::seat(&e.p);
    assert!(
        checks.iter().all(|c| c.status == doctor::Status::Ok),
        "{checks:?}"
    );
    let config = fs::read_to_string(e.p.user(".ssh/config")).expect("config");
    assert!(config.starts_with(BLOCK_BEGIN), "{config}");
    assert!(config.contains("Host laptop\n") && config.contains("Host omarchy-legion-laptop\n"));
    assert!(config.contains("ForwardAgent ${XDG_RUNTIME_DIR}/remote-approval/seat.sock"));
    assert!(config.ends_with("Host laptop\n    User ntw\n"));
    let json = fs::read_to_string(e.p.user(".config/omarchy/shell.json")).expect("json");
    assert!(json.contains("remote-approval.auth-cards") && json.contains("\"other\": 1"));
    // Again: no duplicate block or plugin entry.
    seat::install(&e.p, &o, &mut quiet()).expect("again");
    let config = fs::read_to_string(e.p.user(".ssh/config")).expect("config");
    assert_eq!(config.matches(BLOCK_BEGIN).count(), 1);
    let json = fs::read_to_string(e.p.user(".config/omarchy/shell.json")).expect("json");
    assert_eq!(json.matches("remote-approval.auth-cards").count(), 1);
}

#[test]
fn doctor_warns_of_a_logins_host_known_hosts_does_not_name() {
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    // seat_env's config, with a second logins host.
    fs::write(
        e.p.user(layout::SEAT_CONFIG),
        format!(
            "[[key]]\nfile = \"{}\"\npurposes = [\"login\"]\nlogins = [\"root@laptop\", \"ntw@printer\"]\n\
             [[host]]\nalias = \"laptop\"\nforward = true\n\
             [[host]]\nalias = \"omarchy-legion-laptop\"\n",
            e.p.user(".ssh/id_test_sk").display()
        ),
    )
    .expect("seat.toml");
    // Only `laptop` is named; `printer` hides behind a hashed entry, if anywhere.
    fs::write(
        e.p.user(".ssh/known_hosts"),
        format!("laptop {HOST_KEY}\n|1|c2FsdA==|aGFzaA== {HOST_KEY}\n"),
    )
    .expect("known_hosts");
    let checks = doctor::seat(&e.p);
    let warnings: Vec<_> = checks
        .iter()
        .filter(|c| c.status == doctor::Status::Warning)
        .map(|c| c.what.as_str())
        .collect();
    assert_eq!(
        warnings,
        ["logins host printer is not in ~/.ssh/known_hosts (1 hashed entries can't be checked)"],
        "{checks:?}"
    );
    assert!(
        checks.iter().all(|c| c.status != doctor::Status::Fail),
        "a warning, not a failure: {checks:?}"
    );
}

#[test]
fn ssh_block_removed_cleanly() {
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    assert_eq!(
        fs::read_to_string(e.p.user(".ssh/config")).expect("config"),
        "Host laptop\n    User ntw\n"
    );
    let json = fs::read_to_string(e.p.user(".config/omarchy/shell.json")).expect("json");
    assert!(!json.contains("remote-approval.auth-cards"));
    assert!(
        !e.p.user(".config/omarchy/plugins/remote-approval.auth-cards")
            .exists()
    );
    assert!(
        !e.p.user(".config/systemd/user/remote-approval-proxy.service")
            .exists()
    );
}

#[test]
fn seat_refuses_missing_key_handle() {
    let (e, mut o) = seat_env();
    o.cfg.keys[0].file = "/nonexistent/handle".into();
    refused_before_any_change(&e, &o);
}

#[test]
fn seat_refuses_a_missing_card_pin() {
    let (e, o) = seat_env();
    fs::remove_file(e.p.bin_dir.join(layout::CARD_PIN_BIN)).expect("rm");
    refused_before_any_change(&e, &o);
}

/// The install fails and leaves the home as it was, the stock agent's unit and keys included:
/// a half-done install would stop the signer with nothing to take over.
fn refused_before_any_change(e: &Env, o: &SeatOptions) {
    let signer =
        e.p.user(".config/systemd/user/remote-approval-signer.service");
    let keys = e.p.user(".config/remote-approval/keys");
    for f in [&signer, &keys] {
        fs::create_dir_all(f.parent().expect("parent")).expect("dir");
        fs::write(f, "old").expect("leftover");
    }
    let snapshot = |e: &Env| {
        files(&e.p.home)
            .into_iter()
            .map(|f| (fs::read_to_string(&f).expect("read"), f))
            .collect::<Vec<_>>()
    };
    let before = snapshot(e);
    let mut log = Vec::new();
    let result = seat::install(&e.p, o, &mut |l: &str| log.push(l.to_owned()));
    assert!(result.is_err());
    assert_eq!(snapshot(e), before, "{log:?}");
    assert!(log.is_empty(), "{log:?}");
}

#[test]
fn unreadable_check_is_unknown_not_fail() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    target::install_user(&e.p, &mut quiet()).expect("user");
    let rules = e.p.sys("/etc/polkit-1/rules.d");
    fs::set_permissions(&rules, fs::Permissions::from_mode(0o000)).expect("chmod");
    let checks = doctor::target(&e.p);
    fs::set_permissions(&rules, fs::Permissions::from_mode(0o755)).expect("chmod back");
    let rule = checks
        .iter()
        .find(|c| c.what == "polkit rule installed")
        .expect("rule check");
    assert_eq!(rule.status, doctor::Status::Unknown, "{checks:?}");
    assert!(
        checks.iter().all(|c| c.status != doctor::Status::Fail),
        "{checks:?}"
    );
}

#[test]
fn missing_file_is_fail() {
    let e = env();
    let checks = doctor::target(&e.p);
    let rule = checks
        .iter()
        .find(|c| c.what == "polkit rule installed")
        .expect("rule check");
    assert_eq!(rule.status, doctor::Status::Fail);
}

#[test]
fn install_removes_signer_unit() {
    let (e, o) = seat_env();
    // What the stock agent left: its unit and the key list it loaded.
    let signer =
        e.p.user(".config/systemd/user/remote-approval-signer.service");
    let keys = e.p.user(".config/remote-approval/keys");
    for f in [&signer, &keys] {
        fs::create_dir_all(f.parent().expect("parent")).expect("dir");
        fs::write(f, "old").expect("leftover");
    }
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    assert!(!signer.exists() && !keys.exists());
    for f in [&signer, &keys] {
        fs::write(f, "old").expect("leftover");
    }
    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    assert!(!signer.exists() && !keys.exists());
    assert!(
        seat::STOP_SIGNER.contains(&"disable")
            && seat::STOP_SIGNER.contains(&"--now")
            && seat::STOP_SIGNER.contains(&"remote-approval-signer.service"),
        "{:?}",
        seat::STOP_SIGNER
    );
}

#[test]
fn seat_install_puts_card_pin_beside_the_service() {
    use std::os::unix::fs::PermissionsExt;
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let lib = e.p.user(layout::USER_LIB_SUBDIR);
    for bin in ["seat-agent-proxy", layout::CARD_PIN_BIN] {
        let meta = fs::metadata(lib.join(bin)).expect(bin);
        assert_eq!(meta.permissions().mode() & 0o777, 0o755, "{bin}");
    }
    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    assert!(!lib.exists());
}

#[test]
fn uninstall_keeps_a_later_edit_made_with_backup_present() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("root");
    // Another installer changed the file after ours, with our backup still in place.
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let edited = fs::read_to_string(&pam)
        .expect("pam")
        .replace("auth-turn-pam", "auth-turn-pam-v2");
    fs::write(&pam, &edited).expect("edit");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    let text = fs::read_to_string(&pam).expect("pam");
    assert!(!text.contains(PAM_LINE), "{text}");
    assert!(
        text.contains("auth-turn-pam-v2"),
        "the later edit survives: {text}"
    );
}

#[test]
fn seat_install_and_uninstall_keep_a_symlinked_ssh_config() {
    let (e, o) = seat_env();
    let config = e.p.user(".ssh/config");
    let real = e.p.user("dotfiles/ssh-config");
    fs::create_dir_all(real.parent().expect("parent")).expect("dir");
    fs::rename(&config, &real).expect("move");
    std::os::unix::fs::symlink(&real, &config).expect("link");

    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    assert!(
        fs::symlink_metadata(&config).expect("meta").is_symlink(),
        "install replaced the link"
    );
    assert!(
        fs::read_to_string(&real)
            .expect("real")
            .starts_with(BLOCK_BEGIN)
    );

    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    assert!(
        fs::symlink_metadata(&config).expect("meta").is_symlink(),
        "uninstall replaced the link"
    );
    assert_eq!(
        fs::read_to_string(&real).expect("real"),
        "Host laptop\n    User ntw\n"
    );
}

#[test]
fn proxy_unit_is_socket_activated_and_hardened() {
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let dir = e.p.user(".config/systemd/user");
    let unit = fs::read_to_string(dir.join(layout::PROXY_UNIT)).expect("unit");
    let sockets = "remote-approval-seat.socket remote-approval-local.socket";
    for line in [
        format!("Requires={sockets}"),
        format!("After={sockets}"),
        "Restart=on-failure".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        "LockPersonality=yes".to_owned(),
        "LimitCORE=0".to_owned(),
    ] {
        assert!(unit.lines().any(|l| l == line), "{line}\n{unit}");
    }
    for (socket, sock, name) in [
        ("seat", layout::SEAT_SOCKET, layout::SEAT_FD_NAME),
        ("local", layout::LOCAL_SOCKET, layout::LOCAL_FD_NAME),
    ] {
        let path = dir.join(format!("remote-approval-{socket}.socket"));
        let text = fs::read_to_string(&path).expect("socket unit");
        for line in [
            format!("ListenStream=%t/{}/{sock}", layout::RUNTIME_SUBDIR),
            format!("FileDescriptorName={name}"),
            "SocketMode=0600".to_owned(),
            "DirectoryMode=0700".to_owned(),
            format!("Service={}", layout::PROXY_UNIT),
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }
    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    assert!(!dir.join("remote-approval-seat.socket").exists());
    assert!(!dir.join("remote-approval-local.socket").exists());
}

#[test]
fn the_refusal_line_follows_the_approve_line() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    target::install_root(&e.p, None, &mut quiet()).expect("again");
    let pam = fs::read_to_string(e.p.sys("/etc/pam.d/polkit-1")).expect("pam");
    let lines: Vec<&str> = pam.lines().collect();
    assert_eq!(lines[0], PAM_LINE);
    assert_eq!(lines[1], PAM_REFUSED_LINE);
    assert_eq!(pam.matches("--was-refused").count(), 1, "{pam}");
    // A refusal stops the stack; a missing program falls through.
    assert!(PAM_REFUSED_LINE.starts_with("auth [success=die default=ignore] pam_exec.so quiet"));
}

#[test]
fn an_older_install_gains_the_refusal_line() {
    let e = env();
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    fs::write(&pam, format!("{PAM_LINE}\n{PAM}")).expect("old install");
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let text = fs::read_to_string(&pam).expect("pam");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(&lines[..2], [PAM_LINE, PAM_REFUSED_LINE]);
}

/// An install made before `quiet`: the same file, backup and checksum, with the old first line.
fn install_with_old_line(e: &Env) -> std::path::PathBuf {
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let text = fs::read_to_string(&pam).expect("pam");
    assert!(text.contains(PAM_LINE), "{text}");
    fs::write(&pam, text.replace(PAM_LINE, PAM_LINE_WITHOUT_QUIET)).expect("old line");
    pam
}

#[test]
fn a_fresh_install_writes_the_quiet_line() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let text = fs::read_to_string(e.p.sys("/etc/pam.d/polkit-1")).expect("pam");
    assert_eq!(
        text.lines().next(),
        Some(
            "auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam"
        )
    );
    assert!(!text.contains("quiet_log /usr/local/lib/remote-approval/approve-pam\n"));
}

#[test]
fn a_reinstall_replaces_the_line_without_quiet() {
    let e = env();
    let pam = install_with_old_line(&e);
    target::install_root(&e.p, None, &mut quiet()).expect("reinstall");
    let text = fs::read_to_string(&pam).expect("pam");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(&lines[..2], [PAM_LINE, PAM_REFUSED_LINE]);
    assert!(
        !text.lines().any(|l| l.trim() == PAM_LINE_WITHOUT_QUIET),
        "{text}"
    );
    assert_eq!(
        text.lines().filter(|l| l.contains("approve-pam")).count(),
        2
    );
    assert_eq!(text.lines().filter(|l| l.trim() == PAM_LINE).count(), 1);
}

/// After a reinstall: one `PAM_LINE`, no old line, and the pair first among the auth lines.
fn assert_clean_pair(pam: &std::path::Path) {
    let text = fs::read_to_string(pam).expect("pam");
    let auth: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("auth"))
        .collect();
    assert_eq!(&auth[..2], [PAM_LINE, PAM_REFUSED_LINE], "{text}");
    assert_eq!(text.lines().filter(|l| l.trim() == PAM_LINE).count(), 1);
    assert_eq!(
        text.lines().filter(|l| l.contains("--was-refused")).count(),
        1
    );
    assert!(
        !text.lines().any(|l| l.trim() == PAM_LINE_WITHOUT_QUIET),
        "{text}"
    );
}

#[test]
fn a_reinstall_strips_an_old_line_kept_beside_the_new_pair() {
    let e = env();
    let pam = install_with_old_line(&e);
    target::install_root(&e.p, None, &mut quiet()).expect("reinstall");
    let text = fs::read_to_string(&pam).expect("pam");
    // Both lines present, the old one further down.
    fs::write(&pam, format!("{text}{PAM_LINE_WITHOUT_QUIET}\n")).expect("stale");
    target::install_root(&e.p, None, &mut quiet()).expect("again");
    assert_clean_pair(&pam);
}

#[test]
fn a_reinstall_fixes_the_old_line_with_the_refusal_line() {
    let e = env();
    let pam = install_with_old_line(&e);
    // The old first line already followed by the refusal line.
    assert_eq!(
        fs::read_to_string(&pam).expect("pam").lines().nth(1),
        Some(PAM_REFUSED_LINE)
    );
    target::install_root(&e.p, None, &mut quiet()).expect("reinstall");
    assert_clean_pair(&pam);
}

#[test]
fn doctor_fails_on_a_stale_old_line_after_a_correct_first_line() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let text = fs::read_to_string(&pam).expect("pam");
    fs::write(&pam, format!("{text}{PAM_LINE_WITHOUT_QUIET}\n")).expect("stale");
    let checks = doctor::target(&e.p);
    let stale = checks
        .iter()
        .find(|c| c.what.contains("duplicate or stale"))
        .expect("stale check");
    assert_eq!(stale.status, doctor::Status::Fail, "{stale:?}");
    let first = checks
        .iter()
        .find(|c| c.what.contains("first auth line"))
        .expect("first");
    assert_eq!(first.status, doctor::Status::Ok);
}

#[test]
fn uninstall_from_an_install_with_the_old_line_restores_the_backup() {
    let e = env();
    let pam = install_with_old_line(&e);
    let backup = e.p.sys("/etc/pam.d/polkit-1.remote-approval-backup");
    assert_eq!(fs::read_to_string(&backup).expect("backup"), PAM);
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    assert_eq!(fs::read_to_string(&pam).expect("pam"), PAM);
    assert!(!backup.exists());
}

#[test]
fn uninstall_takes_out_the_old_line_when_the_file_changed() {
    let e = env();
    let pam = install_with_old_line(&e);
    let text = fs::read_to_string(&pam).expect("pam");
    fs::write(&pam, format!("{text}# later edit\n")).expect("edit");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    assert_eq!(
        fs::read_to_string(&pam).expect("pam"),
        format!("{PAM}# later edit\n")
    );
}

#[test]
fn doctor_warns_to_reinstall_over_the_line_without_quiet() {
    let e = env();
    install_with_old_line(&e);
    let checks = doctor::target(&e.p);
    let first = checks
        .iter()
        .find(|c| c.what.contains("first auth line"))
        .expect("first-line check");
    assert_eq!(first.status, doctor::Status::Warning, "{first:?}");
    assert!(first.what.contains("reinstall to update"), "{first:?}");
}

#[test]
fn uninstall_takes_out_both_lines_when_the_file_changed() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let pam = e.p.sys("/etc/pam.d/polkit-1");
    let text = fs::read_to_string(&pam).expect("pam");
    fs::write(&pam, format!("{text}# later edit\n")).expect("edit");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    let after = fs::read_to_string(&pam).expect("pam");
    assert_eq!(after, format!("{PAM}# later edit\n"));
}

#[test]
fn the_helper_may_write_refusal_notes() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let dropin = fs::read_to_string(
        e.p.sys("/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf"),
    )
    .expect("dropin");
    assert!(
        dropin
            .lines()
            .any(|l| l == "ReadWritePaths=-/run/remote-approval/refused"),
        "{dropin}"
    );
    let tmpfiles =
        fs::read_to_string(e.p.sys("/etc/tmpfiles.d/remote-approval.conf")).expect("tmpfiles");
    assert!(
        tmpfiles
            .lines()
            .any(|l| l == "d /run/remote-approval/refused 0700 root root -"),
        "{tmpfiles}"
    );
}

#[test]
fn approval_seat_is_installed_and_removed() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    target::install_user(&e.p, &mut quiet()).expect("user");
    let bin = e.p.user(".local/bin/approval-seat");
    assert_eq!(fs::read_to_string(&bin).expect("bin"), "#!approval-seat");
    assert_eq!(
        fs::metadata(&bin).expect("meta").permissions().mode() & 0o777,
        0o755
    );
    assert!(
        doctor::target(&e.p)
            .iter()
            .any(|c| c.what == "approval-seat installed" && c.status == doctor::Status::Ok)
    );
    target::uninstall_user(&e.p, &mut quiet()).expect("uninstall");
    assert!(!bin.exists());
}

#[test]
fn the_helper_may_write_used_notes() {
    let e = env();
    target::install_root(&e.p, None, &mut quiet()).expect("install");
    let dropin = fs::read_to_string(
        e.p.sys("/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf"),
    )
    .expect("dropin");
    assert!(
        dropin
            .lines()
            .any(|l| l == "ReadWritePaths=-/run/remote-approval/used"),
        "{dropin}"
    );
    let tmpfiles =
        fs::read_to_string(e.p.sys("/etc/tmpfiles.d/remote-approval.conf")).expect("tmpfiles");
    assert!(
        tmpfiles
            .lines()
            .any(|l| l == "d /run/remote-approval/used 0755 root root -"),
        "{tmpfiles}"
    );
}

#[test]
fn agent_skills_are_installed_for_claude_and_codex() {
    let e = env();
    target::install_user(&e.p, &mut quiet()).expect("user");
    for home in [".claude/skills", ".codex/skills"] {
        for skill in ["seat", "approval-seat"] {
            let dir = e.p.user(&format!("{home}/{skill}"));
            let text = fs::read_to_string(dir.join("SKILL.md")).expect("skill");
            assert!(text.starts_with(&format!("---\nname: {skill}\n")), "{text}");
            assert!(dir.join(target::SKILL_MARK).is_file(), "{}", dir.display());
        }
    }
    // Codex: the seat command is never picked up by the model on its own.
    let codex =
        fs::read_to_string(e.p.user(".codex/skills/seat/agents/openai.yaml")).expect("yaml");
    assert!(codex.contains("allow_implicit_invocation: false"));
    // Claude: the user's command runs approval-seat with what they typed, and nothing else.
    let seat = fs::read_to_string(e.p.user(".claude/skills/seat/SKILL.md")).expect("seat");
    assert!(seat.contains("disable-model-invocation: true\n"));
    assert!(seat.contains("allowed-tools: Bash(approval-seat *)\n"));
    assert!(seat.contains("!`approval-seat $ARGUMENTS`"));
    assert!(
        doctor::target(&e.p)
            .iter()
            .any(|c| c.what == "agent skills installed" && c.status == doctor::Status::Ok)
    );
}

#[test]
fn a_skill_folder_that_is_not_ours_stops_the_install_before_any_write() {
    let e = env();
    let theirs = e.p.user(".codex/skills/seat");
    fs::create_dir_all(&theirs).expect("dir");
    fs::write(theirs.join("SKILL.md"), "someone else's").expect("skill");
    let err = target::install_user(&e.p, &mut quiet()).expect_err("refuses");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read_to_string(theirs.join("SKILL.md")).expect("skill"),
        "someone else's"
    );
    assert!(!e.p.user(".ssh/rc").exists(), "nothing else written");
    assert!(!e.p.user(".claude/skills/seat").exists());
}

#[test]
fn uninstall_removes_only_our_skills() {
    let e = env();
    target::install_user(&e.p, &mut quiet()).expect("user");
    let other = e.p.user(".claude/skills/other");
    fs::create_dir_all(&other).expect("dir");
    fs::write(other.join("SKILL.md"), "x").expect("skill");
    target::uninstall_user(&e.p, &mut quiet()).expect("uninstall");
    for home in [".claude/skills", ".codex/skills"] {
        for skill in ["seat", "approval-seat"] {
            assert!(!e.p.user(&format!("{home}/{skill}")).exists());
        }
    }
    assert!(other.join("SKILL.md").is_file());
}

#[test]
fn doctor_checks_every_installed_skill() {
    let e = env();
    target::install_user(&e.p, &mut quiet()).expect("user");
    let ok = |e: &Env| {
        doctor::target(&e.p)
            .iter()
            .any(|c| c.what == "agent skills installed" && c.status == doctor::Status::Ok)
    };
    assert!(ok(&e));
    fs::remove_file(e.p.user(&format!(
        ".codex/skills/approval-seat/{}",
        target::SKILL_MARK
    )))
    .expect("rm");
    assert!(!ok(&e));
}

/// Leaves the stock agent's unit and key list where an older install put them.
fn old_signer(e: &Env) -> [PathBuf; 2] {
    let files = [
        e.p.user(".config/systemd/user/remote-approval-signer.service"),
        e.p.user(".config/remote-approval/keys"),
    ];
    for f in &files {
        fs::create_dir_all(f.parent().expect("parent")).expect("dir");
        fs::write(f, "old").expect("leftover");
    }
    files
}

/// Where in `log` the first line starting with `prefix` is.
fn at(log: &[String], prefix: &str) -> usize {
    log.iter()
        .position(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("no {prefix:?} in {log:?}"))
}

#[test]
fn seat_install_stops_the_old_service_starts_the_sockets_and_removes_the_signer_last() {
    let (e, o) = seat_env();
    let [signer, _] = old_signer(&e);
    let mut log = Vec::new();
    seat::install(&e.p, &o, &mut |l: &str| log.push(l.to_owned())).expect("seat");
    let units = e.p.user(".config/systemd/user");
    let reload = at(&log, "run systemctl --user daemon-reload");
    let stop = at(
        &log,
        &format!("run systemctl --user stop {}", layout::PROXY_UNIT),
    );
    let sockets = at(
        &log,
        "run systemctl --user enable --now remote-approval-seat.socket remote-approval-local.socket",
    );
    // Every file is in place before systemd is told about it.
    for written in [
        format!("write {}", units.join(layout::PROXY_UNIT).display()),
        format!(
            "write {}",
            units.join("remote-approval-local.socket").display()
        ),
        "link ".to_owned(),
        format!("write {}", e.p.user(".ssh/config").display()),
    ] {
        assert!(at(&log, &written) < reload, "{written}: {log:?}");
    }
    // A running older service would make systemd refuse the sockets, so it stops first.
    assert!(reload < stop && stop < sockets, "{log:?}");
    // Nothing restarts the service: a socket starts it on the next connection.
    assert!(!log.iter().any(|l| l.contains("restart")), "{log:?}");
    // The stock agent goes last, after every step that can fail.
    let signer_stop = at(&log, &format!("run {}", seat::STOP_SIGNER.join(" ")));
    assert!(sockets < signer_stop, "{log:?}");
    let removed = at(&log, &format!("remove {}", signer.display()));
    assert!(signer_stop < removed, "{log:?}");
    assert!(
        log[removed..]
            .iter()
            .all(|l| l.starts_with("remove ") && l.contains("remote-approval")),
        "{log:?}"
    );
}

#[test]
fn a_failed_systemctl_step_fails_the_install_and_keeps_the_signer() {
    use std::os::unix::fs::PermissionsExt;
    let (e, o) = seat_env();
    let leftovers = old_signer(&e);
    // The systemctl the install runs under a test root: it refuses to start the sockets, as
    // systemd does while an older service holds them.
    let systemctl = e.p.sys("/usr/bin/systemctl");
    fs::create_dir_all(systemctl.parent().expect("parent")).expect("dir");
    fs::write(
        &systemctl,
        "#!/bin/sh\ncase \" $* \" in *\" enable \"*) exit 1;; esac\nexit 0\n",
    )
    .expect("stand-in");
    fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o755)).expect("chmod");
    let err = seat::install(&e.p, &o, &mut quiet()).expect_err("install must fail");
    assert!(
        err.to_string()
            .contains("systemctl --user enable --now remote-approval-seat.socket"),
        "{err}"
    );
    for f in &leftovers {
        assert_eq!(fs::read_to_string(f).expect("signer kept"), "old");
    }
}

fn seat_cfg(forward: bool) -> SeatConfig {
    load_seat(
        &format!(
            "[[key]]\nfile = \"/k/a\"\npurposes = [\"login\"]\nlogins = [\"root@basement\"]\n\
             [[key]]\nfile = \"/k/b\"\npurposes = [\"login\", \"approval\"]\nlogins = [\"admin@basement\"]\n\
             [[key]]\nfile = \"/k/c\"\npurposes = [\"approval\"]\n\
             [[host]]\nalias = \"basement-root\"\nhost = \"basement\"\nforward = {forward}\n"
        ),
        Path::new("/home/x"),
    )
    .expect("seat config")
}

#[test]
fn ssh_block_per_host() {
    let block = seat::ssh_block(&seat_cfg(true), "${XDG_RUNTIME_DIR}");
    assert!(
        block.starts_with(BLOCK_BEGIN) && block.contains(BLOCK_END),
        "{block}"
    );
    for want in [
        "Host basement-root\n",
        "IdentityAgent ${XDG_RUNTIME_DIR}/remote-approval/local.sock",
        "IdentityFile /k/a.pub",
        "IdentityFile /k/b.pub",
        "IdentitiesOnly yes",
        "Tag no-auth-turn",
        "ForwardAgent ${XDG_RUNTIME_DIR}/remote-approval/seat.sock",
    ] {
        assert!(block.contains(want), "missing {want:?} in {block}");
    }
    assert!(
        !block.contains("/k/c"),
        "an approval-only key is never offered: {block}"
    );
    let block = seat::ssh_block(&seat_cfg(false), "${XDG_RUNTIME_DIR}");
    assert!(!block.contains("ForwardAgent"), "{block}");
}

#[test]
fn install_writes_only_inside_the_block() {
    let (e, o) = seat_env();
    let config = e.p.user(".ssh/config");
    let before = "# mine\nHost hand\n    User me\n";
    let after = "\nHost other\n    Port 2222\n";
    fs::write(&config, format!("{before}{after}")).expect("config");
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let text = fs::read_to_string(&config).expect("config");
    let begin = text.find(BLOCK_BEGIN).expect("block");
    let end = text.find(BLOCK_END).expect("end") + BLOCK_END.len();
    let outside = format!("{}{}", &text[..begin], text[end..].trim_start_matches('\n'));
    assert_eq!(outside, format!("{before}{after}"));
}

#[test]
fn target_files_generated() {
    let e = env();
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    for name in ["trusted", "seats"] {
        let text =
            fs::read_to_string(e.p.sys(&format!("/etc/remote-approval/{name}"))).expect(name);
        assert_eq!(
            text.lines().next(),
            Some(GENERATED.replace("{}", layout::TARGET_CONFIG).as_str())
        );
    }
    let trusted = fs::read_to_string(e.p.sys("/etc/remote-approval/trusted")).expect("trusted");
    assert_eq!(
        trusted.lines().nth(1),
        Some(format!("ssh-sk {SK_KEY} approval-a").as_str())
    );
}

#[test]
fn doctor_reports_drift() {
    let e = env();
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    target::install_user(&e.p, &mut quiet()).expect("user");
    fs::write(
        e.p.sys(layout::TARGET_CONFIG),
        "trusted = []\nseats = [\"main\"]\n",
    )
    .expect("cfg");
    let trusted = e.p.sys(layout::TRUSTED_FILE);
    fs::write(&trusted, "# edited by hand\n").expect("edit");
    let checks = doctor::target(&e.p);
    let drift: Vec<_> = checks
        .iter()
        .filter(|c| c.status == doctor::Status::Fail)
        .collect();
    assert!(
        drift.iter().any(|c| c.what.contains(layout::TRUSTED_FILE)),
        "{checks:?}"
    );
}

#[test]
fn uninstall_keeps_target_toml() {
    let e = env();
    target::install_root(&e.p, Some(&tcfg()), &mut quiet()).expect("root");
    fs::write(e.p.sys(layout::TARGET_CONFIG), "seats = []\n").expect("cfg");
    target::uninstall_root(&e.p, &mut quiet()).expect("uninstall");
    assert!(e.p.sys(layout::TARGET_CONFIG).is_file());
    assert!(!e.p.sys(layout::TRUSTED_FILE).exists());
}

#[test]
fn old_flags_refused() {
    for flag in ["--host", "--key", "--trusted", "--seats"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_remote-approval-install"))
            .args(["install", "--role", "seat", flag, "x"])
            .output()
            .expect("run");
        assert_eq!(out.status.code(), Some(2), "{flag}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("use the config file"));
    }
}

#[test]
fn seat_uninstall_keeps_seat_toml_and_doctor_reports_seat_drift() {
    let (e, o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let toml = e.p.user(layout::SEAT_CONFIG);
    fs::write(
        &toml,
        format!(
            "[[host]]\nalias = \"other\"\n[[key]]\nfile = \"{}\"\npurposes = [\"approval\"]\n",
            e.p.user(".ssh/id_test_sk").display()
        ),
    )
    .expect("toml");
    let drift: Vec<_> = doctor::seat(&e.p)
        .into_iter()
        .filter(|c| c.status == doctor::Status::Fail)
        .map(|c| c.what)
        .collect();
    assert_eq!(drift, ["~/.ssh/config block matches seat.toml"]);
    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    assert!(toml.is_file());
}

#[test]
fn install_with_no_hosts_strips_the_old_block() {
    let (e, mut o) = seat_env();
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    assert!(
        fs::read_to_string(e.p.user(".ssh/config"))
            .expect("config")
            .contains("ForwardAgent")
    );
    o.cfg.hosts.clear();
    seat::install(&e.p, &o, &mut quiet()).expect("again");
    assert_eq!(
        fs::read_to_string(e.p.user(".ssh/config")).expect("config"),
        "Host laptop\n    User ntw\n"
    );
    fs::write(
        e.p.user(layout::SEAT_CONFIG),
        "[[key]]\nfile = \"/x\"\npurposes = [\"approval\"]\n",
    )
    .expect("toml");
    let drift: Vec<_> = doctor::seat(&e.p)
        .into_iter()
        .filter(|c| c.what.contains("block"))
        .collect();
    assert!(
        drift.iter().all(|c| c.status == doctor::Status::Ok),
        "{drift:?}"
    );
}

#[test]
fn the_old_plugin_id_is_migrated_on_install_and_uninstall() {
    let legacy = "ntw.auth-cards";
    let setup = |e: &Env| {
        let plugins = e.p.user(".config/omarchy/plugins");
        fs::create_dir_all(&plugins).expect("dir");
        std::os::unix::fs::symlink("/old/plugin", plugins.join(legacy)).expect("link");
        fs::write(
            e.p.user(".config/omarchy/shell.json"),
            format!("{{\"plugins\": [{{\"id\": \"{legacy}\"}}, {{\"id\": \"keep\"}}]}}\n"),
        )
        .expect("json");
    };
    let (e, o) = seat_env();
    setup(&e);
    seat::install(&e.p, &o, &mut quiet()).expect("seat");
    let json = fs::read_to_string(e.p.user(".config/omarchy/shell.json")).expect("json");
    assert!(!json.contains(legacy) && json.contains("keep"), "{json}");
    assert!(json.contains("remote-approval.auth-cards"));
    assert!(fs::symlink_metadata(e.p.user(".config/omarchy/plugins/ntw.auth-cards")).is_err());

    let (e, _) = seat_env();
    setup(&e);
    seat::uninstall(&e.p, &mut quiet()).expect("uninstall");
    let json = fs::read_to_string(e.p.user(".config/omarchy/shell.json")).expect("json");
    assert!(!json.contains(legacy) && json.contains("keep"), "{json}");
    assert!(fs::symlink_metadata(e.p.user(".config/omarchy/plugins/ntw.auth-cards")).is_err());
}
