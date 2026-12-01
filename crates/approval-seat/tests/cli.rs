//! `approval-seat` as the user runs it.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    /// A runtime dir, a seats file naming `main`, a used-notes dir, and a fake `herdr` that lists
    /// only pane `w1:p1` on whichever server invokes it.
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(tmp.path().join("run")).expect("run");
        std::fs::create_dir_all(tmp.path().join("used")).expect("used");
        std::fs::write(tmp.path().join("seats"), "# seats\nmain 100.64.0.10\n").expect("seats");
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        Self { tmp }.with_herdr(r#"printf '%s' '{"result":{"panes":[{"pane_id":"w1:p1"}]}}'"#)
    }

    fn with_herdr(self, body: &str) -> Self {
        let herdr = self.tmp.path().join("bin/herdr");
        std::fs::write(&herdr, format!("#!/bin/sh\n{body}\n")).expect("herdr");
        std::fs::set_permissions(&herdr, std::fs::Permissions::from_mode(0o755)).expect("mode");
        self
    }

    fn choices(&self) -> PathBuf {
        self.tmp.path().join("run/remote-approval/choices")
    }

    fn run(&self, pane: Option<&str>, args: &[&str]) -> Output {
        self.run_at("/run/user/1000/herdr.sock", pane, args)
    }

    fn run_at(&self, socket: &str, pane: Option<&str>, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_approval-seat"));
        cmd.env_clear()
            .env("XDG_RUNTIME_DIR", self.tmp.path().join("run"))
            .env("APPROVAL_SEAT_SEATS", self.tmp.path().join("seats"))
            .env("APPROVAL_SEAT_USED", self.tmp.path().join("used"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.tmp.path().join("bin").display()),
            )
            .args(args);
        if let Some(p) = pane {
            cmd.env("HERDR_PANE_ID", p);
            cmd.env("HERDR_SOCKET_PATH", socket);
        }
        cmd.output().expect("runs")
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn exists(dir: &Path, name: &str) -> bool {
    dir.join(name).exists()
}

fn pane_file(socket: &str, pane: &str) -> String {
    seat_choice::Scope::pane(socket, pane)
        .expect("scope")
        .file_name()
}

#[test]
fn use_all_then_show() {
    let e = Env::new();
    let set = e.run(None, &["use", "main", "--all"]);
    assert!(set.status.success(), "{}", err(&set));
    let show = e.run(None, &["show"]);
    assert!(show.status.success());
    assert!(
        out(&show).contains("everything: main, 7h 59m left")
            || out(&show).contains("everything: main, 8h 0m left"),
        "{}",
        out(&show)
    );
}

#[test]
fn use_in_a_pane_scopes_to_the_pane() {
    let e = Env::new();
    assert!(e.run(Some("w1:p1"), &["use", "main"]).status.success());
    assert!(exists(
        &e.choices(),
        &pane_file("/run/user/1000/herdr.sock", "w1:p1")
    ));
    assert!(!exists(&e.choices(), "all"));
    let show = out(&e.run(Some("w1:p1"), &["show"]));
    assert!(show.contains("this pane (w1:p1): main,"), "{show}");
    assert!(show.contains("everything: auto"), "{show}");
}

#[test]
fn use_outside_a_pane_needs_all() {
    let e = Env::new();
    let o = e.run(None, &["use", "main"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        err(&o).contains("not in a herdr pane; add --all"),
        "{}",
        err(&o)
    );
}

#[test]
fn unknown_seat_is_refused() {
    let e = Env::new();
    let o = e.run(None, &["use", "laptop", "--all"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        err(&o).contains("unknown seat laptop; known: main"),
        "{}",
        err(&o)
    );
}

#[test]
fn use_auto_clears() {
    let e = Env::new();
    assert!(e.run(None, &["use", "main", "--all"]).status.success());
    assert!(e.run(None, &["use", "auto", "--all"]).status.success());
    assert!(!exists(&e.choices(), "all"));
    assert!(out(&e.run(None, &["show"])).contains("everything: auto"));
}

#[test]
fn for_sets_the_idle_time() {
    let e = Env::new();
    assert!(
        e.run(None, &["use", "main", "--all", "--for", "30m"])
            .status
            .success()
    );
    let show = out(&e.run(None, &["show"]));
    assert!(
        show.contains("everything: main, 30m left") || show.contains("everything: main, 29m left"),
        "{show}"
    );
    let bad = e.run(None, &["use", "main", "--all", "--for", "31d"]);
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn a_closed_panes_choice_is_dropped() {
    let e = Env::new();
    assert!(e.run(Some("w1:p9"), &["use", "main"]).status.success());
    let choice = pane_file("/run/user/1000/herdr.sock", "w1:p9");
    assert!(exists(&e.choices(), &choice));
    let _ = e.run(Some("w1:p1"), &["show"]);
    assert!(!exists(&e.choices(), &choice));
}

#[test]
fn herdr_missing_drops_nothing() {
    let e = Env::new().with_herdr("exit 1");
    assert!(e.run(Some("w1:p9"), &["use", "main"]).status.success());
    let _ = e.run(None, &["show"]);
    assert!(exists(
        &e.choices(),
        &pane_file("/run/user/1000/herdr.sock", "w1:p9")
    ));
}

#[test]
fn no_arguments_shows() {
    let e = Env::new();
    let o = e.run(None, &[]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("everything: auto"), "{}", out(&o));
}

#[test]
fn a_bare_seat_name_sets_it() {
    let e = Env::new();
    assert!(e.run(None, &["main", "--all"]).status.success());
    assert!(out(&e.run(None, &[])).contains("everything: main,"));
    assert!(e.run(None, &["auto", "--all"]).status.success());
    assert!(out(&e.run(None, &[])).contains("everything: auto"));
}

#[test]
fn a_bad_option_prints_usage() {
    let e = Env::new();
    let o = e.run(None, &["--bogus"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        err(&o)
            .contains("usage: approval-seat [use] <seat|auto> [--all] [--for <duration>] | show"),
        "{}",
        err(&o)
    );
}

#[test]
fn herdr_output_without_pane_ids_drops_nothing() {
    let e = Env::new().with_herdr(r#"printf '%s' '{"result":{"panes":[{"id":"w1:p1"}]}}'"#);
    assert!(e.run(Some("w1:p9"), &["use", "main"]).status.success());
    let _ = e.run(None, &["show"]);
    assert!(exists(
        &e.choices(),
        &pane_file("/run/user/1000/herdr.sock", "w1:p9")
    ));
}

#[test]
fn a_stuck_herdr_does_not_hang_the_command() {
    let e = Env::new().with_herdr("exec sleep 30");
    // herdr is only asked once a pane choice exists.
    assert!(e.run(Some("w1:p9"), &["use", "main"]).status.success());
    let start = std::time::Instant::now();
    let o = e.run(None, &["use", "main", "--all"]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn setting_a_choice_says_what_is_now_set() {
    let e = Env::new();
    let all = out(&e.run(None, &["main", "--all"]));
    assert!(
        all.starts_with("everything: main, ") && all.ends_with(" left\n"),
        "{all}"
    );
    let pane = out(&e.run(Some("w1:p1"), &["main", "--for", "30m"]));
    assert!(pane.starts_with("this pane (w1:p1): main, "), "{pane}");
    assert_eq!(out(&e.run(None, &["auto", "--all"])), "everything: auto\n");
}

#[test]
fn a_seat_line_without_an_address_is_unknown() {
    let e = Env::new();
    std::fs::write(e.tmp.path().join("seats"), "main 100.64.0.10\nlaptop\n").expect("seats");
    let o = e.run(None, &["laptop", "--all"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        err(&o).contains("unknown seat laptop; known: main"),
        "{}",
        err(&o)
    );
}

#[test]
fn a_server_does_not_prune_another_servers_same_pane_id() {
    let e = Env::new();
    let other_socket = "/run/user/1000/test-herdr.sock";
    assert!(
        e.run_at(other_socket, Some("w1:p2"), &["use", "main"])
            .status
            .success()
    );
    let show = e.run(Some("w1:p1"), &["show"]);
    assert!(show.status.success(), "{}", err(&show));
    assert!(
        exists(&e.choices(), &pane_file(other_socket, "w1:p2")),
        "{}",
        out(&show)
    );
}
