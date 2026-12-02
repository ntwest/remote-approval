//! The installer's asset files spell the same paths and names as `layout`.

use remote_approval_install::target::{PAM_LINE, PAM_REFUSED_LINE};

fn asset(path: &str) -> String {
    std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).expect(path)
}

#[test]
fn tmpfiles_create_the_run_dirs() {
    let t = asset("assets/tmpfiles.conf");
    for dir in [
        layout::RUN_DIR,
        layout::SPOOL_DIR,
        layout::REFUSED_DIR,
        layout::USED_DIR,
    ] {
        assert!(
            t.lines().any(|l| l.starts_with(&format!("d {dir} "))),
            "{dir}\n{t}"
        );
    }
}

#[test]
fn the_helper_may_write_the_note_dirs() {
    let d = asset("assets/helper-dropin.conf");
    for dir in [layout::REFUSED_DIR, layout::USED_DIR] {
        assert!(
            d.lines().any(|l| l == format!("ReadWritePaths=-{dir}")),
            "{dir}\n{d}"
        );
    }
}

#[test]
fn units_use_the_runtime_sockets_and_user_lib() {
    for (unit, sock) in [
        ("seat", layout::SEAT_SOCKET),
        ("local", layout::LOCAL_SOCKET),
    ] {
        let text = asset(&format!("assets/remote-approval-{unit}.socket"));
        let want = format!("%t/{}/{sock}", layout::RUNTIME_SUBDIR);
        assert!(text.contains(&want), "{text}");
    }
    let proxy = asset("assets/remote-approval-proxy.service");
    assert!(
        proxy.contains(&format!(
            "ExecStart=%h/{}/seat-agent-proxy",
            layout::USER_LIB_SUBDIR
        )),
        "{proxy}"
    );
    // `systemctl --user reload` reaches the service's SIGHUP handler.
    assert!(
        proxy
            .lines()
            .any(|l| l == "ExecReload=/bin/kill -HUP $MAINPID"),
        "{proxy}"
    );
}

#[test]
fn the_polkit_rule_runs_the_installed_recorder() {
    let rule = std::fs::read_to_string(format!(
        "{}/../../polkit/90-remote-approval.rules",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("rule");
    assert!(
        rule.contains(&format!("\"{}\"", layout::APPROVAL_RECORD)),
        "{rule}"
    );
}

#[test]
fn the_pam_lines_run_the_installed_approve_pam() {
    assert!(PAM_LINE.ends_with(&format!("pam_exec.so quiet {}", layout::APPROVE_PAM)));
    assert!(PAM_REFUSED_LINE.ends_with(&format!(
        "{} {}",
        layout::APPROVE_PAM,
        layout::WAS_REFUSED_FLAG
    )));
}

#[test]
fn the_seat_skill_names_the_seats_file() {
    let s = asset("assets/skills/approval-seat/SKILL.md");
    assert!(s.contains(&format!("`{}`", layout::SEATS_FILE)), "{s}");
}
