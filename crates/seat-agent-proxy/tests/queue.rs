use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use seat_agent_proxy::{AuthTurn, SeatQueue};

/// A fake `auth-turn`: `register` hands out 7, `wait` never gets a turn, `release` notes it.
fn fake_tool(dir: &std::path::Path) -> std::path::PathBuf {
    let tool = dir.join("auth-turn");
    let released = dir.join("released");
    std::fs::write(
        &tool,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n  register) echo 7 ;;\n  wait) exec sleep 30 ;;\n  release) echo \"$2\" > '{}' ;;\nesac\n",
            released.display()
        ),
    )
    .expect("tool");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    tool
}

#[test]
fn auth_turn_stops_waiting_once_the_asker_is_gone() {
    let tmp = tempfile::tempdir().expect("tmp");
    let q = AuthTurn {
        tool: fake_tool(tmp.path()),
    };
    let start = Instant::now();
    let gone_after = start + Duration::from_millis(300);
    let turn = q.take("test", start + Duration::from_secs(20), &|| {
        Instant::now() < gone_after
    });
    assert!(turn.is_none());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "took {:?}",
        start.elapsed()
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("released")).expect("released"),
        "7\n"
    );
}
