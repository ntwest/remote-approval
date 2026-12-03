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

/// Run with `OMARCHY_AUTH_TURN` pointing to the sibling checkout's bin/auth-turn.
#[test]
#[ignore = "requires the sibling omarchy-auth-prompts checkout"]
fn sibling_auth_turn_registers_waits_and_releases() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let cli =
        std::env::var_os("OMARCHY_AUTH_TURN").expect("set OMARCHY_AUTH_TURN to bin/auth-turn");
    let cli = std::fs::canonicalize(cli).expect("resolve sibling auth-turn");
    let tmp = tempfile::tempdir_in("/tmp").expect("isolated auth-turn runtime");
    symlink(cli, tmp.path().join("cli")).expect("link sibling CLI");

    // Give only the CLI a private environment. Record the arguments so skipping wait on an
    // uncontended queue cannot make the test pass.
    let tool = tmp.path().join("auth-turn");
    std::fs::write(&tool, r#"#!/bin/sh
set -eu
dir=${0%/*}
echo "$1" >> "$dir/calls"
exec /usr/bin/env -i HOME="$dir" PATH=/usr/bin OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_AUTH_PROMPTS_RUNTIME="$dir" "$dir/cli" "$@"
"#).expect("write isolated launcher");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let queue = AuthTurn { tool };
    let entries = || {
        let out = Command::new(&queue.tool)
            .args(["list", "--json"])
            .output()
            .expect("list turns");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let list: serde_json::Value = serde_json::from_slice(&out.stdout).expect("queue JSON");
        list["entries"].as_array().expect("entries").clone()
    };

    let turn = queue
        .take(
            "seat queue test",
            Instant::now() + Duration::from_secs(10),
            &|| true,
        )
        .expect("acquire real turn");
    let live = entries();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0]["kind"], "ssh");
    assert_eq!(live[0]["pid"], std::process::id());
    assert_eq!(live[0]["label"], "seat queue test");
    drop(turn);
    assert_eq!(entries(), Vec::<serde_json::Value>::new());
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("calls")).expect("CLI calls"),
        "register\nwait\nlist\nrelease\nlist\n"
    );
}
