//! `approval-seat [use] <seat|auto> [--all] [--for <duration>] | show`
//!
//! With no arguments it shows the choices; a bare seat name means `use`.
//! Sets which seat approves this host's root requests: for the Herdr pane it runs in (from
//! `HERDR_SOCKET_PATH` and `HERDR_PANE_ID`), or with `--all` for everything. `auto` clears the choice. A choice lasts 8
//! hours without use unless `--for` says otherwise. `show` lists the choices with their time
//! left. Both drop choices for closed panes on their current Herdr server.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use seat_choice::{
    DEFAULT_IDLE_SECS, Scope, SeatFile, forget, load, pane_scopes, parse_duration, store,
    time_left, used_unix,
};

const USAGE: &str = "usage: approval-seat [use] <seat|auto> [--all] [--for <duration>] | show";

struct Paths {
    choices: PathBuf,
    seats: PathBuf,
    used: PathBuf,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) else {
        return fail("no XDG_RUNTIME_DIR");
    };
    // Tests point these elsewhere; the command only reads them to check names and show times.
    let paths = Paths {
        choices: layout::choices_dir(&runtime),
        seats: std::env::var_os("APPROVAL_SEAT_SEATS")
            .map_or_else(|| PathBuf::from(layout::SEATS_FILE), PathBuf::from),
        used: std::env::var_os("APPROVAL_SEAT_USED")
            .map_or_else(|| PathBuf::from(layout::USED_DIR), PathBuf::from),
    };
    let pane = herdr_scope();
    drop_closed_panes(&paths.choices, pane.as_ref());
    match args.first().map(String::as_str) {
        Some("use") => set(&paths, pane, &args[1..]),
        None | Some("show") if args.len() <= 1 => {
            show(&paths, pane.as_ref());
            ExitCode::SUCCESS
        }
        // A bare seat name is `use`, so `/seat main` can pass its arguments straight through.
        Some(first) if !first.starts_with('-') => set(&paths, pane, &args),
        _ => fail(USAGE),
    }
}

fn herdr_scope() -> Option<Scope> {
    let socket = std::env::var("HERDR_SOCKET_PATH").ok()?;
    let id = std::env::var("HERDR_PANE_ID").ok()?;
    Scope::pane(&socket, &id)
}

fn fail(message: &str) -> ExitCode {
    eprintln!("approval-seat: {message}");
    ExitCode::from(2)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn set(paths: &Paths, pane: Option<Scope>, args: &[String]) -> ExitCode {
    let Some(seat) = args.first() else {
        return fail(USAGE);
    };
    let (mut all, mut idle) = (false, DEFAULT_IDLE_SECS);
    let mut rest = args[1..].iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--all" => all = true,
            "--for" => match rest.next().and_then(|d| parse_duration(d)) {
                Some(secs) => idle = secs,
                None => {
                    return fail("--for takes a duration such as 90, 30m, 8h or 2d, at most 30d");
                }
            },
            _ => return fail(USAGE),
        }
    }
    let scope = if all {
        Scope::All
    } else {
        match pane {
            Some(p) => p,
            None => return fail("not in a herdr pane; add --all"),
        }
    };
    if seat != "auto" {
        let seats = SeatFile::read(&paths.seats);
        let known = seats.names();
        if !known.contains(&seat.as_str()) {
            return fail(&format!("unknown seat {seat}; known: {}", known.join(", ")));
        }
    }
    match store(&paths.choices, &scope, seat, idle, now()) {
        // Say what is now set, so a person or an agent sees the result.
        Ok(()) => {
            println!("{}", line(paths, &scope));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// `main, 7h 59m left`, or `auto` when there is no live choice for `scope`.
fn describe(paths: &Paths, scope: &Scope) -> String {
    let uid = rustix::process::getuid().as_raw();
    let now = now();
    load(&paths.choices, uid, scope)
        .and_then(|c| {
            let left = time_left(&c, used_unix(&paths.used, uid, scope), now)?;
            Some(format!("{}, {} left", c.seat, duration(left)))
        })
        .unwrap_or_else(|| "auto".to_owned())
}

/// One line for a choice, as `show` prints it.
fn line(paths: &Paths, scope: &Scope) -> String {
    match scope {
        Scope::Pane { id, .. } => {
            format!("this pane ({id}): {}", describe(paths, scope))
        }
        Scope::All => format!("everything: {}", describe(paths, scope)),
    }
}

fn show(paths: &Paths, pane: Option<&Scope>) {
    let describe = |scope: &Scope| describe(paths, scope);
    if let Some(p) = pane {
        println!("{}", line(paths, p));
    }
    for scope in pane_scopes(&paths.choices) {
        if pane == Some(&scope) {
            continue;
        }
        if let Scope::Pane { id, .. } = &scope {
            println!("pane {id}: {}", describe(&scope));
        }
    }
    println!("{}", line(paths, &Scope::All));
}

fn duration(secs: u64) -> String {
    let (h, m) = (secs / 3600, secs % 3600 / 60);
    if h == 0 {
        format!("{m}m")
    } else {
        format!("{h}h {m}m")
    }
}

/// Removes choices for panes Herdr no longer lists on this scope's server. If Herdr cannot be
/// asked, or the command runs outside a pane, nothing goes.
fn drop_closed_panes(dir: &Path, current: Option<&Scope>) {
    let Some((current_socket, _)) = current.and_then(Scope::pane_parts) else {
        return;
    };
    let chosen = pane_scopes(dir);
    if chosen.is_empty() {
        return;
    }
    let Some(open) = open_panes() else {
        return;
    };
    for scope in chosen {
        if let Scope::Pane { socket, id } = &scope
            && socket == current_socket
            && !open.contains(id)
        {
            forget(dir, &scope);
        }
    }
}

/// How long `herdr pane list` may take before the command gives up asking.
const HERDR_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The open herdr panes, or `None` when herdr cannot say: missing, failing, stuck past
/// `HERDR_WAIT`, or answering with panes but no readable ids.
fn open_panes() -> Option<Vec<String>> {
    use std::io::Read;
    let mut child = Command::new("herdr")
        .args(["pane", "list"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    // Read on a thread, so a large answer cannot fill the pipe while we wait.
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let Ok(out) = rx.recv_timeout(HERDR_WAIT) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    if !child.wait().is_ok_and(|s| s.success()) {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&out).ok()?;
    let panes = v["result"]["panes"].as_array()?;
    let ids: Vec<String> = panes
        .iter()
        .filter_map(|p| p["pane_id"].as_str().map(str::to_owned))
        .collect();
    if ids.is_empty() && !panes.is_empty() {
        return None;
    }
    Some(ids)
}
