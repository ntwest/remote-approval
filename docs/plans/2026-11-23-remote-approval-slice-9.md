# Remote approval slice 9: desktop requests — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A request from B's own desktop goes to B's local prompt when B is unlocked (you are
probably at B), and to the connected seat when B is locked.

**Architecture:** A new `host-lock` crate reads B's lock state from Hyprland's socket the way
Omarchy's `omarchy-hyprland-session-locked` does. `seat-locator` gains step 0's desktop rule and
step 5, and reports why it found no seat; `approve-pam` passes it the lock check and logs the
reason when it steps aside.

**Tech Stack:** Rust 2024 workspace at `/mnt/work/projects/remote-approval` (`just check-all`),
serde_json for Hyprland's reply.

**Spec:** [`docs/specs/2026-11-22-remote-approval-design.md`](../specs/2026-11-22-remote-approval-design.md),
"Choosing the seat": step 0 (second bullet), step 5, and "B's own seat never joins".

## Global Constraints

- A request counts as from the desktop when its requester is in no SSH login session and has no
  `HERDR_PANE_ID` in its environment (here: no SSH leader among its ancestors, and
  `Requester::in_herdr` false).
- Step 0: a desktop request while B is unlocked steps aside at once. B locked: the request goes to
  the remote seats (step 5). An explicit seat choice overrides both.
- Step 5 sends to every connected seat. Racing several is slice 7, not built: with more than one
  connected seat, step aside and say so.
- Lock state as Omarchy's script decides it: a monitor whose `solitaryBlockedBy` holds `LOCK` means
  locked; otherwise a monitor whose list lacks `WORKSPACE` means unlocked; otherwise unknown.
- Unknown lock state counts as unlocked here (the request stays with B's own prompt), as the
  script's note says callers branching only on success do. The seat side keeps treating unknown as
  locked; that is a refusal there, a step-aside here.
- Hyprland's socket: `<runtime_dir>/hypr/<instance>/.socket.sock`; write `j/monitors`, read to EOF,
  a JSON array. Stale instance folders stay behind; a socket that refuses or stays silent past
  500 ms is skipped. Any reachable instance locked means locked.
- `approve-pam` writes nothing to stdout or stderr; every outcome here is a step-aside or a seat.

## Review Focus

1. Several Hyprland instance folders, only one live: the live one decides (pinned in Task 1).
2. A Hyprland socket that accepts and never answers: the check ends in about 500 ms, unknown
   (pinned in Task 1).
3. A `pkexec` typed in a terminal on B's desktop (its shell's ancestors are the terminal and the
   compositor, no SSH): a desktop request (pinned in Task 2).
4. A desktop request with an `--all` choice set: goes to the chosen seat, locked or not (pinned in
   Task 2).
5. Two SSH sessions from the same seat with B locked: one connected seat, not "several" (pinned in
   Task 2).

---

### Task 1: `host-lock` crate

**Files:**
- Create: `crates/host-lock/Cargo.toml`, `crates/host-lock/src/lib.rs`
- Test: `crates/host-lock/tests/lock.rs`

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Lock { Locked, Unlocked, Unknown }`
  - `pub fn from_monitors(json: &str) -> Lock` (the rule in Global Constraints; bad JSON is
    `Unknown`).
  - `pub fn hyprland(runtime_dir: &Path) -> Lock`: every `<runtime_dir>/hypr/*/.socket.sock`,
    500 ms per socket for connect, write and read; any `Locked` wins, else any `Unlocked`, else
    `Unknown`.

- [ ] **Step 1: Write the failing tests:** `lock_on_any_monitor_is_locked`
  (`[{"solitaryBlockedBy":["LOCK"]},{"solitaryBlockedBy":["WINDOWED"]}]` → `Locked`),
  `a_readable_monitor_without_lock_is_unlocked` (`[{"solitaryBlockedBy":["WINDOWED","CANDIDATE"]}]`
  → `Unlocked`, the reply seen on main), `only_workspace_blocked_is_unknown`,
  `missing_list_is_unlocked` (`[{}]`), `bad_json_is_unknown`;
  with fake listeners under a temp `hypr/`: `a_live_instance_decides_among_stale_ones` (two
  folders without a socket, one dead socket file, one live listener answering locked → `Locked`),
  `a_silent_socket_is_unknown_quickly` (accepts, never answers; under 1.5 s), `no_hypr_dir_is_unknown`.
- [ ] **Step 2: Run** `cargo test -p host-lock` — Expected: fails to compile.
- [ ] **Step 3: Implement** with `std::os::unix::net::UnixStream` and read/write timeouts.
- [ ] **Step 4: Run** `just check host-lock` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(host-lock): this host's lock state from Hyprland`.

### Task 2: desktop rule and step 5 in `seat-locator`

**Files:**
- Modify: `crates/seat-locator/src/lib.rs`, `crates/seat-locator/Cargo.toml`
- Test: `crates/seat-locator/tests/locate.rs`

**Interfaces:**
- Consumes: Task 1's `Lock`.
- Produces:
  - `Source` gains `Desktop` (Display `a desktop request while this host is locked`).
  - `pub enum NoSeat { NotChosen, HostUnlocked(Lock), SeveralSeats(Vec<String>) }` with Display:
    `no seat chosen`, `desktop request while this host is unlocked` (plus `; lock state unknown`
    for `Lock::Unknown`), `desktop request with several seats connected (<a>, <b>); racing them is
    not built yet`.
  - `locate(…, host_lock: &dyn Fn() -> Lock) -> Result<Located, NoSeat>`: steps 1, 2 as now; inside
    herdr → `NotChosen`; an SSH leader among the ancestors → step 3 as now (`NotChosen` when its
    address is in no seat); otherwise a desktop request: `host_lock()` (called only here) not
    `Locked` → `HostUnlocked`; `Locked` → the distinct seats of `sessions` (through `seat_for`,
    sorted): one → `Located { seat, source: Desktop }`, none → `NotChosen`, several →
    `SeveralSeats`.

- [ ] **Step 1: Write the failing tests** (update existing ones from `Option` to `Result`), with a
  fake tree for a desktop requester (`pkexec` ← `bash` ← `foot` ← `Hyprland` ← 1) and a counting
  `host_lock`: `a_desktop_request_while_unlocked_steps_aside`,
  `unknown_lock_counts_as_unlocked`, `a_desktop_request_while_locked_goes_to_the_connected_seat`
  (`Source::Desktop`, seat `main`), `two_sessions_from_one_seat_are_one_seat`,
  `several_connected_seats_step_aside_and_name_them` (`main`, `asus`),
  `no_connected_seat_is_not_chosen`, `an_all_choice_wins_over_the_desktop_rule` (choice `asus`,
  unlocked → `asus`, `host_lock` not called), `ssh_and_herdr_requests_never_ask_the_lock`.
- [ ] **Step 2: Run** `cargo test -p seat-locator` — Expected: new tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `just check seat-locator` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(seat-locator): desktop requests by lock state`.

### Task 3: `approve-pam` wiring

**Files:**
- Modify: `crates/approve-pam/src/lib.rs`, `crates/approve-pam/src/main.rs`,
  `crates/approve-pam/Cargo.toml`, `crates/approve-pam/tests/run.rs`

**Interfaces:**
- Consumes: Tasks 1 and 2.
- Produces: `run` and `approve` take `host_lock: &dyn Fn() -> Lock`; `main.rs` passes
  `|| host_lock::hyprland(&runtime_dir)`. A `NoSeat` steps aside with `step aside: <its Display>`.
  `Source::Desktop` resolves with no leader and notes no use.

- [ ] **Step 1: Write the failing tests** in `run.rs` (a desktop requester: `SUBJECT` under a fake
  parent that is not the session leader): `a_desktop_request_while_unlocked_steps_aside`
  (logs `step aside: desktop request while this host is unlocked`),
  `a_desktop_request_while_locked_is_approved_by_the_connected_seat` (logs `seat laptop (a desktop
  request while this host is locked)`, approves). Existing tests pass `|| Lock::Unlocked`.
- [ ] **Step 2: Run** `cargo test -p approve-pam` — Expected: fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `just check-all` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(approve-pam): desktop requests by lock state`.

### Task 4: live check, spec and record

**Files:**
- Modify: the spec ("Choosing the seat": step 5 with one seat until slice 7, unknown lock counts as
  unlocked, lock read from Hyprland's socket; "Build order": slice 9 done).
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice-9/findings.md`

- [ ] **Step 1: Reinstall** the target on the Legion (`APPROVE-install-target`, the Legion's key).
- [ ] **Step 2: Legion unlocked, desktop request:** over SSH, `systemd-run --user --pipe --wait
  timeout 20 pkexec /usr/bin/true DESKTOP-UNLOCKED-no-card-on-main` (a transient user unit is in no
  login session, like a desktop app). Expected: `step aside: desktop request while this host is
  unlocked`; no card on main; the Legion's own prompt shows and the command times out.
- [ ] **Step 3: Legion locked** (ask the owner first: locking it means unlocking it at the Legion
  afterwards): lock with `loginctl lock-session` for the Legion's seat session, confirm
  `host-lock` says locked, then `… pkexec /usr/bin/true APPROVE-desktop-while-locked`. Expected:
  `seat main (a desktop request while this host is locked)`, card on main, touch approves. This
  also proves the sandboxed helper can reach Hyprland's socket.
- [ ] **Step 4: Commit** the spec; write findings with times and log lines.

## Out of scope

- Step 0's first bullet (a local herdr client on the requester's pane): needs herdr's client
  list (slice 8).
- Racing several seats (slice 7).
