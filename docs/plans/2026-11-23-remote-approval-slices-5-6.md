# Remote approval slices 5 and 6: choosing the seat — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** B finds the seat for a request by itself: from your explicit choice (per herdr pane or
for everything, with expiry), or else from the SSH session the requester runs in. This replaces
the hand-written `$XDG_RUNTIME_DIR/remote-approval/seat` file.

**Architecture:** A `seat-choice` crate stores and expires choices under
`$XDG_RUNTIME_DIR/remote-approval/choices/`, and an `approval-seat` binary sets and shows them as
the user. A `seat-locator` crate, used by `approve-pam` as root, runs the spec's sources 1 to 3 in
order against the requester's `/proc` entries, logind's SSH sessions and the seats file. The
socket resolver gains a way to prefer the requester's own session. `approve-pam` notes each
approval that used a choice in a root-owned directory, which restarts that choice's idle clock.

**Tech Stack:** Rust 2024 workspace at `/mnt/work/projects/remote-approval` (`just check-all`:
fmt, clippy pedantic, tests), rustix, zbus (logind, already used by `socket-resolver`).

**Spec:** [`docs/specs/2026-11-22-remote-approval-design.md`](../specs/2026-11-22-remote-approval-design.md),
sections "Choosing the seat" and "Build order" (slices 5 and 6).

## Global Constraints

- Sources in order, stop at the first answer: 1 your choice for this pane (`HERDR_PANE_ID`),
  2 your choice for everything (`--all`), 3 the requester's own SSH session, outside herdr only;
  then 6, nothing found: step aside. Sources 4 and 5 are later slices.
- Step 3 never applies inside a herdr pane: a requester with `HERDR_PANE_ID` in its environment
  skips it.
- Choices live in `$XDG_RUNTIME_DIR` on B. An `--all` choice expires after 8 hours without use;
  each approval that uses it restarts the clock; `--for <duration>` sets a different length. A
  pane choice follows the same idle rule and ends when the pane closes. Expired means `auto`.
- Seat names: `[A-Za-z0-9._-]`, at most 64 bytes (`MAX_SEAT_NAME` in `approve-pam`). `auto`
  clears the choice. A named seat with no session from it: step aside, never another seat.
- Seat names map to addresses only through the root-owned `/etc/remote-approval/seats`; a session
  from an address in no seat's line gives no seat.
- `approve-pam` writes nothing to stdout or stderr, and every failure other than the owner's no
  steps aside (see "Escape is a hard no").
- Reads of user-owned files by `approve-pam` (root) open with `O_NOFOLLOW`, require a regular file
  owned by the requester's uid, and read a bounded size, as `read_seat` does today.

## Review Focus

1. A choice file that is a symlink, a FIFO, owned by another uid, or oversized: ignored, as if no
   choice (pinned in Task 1).
2. An SSH session from an address the seats file does not list: no seat from step 3, step aside
   (pinned in Task 3).
3. A requester inside a herdr pane whose process tree still descends from an SSH session (herdr
   started in the foreground over SSH): step 3 must not apply (pinned in Task 3).
4. A pane id from the requester's environment with odd characters (`/`, `..`, newlines, 200
   bytes): never reaches a path; treated as no pane (pinned in Task 1).
5. A choice set, then the seat's SSH session gone: step aside with "no session from seat", not a
   fall-through to step 3 (pinned in Task 5).

---

### Task 1: `seat-choice` crate

**Files:**
- Create: `crates/seat-choice/Cargo.toml`, `crates/seat-choice/src/lib.rs`
- Test: `crates/seat-choice/tests/choice.rs`

**Interfaces:**
- Produces:
  - `pub enum Scope { Pane(String), All }` and `Scope::pane(id: &str) -> Option<Scope>` (valid
    ids: 1 to 64 bytes of `[A-Za-z0-9:_-]`; herdr's look like `w93:pA`).
  - `Scope::file_name(&self) -> String`: `all` or `pane-<id>`.
  - `pub struct Choice { pub seat: String, pub set_unix: u64, pub idle_secs: u64 }`
  - `pub const DEFAULT_IDLE_SECS: u64 = 8 * 3600;`
  - `pub fn valid_seat(name: &str) -> bool` (the seat-name rule above; `auto` is valid).
  - `pub fn store(dir: &Path, scope: &Scope, seat: &str, idle_secs: u64, now: u64) -> io::Result<()>`:
    `seat == "auto"` removes the file; otherwise writes `seat=<name>\nset=<unix>\nidle=<secs>\n`
    through a temporary file and rename, mode 0600, creating `dir` 0700.
  - `pub fn load(dir: &Path, uid: u32, scope: &Scope) -> Option<Choice>`: the safe read (see Global
    Constraints), at most 256 bytes, all three keys required.
  - `pub fn live_seat(c: &Choice, used_unix: Option<u64>, now: u64) -> Option<&str>`: the seat if
    `now < max(set_unix, used_unix) + idle_secs`.
  - `pub fn used_unix(used_dir: &Path, uid: u32, scope: &Scope) -> Option<u64>`: mtime of
    `<used_dir>/<uid>-<file_name>`; `pub fn note_used(used_dir: &Path, uid: u32, scope: &Scope)`
    touches it (errors dropped).
  - `pub fn parse_duration(s: &str) -> Option<u64>`: `90`, `30m`, `8h`, `2d` to seconds; 0 or
    over 30 days is `None`.

- [ ] **Step 1: Write the failing tests** in `tests/choice.rs`:
  `store_then_load_round_trips`, `auto_removes_the_choice`,
  `a_choice_expires_after_its_idle_time` (`live_seat` with `now = set + idle` is `None`, one
  second earlier is the seat), `a_use_restarts_the_clock` (`used_unix = set + idle - 1`, `now =
  set + idle + 10` is live), `symlink_fifo_foreign_or_oversized_files_are_no_choice`,
  `odd_pane_ids_are_refused` (`"a/b"`, `".."`, `"a\nb"`, 65 bytes, `""` give `None`; `"w93:pA"`
  is `Some`), `durations_parse` (`"90"→90`, `"30m"→1800`, `"8h"→28800`, `"2d"→172800`, `"0"`,
  `"31d"`, `"x"` → `None`).
- [ ] **Step 2: Run** `cargo test -p seat-choice` — Expected: fails to compile (crate empty).
- [ ] **Step 3: Implement** the interfaces above in `src/lib.rs`. Reuse the `read_seat` approach
  from `crates/approve-pam/src/lib.rs:187` (rustix `open` with `NOFOLLOW | NONBLOCK`, `fstat`).
- [ ] **Step 4: Run** `just check seat-choice` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(seat-choice): store and expire seat choices`.

### Task 2: `approval-seat` command

**Files:**
- Create: `crates/approval-seat/Cargo.toml`, `crates/approval-seat/src/main.rs`
- Test: `crates/approval-seat/tests/cli.rs`

**Interfaces:**
- Consumes: Task 1.
- Produces: the binary `approval-seat`:
  - `approval-seat use <seat|auto> [--all] [--for <duration>]`: without `--all` it needs
    `HERDR_PANE_ID` (a valid pane id), else exits 2 with `not in a herdr pane; add --all`. A seat
    other than `auto` must be a name in the seats file, else exit 2 with `unknown seat <x>; known:
    <names>`.
  - `approval-seat show`: one line per scope, `this pane (<id>): main, 7h 12m left`, `everything:
    auto`.
  - Paths: `$XDG_RUNTIME_DIR/remote-approval/choices`, seats file `/etc/remote-approval/seats`,
    used notes `/run/remote-approval/used`. Tests override the last two with
    `APPROVAL_SEAT_SEATS` and `APPROVAL_SEAT_USED` (safe: the command only reads them to validate
    and display).
  - Closed panes: `use` and `show` run `herdr pane list` and remove `pane-*` choices for panes it
    does not list. If `herdr` is missing or fails, nothing is removed.

- [ ] **Step 1: Write the failing tests** in `tests/cli.rs`, running the binary with a temporary
  `XDG_RUNTIME_DIR`, seats file `main 100.64.0.10`, and `PATH` holding a fake `herdr` script that
  prints `{"result":{"panes":[{"pane_id":"w1:p1"}]}}`:
  `use_all_then_show`, `use_in_a_pane_scopes_to_the_pane`, `use_outside_a_pane_needs_all`
  (exit 2, message), `unknown_seat_is_refused` (exit 2, lists `main`), `use_auto_clears`,
  `for_sets_the_idle_time` (`--for 30m` → `show` says `30m left` or `29m`),
  `a_closed_panes_choice_is_dropped` (choice for `w1:p9` gone after `show`),
  `herdr_missing_drops_nothing`.
- [ ] **Step 2: Run** `cargo test -p approval-seat` — Expected: fails (binary missing).
- [ ] **Step 3: Implement** `main.rs`; parse arguments by hand (no new dependency), print errors
  to stderr.
- [ ] **Step 4: Run** `just check approval-seat` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(approval-seat): set and show the approval seat`.

### Task 3: `seat-locator` crate, sources 1 to 3

**Files:**
- Create: `crates/seat-locator/Cargo.toml`, `crates/seat-locator/src/lib.rs`,
  `crates/seat-locator/src/proc.rs`
- Modify: `crates/socket-resolver/src/sessions.rs` (add `SeatFile::seat_for(&self, ip: IpAddr) ->
  Option<String>`)
- Test: `crates/seat-locator/tests/locate.rs`, `crates/socket-resolver/tests/seat_file.rs`

**Interfaces:**
- Consumes: Task 1; `socket_resolver::{SshSession, SeatFile}`.
- Produces:
  - `pub struct Requester { pub pane: Option<Scope>, pub ancestors: Vec<u32> }` and
    `pub fn requester(proc_root: &Path, pid: u32) -> Requester`: `pane` from `HERDR_PANE_ID` in
    `<proc_root>/<pid>/environ` (bounded read, 1 MiB) through `Scope::pane`; `ancestors` is `pid`
    then each parent from `<proc_root>/<n>/stat`, at most 64, stopping at pid 1.
  - `pub enum Source { Pane, All, SshSession { leader_pid: u32 } }` with a `Display` for logs:
    `this pane's choice`, `your choice for everything`, `this SSH session`.
  - `pub struct Located { pub seat: String, pub source: Source }`
  - `pub fn locate(r: &Requester, choices: &Path, used: &Path, uid: u32, now: u64,
    sessions: &[SshSession], seats: &SeatFile) -> Option<Located>`: source 1 (pane choice,
    live), 2 (`all` choice, live), 3 (only when `r.pane` is `None`: the first ancestor that is
    the `leader_pid` of one of `sessions`, whose `remote_host` parses as an address `seats`
    maps to a seat), else `None`.

- [ ] **Step 1: Write the failing tests.** In `locate.rs`, with a fake proc tree (`stat` lines
  `"<pid> (bash) S <ppid> …"`, `environ` NUL-separated) and fixture sessions:
  `pane_choice_wins_over_all`, `all_choice_when_no_pane_choice`,
  `expired_choices_fall_through_to_the_ssh_session`,
  `the_requesters_ssh_session_names_the_seat` (requester → bash → user `sshd-session` → leader
  4000 with `remote_host` `100.64.0.10` → `main`, `Source::SshSession { leader_pid: 4000 }`),
  `an_ssh_session_from_an_unlisted_address_gives_no_seat`,
  `inside_a_herdr_pane_the_ssh_session_is_not_used` (same tree plus `HERDR_PANE_ID=w1:p1`, no
  choices → `None`), `a_bad_pane_id_is_no_pane`, `ancestry_stops_at_64`.
  In `seat_file.rs`: `seat_for_maps_an_address_back_to_its_seat`.
- [ ] **Step 2: Run** `cargo test -p seat-locator -p socket-resolver` — Expected: fails.
- [ ] **Step 3: Implement.** `proc.rs` parses `stat` from the last `)` (comm may hold spaces).
- [ ] **Step 4: Run** `just check seat-locator && just check socket-resolver` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(seat-locator): explicit choices, then the requester's SSH session`.

### Task 4: the resolver prefers the requester's session

**Files:**
- Modify: `crates/socket-resolver/src/lib.rs:55-110`
- Test: `crates/socket-resolver/tests/resolve.rs`

**Interfaces:**
- Produces: `pub fn resolve_from(seat: &str, leader: Option<u32>, uid: u32, home: &Path,
  sessions: &dyn Sessions, addrs: &dyn SeatAddresses) -> Option<Resolved>`: as `resolve`, but
  with `Some(leader)` only that session's socket qualifies. `resolve` becomes
  `resolve_from(seat, None, …)`.

- [ ] **Step 1: Write the failing test** `a_named_leader_picks_its_own_socket_not_the_newest`
  (two sessions from the same seat, the other one's socket newer).
- [ ] **Step 2: Run** `cargo test -p socket-resolver` — Expected: fails (no `resolve_from`).
- [ ] **Step 3: Implement** by filtering `leaders` to `leader` when given.
- [ ] **Step 4: Run** `just check socket-resolver` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(socket-resolver): resolve one session's socket`.

### Task 5: `approve-pam` uses the locator; install and doctor

**Files:**
- Modify: `crates/approve-pam/src/lib.rs` (`Config`, `approve`; remove `read_seat`),
  `crates/approve-pam/src/main.rs`, `crates/approve-pam/tests/run.rs`
- Modify: `crates/remote-approval-install/src/target.rs`, `src/doctor.rs`,
  `assets/tmpfiles.conf`, `assets/helper-dropin.conf`, `tests/install.rs`

**Interfaces:**
- Consumes: Tasks 1, 3, 4.
- Produces: `Config` gains `choices: PathBuf` (`<runtime_dir>/remote-approval/choices`) and
  `used: PathBuf` (`/run/remote-approval/used`); `approve` calls `seat_locator::requester(proc_root,
  record.subject_pid)` and `locate(…)` after finding the record, logs `seat <name> (<source>)`,
  resolves with `resolve_from(seat, leader, …)` (leader only for `Source::SshSession`), and on a
  verified signature calls `note_used` for `Source::Pane`/`Source::All`. `None` from `locate`
  steps aside with `no seat chosen`.
- Install: tmpfiles `d /run/remote-approval/used 0755 root root -`; drop-in
  `ReadWritePaths=-/run/remote-approval/used`; `install_user` copies `approval-seat` to
  `~/.local/bin/approval-seat` (0755) and `uninstall_user` removes it; doctor checks
  `approval-seat installed`.

- [ ] **Step 1: Write the failing tests.** In `run.rs`, change the fixture to write the seat as an
  `all` choice (`seat_choice::store`) instead of the `seat` file, keep every existing test, and
  add: `the_requesters_ssh_session_is_used_with_no_choice` (fake proc ancestry from `SUBJECT` to
  the session leader, `FakeSessions` leader matching), `a_chosen_seat_without_a_session_steps_aside`
  (choice `main`, sessions from another address → `step aside: no session from seat main`, no
  fall-through), `an_approval_restarts_the_choice_clock` (used note exists after approval). In
  `install.rs`: `approval_seat_is_installed_and_removed`, `the_helper_may_write_used_notes`.
- [ ] **Step 2: Run** `cargo test -p approve-pam -p remote-approval-install` — Expected: new tests
  fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `just check-all` — Expected: PASS, every crate.
- [ ] **Step 5: Commit** `feat(approve-pam): find the seat from choices and the SSH session`.

### Task 6: live check, spec and record

**Files:**
- Modify: the spec, section "Choosing the seat" (used notes under `/run/remote-approval/used`,
  pane closing checked by `approval-seat` through `herdr pane list`, slash commands deferred to
  agent-plugins) and "Build order" (slices 5 and 6 done, with the date).
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-slices-5-6/findings.md`

- [ ] **Step 1: Reinstall** the target on the Legion (one approval with the Legion's key,
  `APPROVE-install-target`) and remove the hand-written seat file
  `/run/user/1000/remote-approval/seat`.
- [ ] **Step 2: No choice, SSH shell from main:** `pkexec /usr/bin/true APPROVE-from-ssh-session`.
  Expected: Legion logs `seat main (this SSH session)`; card on main; touch approves.
- [ ] **Step 3: Inside a herdr pane on the Legion with no choice:** the same command named
  `NO-CARD-expected-herdr-pane`. Expected: `step aside: no seat chosen`, no card on main.
- [ ] **Step 4: `approval-seat use main` in that pane, `approval-seat show`,** then
  `APPROVE-pane-choice`. Expected: `seat main (this pane's choice)`, touch approves, `show`
  reports the clock restarted.
- [ ] **Step 5: `approval-seat use auto` and `use auto --all`;** confirm `show` says `auto`.
- [ ] **Step 6: Commit** the spec; write findings with times and log lines.

## Out of scope

- The `/seat` slash commands for Claude, Codex and Grok. agent-plugins ships through its own
  release pipeline and has no command-carrying plugin yet; they follow as a small plan there.
  Until then `approval-seat` works from any shell or agent.
- Sources 4 (herdr clients) and 5 (desktop requests), the step-0 desktop rule, and the race.
