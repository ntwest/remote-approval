# Remote approval: modularize after slices 1-9 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give each rule and each fact one owner: paths, the seats file, `/proc` reading, choice
files, timing, the seat proxy's parts and the test fakes. Behavior stays the same except where a
copy had already drifted (noted per task).

**Architecture:** A constants-only `layout` crate for every shared path and name. Existing crates
take over what the spec gives them: `requester` reads `/proc`, `seat-choice` owns seat names and
choice files, `approval-msg` owns the challenge lifetime, `agent-wire` owns SSH strings, `card-client`
owns card text cleaning. A small `journal` crate replaces three `/dev/log` writers. The seat proxy's
496-line `conn.rs` splits into wire dispatch, the dedicated-agent state machine and card building.
Test fakes move into `testkit` features. Each task keeps `just check-all` green.

**Tech Stack:** Rust 2024 workspace `/mnt/work/projects/remote-approval` (`just check-all`).

**Spec:** [`docs/specs/2026-11-22-remote-approval-design.md`](../specs/2026-11-22-remote-approval-design.md).
Inputs: the architecture review and the duplication scan of 2026-11-23 (this session).

## Global Constraints

- Refactor, not rewrite: each task moves code behind an owner and redirects callers; old entry
  points stay only where a binary's interface needs them. Every existing test keeps passing.
- No new dependency edge may pull zbus into a light crate (`approval-seat`, `seat-choice`,
  `requester`, `layout`) or create a cycle; check with `cargo tree` per task.
- No change to the wire format, the PAM lines, the card protocol or file locations on disk.
- `approve-pam` stays silent on stdout and stderr.

## Review Focus

1. A path constant moved into `layout` but an installer asset (tmpfiles, drop-in, units, skills)
   still spells it by hand (pinned in Task 1 by a test reading the assets).
2. A seats-file line with a name but no valid address: `approval-seat` must now refuse it, as
   `approve-pam` cannot resolve it (pinned in Task 2).
3. `/proc` parsing with a command name holding `)` or spaces, after the move (pinned in Task 3).
4. The timing order the system relies on (record window = challenge life = approve-pam deadline <
   polkit agent deadline; card < sign) breaking silently (pinned in Task 4).
5. The seat proxy's busy/reset/retry behavior after the split (all existing proxy tests unchanged).

---

### Task 1: `layout` crate for shared paths and names

**Files:** Create `crates/layout/{Cargo.toml,src/lib.rs}`; modify `approve-pam/src/{main.rs,refusal.rs}`,
`approval-record/src/main.rs`, `approval-seat/src/main.rs`, `seat-agent-proxy/src/main.rs`,
`card-client/src/lib.rs`, `remote-approval-install/src/{target.rs,seat.rs,doctor.rs}`; test
`remote-approval-install/tests/assets.rs`.

**Interfaces:** Produces `layout::{SPOOL_DIR, USED_DIR, REFUSED_DIR, SEATS_FILE, TRUSTED_FILE,
LIB_DIR, POLKIT_RULE, TMPFILES, HELPER_DROPIN, RUNTIME_SUBDIR ("remote-approval"), CHOICES_SUBDIR
("choices"), SEAT_SOCKET, SIGNER_SOCKET, WAS_REFUSED_FLAG, CARDS_PLUGIN_ID}`, all `&str`, plus
`pub fn runtime_dir(uid: u32) -> PathBuf` (`/run/user/<uid>`).

- [ ] Test `assets_name_the_layout_paths`: tmpfiles.conf holds `d <SPOOL_DIR>`, `d <USED_DIR>`,
  `d <REFUSED_DIR>`; the drop-in holds `ReadWritePaths=-<USED_DIR>` and `-<REFUSED_DIR>`; the signer
  unit holds `<RUNTIME_SUBDIR>/<SIGNER_SOCKET>`; the approval-seat skill names `<SEATS_FILE>`. Run: it
  fails (crate missing). Implement, replace every literal listed in the reviews, run
  `just check-all`, commit `refactor: one layout crate for shared paths and names`.

### Task 2: `seat-choice` owns seat names, the seats file and choice files

**Files:** move `SeatFile` from `socket-resolver/src/sessions.rs` to `seat-choice/src/seats.rs`
(socket-resolver re-exports it and keeps `impl SeatAddresses for SeatFile`); add to seat-choice
`pub fn pane_scopes(dir: &Path) -> Vec<Scope>`, `pub fn forget(dir: &Path, scope: &Scope)`,
`pub fn time_left(c: &Choice, used: Option<u64>, now: u64) -> Option<u64>`; modify
`approval-seat/src/main.rs` to use them and `SeatFile::names()` (only names with a parsable
address and `valid_seat`); remove the stale "as approve-pam allows" comment.

- [ ] Tests: `seat_file_names_only_usable_seats` (`main 1.2.3.4`, `laptop not-an-ip`, `a/b 1.2.3.5`
  → `["main"]`); `pane_scopes_lists_only_valid_pane_files`; `forget_removes_one_choice`;
  approval-seat `a_seat_line_without_an_address_is_unknown` (exit 2). Drift fixed: approval-seat no
  longer accepts seats approve-pam cannot resolve. Commit `refactor: seat-choice owns seat names and
  choice files`.

### Task 3: `requester` owns `/proc`

**Files:** move `seat-locator/src/proc.rs` to `requester/src/process.rs`; add
`pub fn parent_of(proc_root: &Path, pid: u32) -> Option<u32>` used by `record.rs`, `chain.rs`,
`process.rs` and `socket-resolver` (which gains a `proc_root` parameter on `resolve_from`; callers
pass `/proc`); `requester::process::requester(proc_root, pid) -> Requester` returns the raw pane id
(`Option<String>`) and `in_herdr`; seat-locator turns it into a `Scope`. Rename the re-export so
nothing is called `seat_locator::requester`.

- [ ] Tests: `parent_of_reads_past_a_name_with_spaces_and_parens` (`"42 (a) b) S 7 …"` → 7) in
  requester; socket-resolver `resolve_from_reads_parents_under_proc_root` with a fake proc tree;
  all seat-locator tests unchanged. Commit `refactor: requester owns /proc reading`.

### Task 4: one timing budget

**Files:** `approval-msg/src/lib.rs` gains `pub const CHALLENGE_SECS: u64 = 25;`; `requester`'s
record window, `approve-pam`'s `CHALLENGE_SECS` and `DEADLINE` derive from it;
`seat-agent-proxy`'s still-waiting text uses `Limits.sign_secs`.

- [ ] Test `timing_budget_holds` in approve-pam: `RECORD_WINDOW_SECS == CHALLENGE_SECS`,
  `DEADLINE.as_secs() == CHALLENGE_SECS`, `polkit_agent::AUTH_DEADLINE.as_secs() > CHALLENGE_SECS + 1`;
  in seat-agent-proxy `default_limits_order` (`card_secs < sign_secs`, `KEY_WAIT > sign_secs`).
  Commit `refactor: one owner for the timing budget`.

### Task 5: seat proxy split, and one lock check

**Files:** `seat-agent-proxy/src/conn.rs` keeps `handle` and `sign`; new `signer.rs` (`Signer`
owning `signing`, `identities`, `key_held`, `resetting`, `reloading_until` and `reset_signer`, with
`forward`, `list_keys`, `ask_key`/`KeyAsk`, `end_stuck_sign`) and `card.rs` (card building, `rows`,
the still-waiting body); `lock.rs` implements `LockState` with `host_lock::hyprland(runtime, uid)`
(`Unknown` counts as locked), and `CommandLock` and `lock_watch` go.

- [ ] Every existing proxy test passes unchanged; new `seat-agent-proxy/tests/lock.rs` cases use a
  fake Hyprland socket (locked, unlocked, unknown → locked) in place of the script. Commit
  `refactor(seat-agent-proxy): split the agent state machine and card building; one lock check`.

### Task 6: card text and host naming

**Files:** `card-client` gains `pub fn clean_text(s: &str) -> String` (the plugin's rule, including
"… N more characters"); the proxy's notification body escapes markup over it; `classify::host_rows`
becomes `host_name(…) -> HostName { name: String, kind: RowKind }` with `RowKind` moved to
`classify`'s own small enum mapped in the proxy's `card.rs`, removing `classify → card-client`.

- [ ] Tests: `clean_text_matches_the_plugin` against cases mirrored from
  `auth-cards/plugin/test-card-model.js` (control, bidi, 512 cap with count) in
  `card-client/tests/contract.rs`; classify tests updated. Commit `refactor: card text cleaning in
  card-client; classify returns host names`.

### Task 7: shared helpers

**Files:** new `crates/journal` (`pub fn send(ident: &str, facility: u8, line: &str)` with the
debug-only test socket) used by approve-pam, seat-agent-proxy, session-agent; `agent-wire` owns
`take_string`/`put_string` for `trust` and `classify`; `polkit-agent` uses `agent_wire::set_deadline`.

- [ ] Existing tests pass; `journal` test `debug_builds_log_to_the_named_socket`. Commit
  `refactor: one journal writer and one SSH string reader`.

### Task 8: simpler contracts and test kits

**Files:** `seat-choice::ChoiceStore { dir, used, uid }`; `approve-pam::Host { sessions, addrs,
host_lock }` passed to `run`; `locate(r, &ChoiceStore, now, sessions, seats, host_lock)`; logind
read once and the snapshot passed to `resolve_from`; `SeatAddresses::seat_for` loses its default;
the two `too_many_arguments` allows go. `testkit` features: `requester` (fake proc tree),
`socket-resolver` (fake sessions and seat addresses), `card-client` (fake shell), `classify` (host
blob, session-bind and fingerprint builders); tests switch to them.

- [ ] All tests pass with the shared fakes; `cargo clippy` clean without the allows. Commit
  `refactor: smaller contracts and shared test kits`.

### Task 9: installer split and spec

**Files:** `remote-approval-install/src/target.rs` → `pam.rs` (PAM edit) and `skills.rs` (agent
skills, with doctor reading the same `SKILLS` list); the spec's module table updated to
`cargo metadata`, and the unbuilt `doctor` journal reading and frozen-watchdog handling marked
deferred.

- [ ] Test `doctor_checks_every_installed_skill` (adding a skill to `SKILLS` is enough). Run
  `just check-all`; reinstall both roles on the Legion and main and repeat one approve and one
  Escape. Commit `refactor(install): pam and skills modules; spec module table`.

## Out of scope (decisions for the owner)

- `NonceLedger` is fresh per process, so its replay check never fires; approve-pam already accepts
  only a signature over the challenge it issued. Drop it, or keep a ledger on disk?
- `approval-msg`'s `argv` carries one joined command line; renaming it is a format change.
- `seat` depends on `trust` to choose a key; the spec gives it only `approval-msg`.
