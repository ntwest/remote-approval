# Remote approval slice 4: seat proxy, approval card and installer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The first real end-to-end slice. A `pkexec` on B shows a card on the seat naming the host, user and command, and runs only after you approve and touch the seat's key. Both machines are set up and removed by one installer.

**Architecture:** On the seat, a dedicated `ssh-agent` holds only the approval keys, and `seat-agent-proxy` sits in front of it on the socket SSH forwards. The proxy refuses everything that is not an `approval-msg` challenge. For a challenge it checks the seat is unlocked, takes a turn in the frozen `auth-turn` queue, shows a card through the new `auth-cards` plugin, and passes the sign request to the dedicated agent only after you approve. `remote-approval-install` sets up both roles and removes them again.

**Tech Stack:** Rust workspace `/mnt/work/projects/remote-approval` (73 tests green at `f8e5e1a`). New repo `/mnt/work/projects/auth-cards` (QML, an Omarchy shell `panel` plugin, `keepLoaded`; JS model tests run with `node`, like `ssh-askpass/plugin/test-model.js` in omarchy-auth-prompts).

**Spec:** [`docs/specs/2026-11-22-remote-approval-design.md`](../specs/2026-11-22-remote-approval-design.md): "How it works" step 8, "What the card shows", "Classifying signing requests", "Limits and deadlines", "Choosing the seat" step 0, "Locked seats", "Modules", "Install", "Spike results". Prior art: `/mnt/scratch/omarchy-auth-prompts/prior-art-scan/report.md` (3c, 4). Slice 3 evidence: `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice3/findings.md`.

**Scope:** Build-order slice 4. The desktop step-aside rule (owner decision 2026-11-23) moves to the slice that adds automatic seat sources: until then the only seat source is the explicit seat file, and an explicit choice overrides step 0, so the rule could never fire. Login classification (onward SSH), races, seat choice expiry, herdr sources and Cancelled-versus-cannot-answer stay in later slices.

## Global Constraints

- The installed omarchy-auth-prompts system is frozen. New pieces live in new files and a new plugin. Using the frozen `auth-turn` CLI (`register`, `wait`, `release`) is allowed; changing it is not.
- Read `/mnt/work/projects/omarchy-auth-prompts/skills/security-keys/SKILL.md` before any live step. Never run a libfido2 tool while a `pkexec` may be waiting on the same machine.
- Root commands: `pkexec-queued`, falling back to plain `pkexec` when it exits 69 (it refuses on the Legion). Put `APPROVE-…` in the command and say in chat before each dialog.
- Installing or changing a `keepLoaded` plugin needs `omarchy-restart-shell`, only with no `pkexec` in flight. Say so before doing it.
- Test QML and plugin changes in `gui-sandbox` first, never in the real session.
- The proxy never signs anything that `approval-msg::decode` rejects. Approval keys are added to the dedicated agent without `-c` or `-h`, and are touch-only keys (no `verify-required`).
- A lock check that exits 2 (undetermined) counts as locked, on the seat and on B.
- Card text is cleaned before display: control characters and bidirectional overrides escaped, each value capped at 512 characters with "… N more characters".
- Never `pkill -f` a pattern that appears in the same command line. Kill by pid.
- Rust gate: `just check <crate>`, `just check-all` before each commit. QML/JS gate in auth-cards: `just check` (node tests plus `qmllint` if installed).
- Logs cited by docs go to `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/` with a `SHA256SUMS`.

## Review Focus

- **A forwarded request that is not an approval challenge**, such as an `SSHSIG` blob, git signing data or SSH userauth data, must be refused without a card or a key touch. Test in Task 4.
- **Many sign requests at once** from one connection or several must leave at most one card and refuse the rest, so a flood cannot bury the real card or hold the queue. Test in Task 5.
- **The seat locks while a card is showing**: the card closes and the request is refused before any touch. Test in Task 5.
- **The challenge names a different host than the one the connection is forwarded to** (session-bind host key ≠ challenge fingerprint): the card shows a mismatch warning in place of the host row. Test in Task 4 and the card fixture in Task 2.
- **Uninstall after a partial install** (install stopped halfway) must still restore `/etc/pam.d/polkit-1` to its recorded checksum and remove every piece. Test in Task 7.

---

### Task 1: Probe the seat-side SSH settings (live, main and the Legion, no root)

**Files (scratch):** `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/probe.md`

Answers two questions the installer depends on, before code is written for them.

- [ ] **Step 1:** Start a scratch `ssh-agent` with the approval key handle as in slice 3. With `SSH_AUTH_SOCK` unset, run `ssh -v -o IdentityAgent=<scratch agent socket> -o ForwardAgent=<scratch agent socket> -o ControlPath=none -P no-auth-turn -o IdentityFile=~/.ssh/id_ed25519_sk_ntw_touch_0407 laptop 'echo $SSH_AUTH_SOCK'` (one touch for the login). Record whether `Requesting authentication agent forwarding` appears and whether the remote `SSH_AUTH_SOCK` is set.
- [ ] **Step 2:** Repeat with `IdentityAgent none` and `SSH_AUTH_SOCK` set in the environment, to confirm the slice 3 workaround.
- [ ] **Step 3:** Record in `probe.md`: the per-host `~/.ssh/config` lines the installer will write. If `IdentityAgent` makes forwarding reliable, the installer uses `IdentityAgent` pointing at the user's normal agent (or `none`) plus `ForwardAgent <proxy socket>`. Otherwise it sets `SSH_AUTH_SOCK` through `~/.config/environment.d/`. Stop and ask the owner if neither works.

### Task 2: `auth-cards` repo: display protocol and model

**Files:**
- Create: `/mnt/work/projects/auth-cards/` with `AGENTS.md` (`CLAUDE.md` symlink), `justfile`, `README.md`
- Create: `protocol/card-v1.schema.json`, `protocol/examples/{approval,approval-host-mismatch,queued,locked,closed}.json`
- Create: `plugin/CardModel.js`, `plugin/test-card-model.js`

**Interfaces:**
- Produces the payload (JSON object), version 1:
  - `version: 1`, `action: "show" | "close"`, `requestKey: string` (`^[A-Za-z0-9_-]{8,64}$`)
  - `title: string`, `state: "queued" | "waiting" | "touch" | "error" | "cancelled"`
  - `rows: [{ label: string, value: string, kind: "trusted" | "reported" | "observed" | "warning" }]`, at most 16
  - `deadlineUnix: number`, `reply: string`, the FIFO path, which must match `^/run/user/[0-9]+/remote-approval/cards/r\.[A-Za-z0-9_-]{8,64}$`
- Reply, written to the FIFO as one line: `APPROVE`, `CANCEL` or `CLOSED`.
- `CardModel.js` exports `parse(payload) -> {ok: true, card} | {ok: false, error}` and `clean(text) -> string` (the Global Constraints' escaping and cap).

- [ ] **Step 1: Write failing tests** in `test-card-model.js`: every file in `protocol/examples/` parses; `rejects_unknown_version`; `rejects_reply_outside_cards_dir` (`/tmp/x`, `/run/user/1000/remote-approval/cards/../x`); `rejects_seventeen_rows`; `clean_escapes_control_and_bidi` (`"a\u001bb‮c"` shows both escaped); `clean_caps_at_512_with_count`.
- [ ] **Step 2: Run** `just check`. Expected: tests fail, `CardModel.js` missing.
- [ ] **Step 3: Write** the schema, examples and `CardModel.js`.
- [ ] **Step 4: Run** `just check`. Expected: all pass. **Commit** `feat: card protocol v1 and model`.

### Task 3: `auth-cards` plugin: the approval card

**Files:**
- Create: `plugin/manifest.json` (`id: "ntw.auth-cards"`, kind `panel`, `keepLoaded: true`), `plugin/shell.qml`, `plugin/Card.qml`, `plugin/Theme.qml`
- Create: `tools/preview.sh` (summons each example payload in `gui-sandbox` and saves a screenshot)

**Interfaces:**
- Consumes: Task 2's payload and `CardModel.js`.
- Summoned as `omarchy-shell shell summon ntw.auth-cards '<payload>'`; `{"action":"close","requestKey":…}` closes that card.
- Look: start from `omarchy-auth-prompts/auth-ui/AuthCard.qml` and the `ntw.ssh-askpass` plugin. Surfaces and font from `[polkit]` in `shell.toml`; accent from `Color.pick("remote-privilege.accent", "#e6a23c")` as `ntw.ssh-askpass` uses for remote approvals, so a remote approval never looks like a local root prompt. Row kinds: trusted plain, reported in a muted colour with the word "reported", observed with "seen by this seat", warning white on solid red `#b91c1c`.
- Keys: Enter approves, Escape cancels (Omarchy keys; no bare letters). Closing by any other route replies `CLOSED`.
- The reply write follows `ntw.ssh-askpass`: on a child's stdin, guarded by `[ -p ] && [ -O ]`, with a 5 s `timeout`, never creating a regular file.

- [ ] **Step 1:** Build `Theme.qml` (the small theme interface the spec asks for) and `Card.qml` (generic rows), then `shell.qml` hosting one card per `requestKey`, newest on top, and a "N more waiting" line.
- [ ] **Step 2: Run** `tools/preview.sh` in `gui-sandbox` for each example. Expected: five screenshots in the scratch folder; the mismatch example shows the red warning row; Escape on the waiting card writes `CANCEL` to a test FIFO.
- [ ] **Step 3:** Show the owner the screenshots before going on. Commit `feat: approval card plugin`.

### Task 4: `card-client` and `classify` crates

**Files:**
- Create: `crates/card-client/{Cargo.toml,src/lib.rs}`, `tests/contract.rs` (reads `/mnt/work/projects/auth-cards/protocol/examples/` through a `AUTH_CARDS_PROTOCOL` env var, defaulting to that path)
- Create: `crates/classify/{Cargo.toml,src/lib.rs,src/session_bind.rs}`, `tests/classify.rs`

**Interfaces:**
- `card-client` produces:
  - `pub struct Row { pub label: String, pub value: String, pub kind: RowKind }`, `pub enum RowKind { Trusted, Reported, Observed, Warning }`
  - `pub struct Card { pub title: String, pub state: CardState, pub rows: Vec<Row>, pub deadline_unix: u64 }`
  - `pub trait Shell { fn summon(&self, payload: &str) -> bool; }` with `pub struct OmarchyShell` running `omarchy-shell shell summon ntw.auth-cards <payload>` (10 s timeout).
  - `pub enum Reply { Approve, Cancel, Closed, Deadline }`
  - `pub fn show(shell: &dyn Shell, runtime_dir: &Path, card: &Card, deadline: Instant) -> Reply`: makes the FIFO (`mkfifo` 0600 under `<runtime>/remote-approval/cards/`, dir 0700), summons, waits for one line, always sends a close and removes the FIFO.
  - `pub fn update(shell: &dyn Shell, request_key: &str, card: &Card) -> bool` for state changes on a shown card.
- `classify` produces:
  - `pub enum Kind { Approval(approval_msg::Challenge), Refuse(&'static str) }`; login is a later slice.
  - `pub fn classify(data: &[u8]) -> Kind`
  - `pub struct Bound { pub host_key: ssh_key::PublicKey, pub session_id: Vec<u8>, pub forwarding: bool }`
  - `pub fn parse_session_bind(ext_payload: &[u8]) -> Option<Bound>`: the `session-bind@openssh.com` extension; verifies the host key's signature over the session id for `ssh-ed25519` host keys and returns `None` for others or a bad signature.
  - `pub fn host_rows(challenge: &Challenge, bound: Option<&Bound>) -> Vec<Row>`: a trusted host row when the bound host key's `SHA256:` fingerprint equals the challenge's, an observed "via <first hop>" row, and a warning row "Asked for <fingerprint>, but this connection goes to <fingerprint>" on a mismatch or "Destination not verified" with no binding.

- [ ] **Step 1: Write failing tests.** `card-client`: `payload_matches_contract_examples` (build each example's card and compare JSON to the fixture), `show_returns_approve_on_reply`, `show_returns_deadline_and_closes`, `fifo_is_removed_after_show`, `reply_path_is_0600_fifo_in_0700_dir`. `classify`: `approval_challenge_is_approval`, `sshsig_blob_is_refused`, `userauth_data_is_refused` (a 4-byte length start), `git_signature_namespace_is_refused`, `garbage_is_refused`, `session_bind_ed25519_verifies`, `session_bind_bad_signature_is_none`, `host_rows_match`, `host_rows_mismatch_warns`, `host_rows_unbound_warns`.
- [ ] **Step 2: Run** `just check card-client` and `just check classify`. Expected: compile errors.
- [ ] **Step 3: Implement.** Session-bind test vectors: generate an ed25519 host key and signature in the test with `ed25519-dalek`; layout per `PROTOCOL.agent` (`string hostkey, string session identifier, string signature, bool is_forwarding`).
- [ ] **Step 4: Run** both gates. Expected: all pass. **Commit** `feat: card-client and classify`.

### Task 5: `seat-agent-proxy`

**Files:**
- Create: `crates/seat-agent-proxy/{Cargo.toml,src/lib.rs,src/conn.rs,src/queue.rs,src/lock.rs,src/main.rs}`
- Test: `crates/seat-agent-proxy/tests/proxy.rs`, with fake `Shell`, fake `SeatQueue`, fake `LockState` and a fake dedicated agent (reuse `seat`'s `tests/support/fake_agent.rs` by `#[path]`).

**Interfaces:**
- Consumes: `classify`, `card-client`, `approval-msg`.
- Produces:
  - `pub trait SeatQueue { fn take(&self, label: &str, deadline: Instant) -> Option<Box<dyn Turn>>; }` and `pub trait Turn {}` (releases on drop). `pub struct AuthTurn` calls `~/.local/bin/auth-turn register --kind ssh --pid <proxy pid> --label <label>`, then `wait <seq> --timeout <s>`, and `release <seq>` on drop.
  - `pub trait LockState { fn locked(&self) -> bool; }` with `pub struct OmarchyLock` running `/usr/share/omarchy/bin/omarchy-hyprland-session-locked` (exit 1 = unlocked; 0 or 2 = locked).
  - `pub struct Limits { pub per_conn: usize /* 1 */, pub total: usize /* 4 */, pub card_secs: u64 /* 20 */ }`
  - `pub fn serve(listener: UnixListener, signer: PathBuf, deps: Deps, limits: Limits)`.
- Per message on a forwarded connection:
  - `REQUEST_IDENTITIES` (11): forwarded to the dedicated agent unchanged.
  - Extension (27) `session-bind@openssh.com`: parsed and kept for the connection; reply `SUCCESS` (6). Other extensions: `FAILURE`.
  - `SIGN_REQUEST` (13): `classify` the data. Refuse at once unless `Approval`. Refuse when locked, when the connection already has one pending, or when `total` are pending. Otherwise take a turn (label `Approve <user>@<host>: <program>`), show the card (state `waiting`, rows from `host_rows` plus user/uid, action, program, command line, reported chain), and re-check the lock every second while it shows; a lock closes the card and refuses. On `Approve`, set the card to `touch`, forward the sign request to the dedicated agent, and return its reply. Anything else: `FAILURE`. The turn is released and the card closed on every path.
  - After a refused or cancelled request whose sign was already forwarded, wait for the dedicated agent's reply (or its 30 s timeout) before serving that agent again, so a late touch cannot sign a stale request.
  - Anything else: `FAILURE`.
- `main.rs` reads `$XDG_RUNTIME_DIR/remote-approval/{seat.sock,signer.sock}` and runs `serve`; it never sets `SSH_ASKPASS` for anything.

- [ ] **Step 1: Write failing tests:** `identities_pass_through`, `non_approval_sign_is_refused_without_card`, `locked_seat_refuses_without_card`, `approve_forwards_and_returns_signature`, `cancel_refuses_and_never_signs`, `lock_during_card_closes_and_refuses`, `second_request_on_same_connection_refused`, `fifth_concurrent_request_refused`, `turn_released_on_every_path` (fake queue counts), `card_rows_include_mismatch_warning`, `unknown_message_type_fails`, `oversized_message_fails_connection`.
- [ ] **Step 2: Run** `just check seat-agent-proxy`. Expected: compile errors.
- [ ] **Step 3: Implement.** One thread per connection; a `Mutex<usize>` pending count shared by all; framing with the 64 KiB cap from `seat::wire` (move that module into a small shared `agent-wire` crate rather than copying it).
- [ ] **Step 4: Run** `just check-all`. Expected: all pass. **Commit** `feat(seat-agent-proxy): card and touch for approval challenges`.

### Task 6: `remote-approval-install`

**Files:**
- Create: `crates/remote-approval-install/{Cargo.toml,src/lib.rs,src/target.rs,src/seat.rs,src/doctor.rs,src/main.rs}`, `assets/` (rule, tmpfiles.d, helper drop-in, user units)
- Test: `crates/remote-approval-install/tests/install.rs` against a temporary root directory

**Interfaces:**
- `remote-approval-install install --role target|seat [--root <dir>]`, `uninstall --role …`, `doctor`. Every change is printed before it is made. Re-running is safe.
- **Target, root part** (one script run through `pkexec-queued`/`pkexec`, labelled `APPROVE-install-target`): `/usr/local/lib/remote-approval/{approve-pam,approval-record}`; `/etc/polkit-1/rules.d/90-remote-approval.rules`; `/etc/tmpfiles.d/remote-approval.conf` creating `/run/remote-approval/requests` 0700 `polkitd` at boot (and `systemd-tmpfiles --create` now); `/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf` with `ProtectHome=read-only`, then `systemctl daemon-reload`; `/etc/remote-approval/{trusted,seats}`; the PAM line first in `auth`, after saving `/etc/pam.d/polkit-1.remote-approval-backup` and its sha256 in `/etc/remote-approval/polkit-1.sha256`.
- **Target, user part:** `~/.ssh/rc` running `session-agent` (refuse if a different `~/.ssh/rc` exists), `session-agent` in `~/.local/lib/remote-approval/`.
- **Seat, user part:** `~/.local/lib/remote-approval/seat-agent-proxy`; user units `remote-approval-signer.service` (`ssh-agent -D -a %t/remote-approval/signer.sock`, then `ssh-add` of the approval key handles listed in `~/.config/remote-approval/keys`, never `-c` or `-h`) and `remote-approval-proxy.service`; the `auth-cards` plugin symlinked into `~/.config/omarchy/plugins/ntw.auth-cards` and enabled; the per-host SSH config lines from Task 1, in a marked block in `~/.ssh/config`; then `ssh -O exit` for open masters to those hosts (say so first).
- **Uninstall:** restores `polkit-1` from the backup only if its current sha256 differs from the recorded original and the backup's sha256 matches it; removes every file above; removes the marked SSH block; disables the plugin.
- **Doctor:** each piece present and owned right; effective `ProtectHome` of `polkit-agent-helper@.service` is not `yes`; the signer's keys carry no constraints and are sk keys; the journal's last `remote-approval` lines.

- [ ] **Step 1: Write failing tests** with `--root <tmp>`: `target_install_writes_every_file`, `target_install_is_idempotent`, `pam_line_is_first_auth_line`, `uninstall_restores_pam_checksum`, `uninstall_after_partial_install_restores_and_cleans`, `refuses_foreign_ssh_rc`, `seat_install_writes_units_and_ssh_block`, `ssh_block_removed_cleanly`.
- [ ] **Step 2–4:** Run, implement, run `just check-all`. **Commit** `feat: remote-approval-install for seat and target`.

### Task 7: End-to-end live check, main as seat, the Legion as B

**Files (scratch):** `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md`

- [ ] **Step 1: Install.** On the Legion: `remote-approval-install install --role target` (one dialog at the Legion, or approved through slice 3's path). On main: `remote-approval-install install --role seat`; say first that the shell restarts (`omarchy-restart-shell`, no `pkexec` in flight). Write `main` to the Legion's seat file. Run `doctor` on both.
- [ ] **Step 2: Approve.** From main, `ssh laptop 'pkexec /usr/bin/true APPROVE-slice4-card'`. Expected: a card on main naming the Legion (trusted host row), `ntw`, the command, the reported chain; Enter, touch, exit 0.
- [ ] **Step 3: One-liner right after login.** A fresh `ssh -o ControlPath=none laptop 'pkexec /usr/bin/true APPROVE-slice4-quick'`. Expected: no "security key taken" from the frozen watchdog; the card waits for the turn and then works.
- [ ] **Step 4: Cancel.** Escape on the card. Expected: the Legion falls through to its own lines; nothing signed (signer log shows no sign).
- [ ] **Step 5: Locked seat.** Lock main, run a request. Expected: no card; `approve-pam` logs `seat cannot answer`; falls through.
- [ ] **Step 6: Non-approval request.** From the Legion, `ssh-keygen -Y sign -n file` against the forwarded socket. Expected: refused at once, no card, no touch.
- [ ] **Step 7: Uninstall both.** Expected: `polkit-1` sha256 `baad6305…` on the Legion, `doctor` reports nothing installed, main's SSH config block gone. Write `findings.md` and `SHA256SUMS`, and add a dated "Slice 4 live check" paragraph to the spec.
