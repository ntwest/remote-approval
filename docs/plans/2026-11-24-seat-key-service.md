# Seat Key Service Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `seat-agent-proxy` becomes the seat's key service: it signs every SSH login and approval
with the security keys itself through libfido2, takes PINs from its own card straight to the key,
and is set up from one documented config file per role.

**Architecture:** A new `fido` crate wraps the few libfido2 calls needed, with all `unsafe` code
there. `seat-agent-proxy` drops the stock `ssh-agent` and signs through an `Authenticator` trait
(libfido2 in production, a soft key in tests). It gains a local socket for the seat's own ssh and a
PIN channel to the card, checked from both ends by a small `card-pin` helper. A `machine-config`
crate parses `seat.toml` and `target.toml`; the installer generates everything else from them.

**Tech Stack:** Rust 2024 workspace (`/mnt/work/projects/remote-approval`), libfido2 1.17 (system
library, linked), `ssh-key` 0.6.7, `rustix`, `toml` + `serde`; QML/JS for the card plugin
(`/mnt/work/projects/auth-cards`).

**Spec:** [`docs/specs/2026-11-24-seat-key-service-design.md`](../specs/2026-11-24-seat-key-service-design.md)
(at 691d37b). Also read its parent, `2026-11-22-remote-approval-design.md`, for the proxy as built.

## Global Constraints

- Gate: `just check-all` in `/mnt/work/projects/remote-approval` (fmt, clippy pedantic with
  `-D warnings`, tests); `just check` in `/mnt/work/projects/auth-cards`. Green before each commit.
- `unsafe` only in `crates/fido`, every block with a `// SAFETY:` comment naming the invariant.
- A PIN is never logged, written to a file, put in an environment variable or command line, or
  returned to a requester. It lives in a `PinBuf` (mlocked, wiped on drop) in the service.
- No libfido2 contact (tests against real keys, `fido-probe`, live checks) while a `pkexec` may be
  waiting. Live steps are run with the owner at the seat.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Nothing owner-specific in code: no user names, home paths, host names or key file names outside
  tests and the example configs.
- Size budgets (new non-test lines; flag in the ledger when a task runs more than 50 % over):
  T1 200, T2 250, T3 350, T5 400, T6 200, T7 350, T8 150, T9 250, T10 150.

## Review Focus

1. A key unplugged between the probe and the touch: the card shows an error and the request is
   refused within its deadline; nothing hangs and the next request works.
2. The desktop shell restarts while a PIN card is open: the card's deadline ends the request, the
   PIN socket is removed, and no PIN is accepted afterwards.
3. The seat locks while the PIN field is open: the card closes and a PIN sent after the lock is
   discarded unread.
4. ssh offers three login keys for one host and only one is plugged: exactly one card appears.
5. The service restarts while a request waits for its turn: the client gets a failure, and no card
   stays on screen.

---

### Task 1: `machine-config` crate: the two config files

**Files:**
- Create: `crates/machine-config/{Cargo.toml,src/lib.rs,src/seat.rs,src/target.rs}`
- Create: `examples/seat.toml`, `examples/target.toml` (workspace root)
- Test: `crates/machine-config/tests/config.rs`

**Interfaces:**
- Produces:
  - `pub struct SeatConfig { pub keys: Vec<KeyEntry>, pub hosts: Vec<HostEntry> }`
  - `pub struct KeyEntry { pub file: PathBuf, pub purposes: Purposes, pub logins: Vec<UserHost> }`
  - `pub struct Purposes { pub login: bool, pub approval: bool }`
  - `pub struct UserHost { pub user: String, pub host: String }` with `fn matches(&self, user: &str, host: &str) -> bool` (exact, case-sensitive)
  - `pub struct HostEntry { pub alias: String, pub forward: bool }`
  - `pub struct TargetConfig { pub trusted: Vec<String>, pub seats: Vec<String> }`
  - `pub fn load_seat(text: &str, home: &Path) -> Result<SeatConfig, ConfigError>`
  - `pub fn load_target(text: &str) -> Result<TargetConfig, ConfigError>`
  - `pub enum ConfigError { Parse(String), Invalid(String) }` with `Display` naming the entry

- [ ] **Step 1: Write the failing tests** in `tests/config.rs`:
  `examples_parse` (both example files load), `tilde_expands_to_home`,
  `unknown_field_is_refused` (`deny_unknown_fields`), `empty_purposes_refused`,
  `login_purpose_needs_logins`, `logins_on_approval_only_key_refused`,
  `bad_user_host_refused` (`"root"`, `"@h"`, `"a b@h"`), `alias_with_space_refused`,
  `duplicate_key_file_refused`, `both_purposes_allowed`, `target_trusted_must_be_sk_keys`
  (each `trusted` line parses as an `sk-ssh-ed25519@openssh.com` public key).
- [ ] **Step 2:** `just check machine-config` → FAIL (crate missing).
- [ ] **Step 3: Implement** with `serde` + `toml`, `#[serde(deny_unknown_fields)]`; `purposes` is
  a TOML string array of `"login"`/`"approval"`. Validation in `load_*`, not in serde.
- [ ] **Step 4:** `just check machine-config` → PASS.
- [ ] **Step 5: Commit** `feat(machine-config): seat.toml and target.toml`.

### Task 2: Installer generates from the config; neutral plugin id; README

**Files:**
- Modify: `crates/remote-approval-install/src/{main.rs,seat.rs,target.rs,doctor.rs,lib.rs}`
- Modify: `crates/layout/src/lib.rs` (`CARDS_PLUGIN_ID = "remote-approval.auth-cards"`, new
  `LOCAL_SOCKET = "local.sock"`, `SEAT_CONFIG = ".config/remote-approval/seat.toml"`,
  `TARGET_CONFIG = "/etc/remote-approval/target.toml"`)
- Modify: `/mnt/work/projects/auth-cards/plugin/manifest.json` (id), `card-client` doc comments
- Create: `README.md` (workspace root): what it does, roles, install guide, both example configs
- Test: `crates/remote-approval-install/tests/` (extend the existing install tests)

**Interfaces:**
- Consumes: Task 1 `load_seat`, `load_target`.
- Produces: `pub fn ssh_block(cfg: &SeatConfig, runtime: &str) -> String` in `seat.rs` (the
  managed block text, between `BLOCK_BEGIN`/`BLOCK_END`); `pub const GENERATED: &str = "# Generated by remote-approval-install from {}; do not edit."` used as the first line of every generated file.

- [ ] **Step 1: Failing tests:**
  - `ssh_block_per_host`: for a host `basement-root` with `forward = true` and two login keys, the
    block contains `Host basement-root`, `IdentityAgent ${XDG_RUNTIME_DIR}/remote-approval/local.sock`,
    `IdentityFile <key>.pub` for every login key, `IdentitiesOnly yes`, `Tag no-auth-turn`,
    `ForwardAgent ${XDG_RUNTIME_DIR}/remote-approval/seat.sock`; with `forward = false` no
    `ForwardAgent` line.
  - `install_writes_only_inside_the_block`: text before and after the block is byte-identical.
  - `target_files_generated`: `trusted` and `seats` written with the `GENERATED` first line.
  - `doctor_reports_drift`: an edited generated file is reported, naming the file.
  - `old_flags_refused`: `--host`, `--key`, `--trusted`, `--seats` exit 2 with "use the config file".
- [ ] **Step 2:** `just check remote-approval-install` → FAIL.
- [ ] **Step 3: Implement.** `--config FILE` defaults to the role's path from `layout`. The seat
  install still writes `~/.config/remote-approval/keys` only until Task 10 removes the stock agent.
- [ ] **Step 4:** `just check-all` and `just check` in auth-cards → PASS.
- [ ] **Step 5: Commit** both repos: `feat(install): generate from seat.toml and target.toml`.

### Task 3: `fido` crate over libfido2

**Files:**
- Create: `crates/fido/{Cargo.toml,src/lib.rs,src/ffi.rs,src/pin.rs,src/bin/fido-probe.rs}`
- Test: unit tests in `src/lib.rs`, `src/pin.rs`

**Interfaces:**
- Produces:
  - `pub struct PinBuf` — fixed 64-byte buffer, `mlock`ed, wiped (volatile writes) on drop;
    `pub fn from_reader(r: &mut impl Read) -> Result<PinBuf, PinError>` reads at most 64 bytes up
    to `\n`; refuses fewer than 4 bytes, more than 63, and a NUL. No `Debug`/`Display` that shows
    contents.
  - `pub struct DevicePath(String)`; `pub fn devices() -> Vec<DevicePath>`
  - `pub struct Credential<'a> { pub application: &'a str, pub handle: &'a [u8] }`
  - `pub struct Assertion { pub signature: Vec<u8>, pub flags: u8, pub counter: u32 }`
  - `pub enum FidoError { NoCredential, PinInvalid, PinBlocked, PinAuthBlocked, PinNotSet, PinRequired, Cancelled, Timeout, Other(i32) }`
  - `pub struct Device` with `open(&DevicePath) -> Result<Device, FidoError>`,
    `holds(&mut self, &Credential) -> Result<bool, FidoError>`,
    `retries(&mut self) -> Result<u32, FidoError>`,
    `sign(&mut self, &Credential, client_data_hash: &[u8; 32], user_presence: bool, pin: Option<&PinBuf>) -> Result<Assertion, FidoError>`,
    and `canceller(&self) -> Canceller` where `Canceller: Send + Clone` has `cancel(&self)`.

- [ ] **Step 1: Failing tests:** `error_codes_map` (libfido2's `FIDO_ERR_*` values: 0x2e →
  NoCredential, 0x31 → PinInvalid, 0x32 → PinBlocked, 0x34 → PinAuthBlocked, 0x35 → PinNotSet,
  0x36 → PinRequired, 0x2d → Cancelled, 0x2f → Timeout); `pin_reads_one_line`,
  `pin_too_short_refused`, `pin_too_long_refused`, `pin_nul_refused`, `pin_wiped_on_drop`
  (inspect the buffer through a test-only hook after drop-in-place).
- [ ] **Step 2:** `just check fido` → FAIL.
- [ ] **Step 3: Implement.** Hand-written `extern "C"` declarations in `ffi.rs`, `#[link(name = "fido2")]`.
  Calls: `fido_init`, `fido_dev_info_new/manifest/ptr/path/free`, `fido_dev_new/open/close/free`,
  `fido_dev_cancel`, `fido_dev_get_retry_count`, `fido_assert_new/free/set_rp/set_clientdata_hash/allow_cred/set_up/set_uv`,
  `fido_dev_get_assert`, `fido_assert_sig_ptr/sig_len/flags/sigcount`.
  `holds` = an assertion with `set_up(FIDO_OPT_FALSE)` and no PIN: `FIDO_OK` → true,
  `NoCredential` → false. `sign` sets `set_up(TRUE)` when `user_presence`, passes the PIN pointer
  only when `Some`. The `Canceller` holds the `fido_dev_t*` behind an `Arc` that keeps the device
  alive until both it and `Device` are gone.
  `fido-probe` (bin): reads `seat.toml`, lists devices, prints for each key file and device
  `holds: yes|no|error <FidoError>`. No touch, no PIN.
- [ ] **Step 4:** `just check fido` → PASS.
- [ ] **Step 5: Commit** `feat(fido): libfido2 binding, PinBuf, fido-probe`.

### Task 4: Live probe check (owner at the seat; no code)

- [ ] **Step 1:** Confirm no `pkexec` is waiting (`pgrep -a pkexec` empty). Tell the owner the probe
  touches the keys without needing a touch.
- [ ] **Step 2:** Write the owner's real `seat.toml` (all current touch, PIN and approval key files,
  `logins` from the `yk-has-cred` blocks in `~/.ssh/config`), then run
  `cargo run -p fido --bin fido-probe` with each key plugged in turn.
  Expected: `holds: yes` for the plugged key's files, `holds: no` for the others, no PIN prompt,
  no blink asking for a touch.
- [ ] **Step 3:** Record the result in the ledger. If any key answers `PinRequired` to the probe:
  `Ruling: probe by stored credential id for <key>`, and Task 5's `holds` for that key compares
  the configured handle with the device's AAGUID and serial instead.

### Task 5: `Authenticator`, key store and signing core in `seat-agent-proxy`

**Files:**
- Create: `crates/seat-agent-proxy/src/{auth.rs,keys.rs,keyops.rs,sksig.rs}`, `src/testkit.rs`
  (feature `testkit`)
- Delete: `crates/seat-agent-proxy/src/signer.rs`
- Test: `crates/seat-agent-proxy/tests/keyops.rs`

**Interfaces:**
- Consumes: Task 1 `SeatConfig`; Task 3 `Device`, `Credential`, `Assertion`, `FidoError`, `PinBuf`.
- Produces:
  - `pub trait Authenticator: Send + Sync { fn devices(&self) -> Vec<String>; fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError>; fn retries(&self, dev: &str) -> Result<u32, FidoError>; fn sign(&self, dev: &str, key: &EnrolledKey, data: &[u8], pin: Option<&PinBuf>) -> Result<Vec<u8>, FidoError>; fn cancel(&self, dev: &str); }`
    — `sign` returns the finished SSH signature blob.
  - `pub struct Libfido2;` implementing it with `fido` (client data hash = SHA-256 of `data`, as
    OpenSSH's `sk-usbhid.c`; user presence from the key's flag `0x01`).
  - `pub struct EnrolledKey { pub public: ssh_key::PublicKey, pub handle: Vec<u8>, pub application: String, pub flags: u8, pub purposes: Purposes, pub logins: Vec<UserHost> }`;
    `fn needs_pin(&self) -> bool` (flag `0x04`).
  - `pub fn load_keys(cfg: &SeatConfig) -> Result<Vec<EnrolledKey>, String>` (reads each private
    key file with `ssh-key`; refuses an encrypted or non-sk file, naming it).
  - `pub fn sk_signature(sig: &[u8], flags: u8, counter: u32) -> Vec<u8>` in `sksig.rs`.
  - `keyops::KeyOps` (replaces `signer::Signer`): one sign per device at a time, the held-key
    tracker (`held_by(now) -> Option<String>`), `fn sign(&self, dev, key, data, pin, ended: &AtomicBool) -> Result<Vec<u8>, FidoError>` that calls `cancel` when `ended` is set.
  - `testkit::FakeAuthenticator` backed by `trust::testkit::SoftSkKey`: configurable plugged
    devices, touch delay, PIN (`Some("1234")`), retries, and "ignores cancel".

- [ ] **Step 1: Failing tests:** `sk_signature_verifies_with_openssh_format` (a `SoftSkKey`
  signature rebuilt by `sk_signature` verifies with `ssh-key`'s `SkEd25519` verify),
  `one_sign_per_device`, `cancel_ends_a_waiting_sign`, `a_key_that_ignores_cancel_is_held`
  (next sign on that device waits; `held_by` names the request), `wrong_pin_reports_tries`,
  `load_keys_refuses_encrypted_file`, `needs_pin_from_flags`.
- [ ] **Step 2:** `just check seat-agent-proxy` → FAIL.
- [ ] **Step 3: Implement.** Keep the held-key notice behaviour (`hold_key`, `let_go`,
  `note_signed`) from `signer.rs`, moved into `keyops.rs`; drop `restart_agent`, listing cache and
  quick-refusal retry, which only existed for the stock agent.
- [ ] **Step 4:** `just check seat-agent-proxy` → the new tests PASS (old proxy tests may still use
  the fake agent; they move in Task 6).
- [ ] **Step 5: Commit** `feat(seat-agent-proxy): sign through libfido2, not ssh-agent`.

### Task 6: Proxy flow on the new core; process hardening

**Files:**
- Modify: `crates/seat-agent-proxy/src/{lib.rs,conn.rs,main.rs}`
- Modify: `crates/seat-agent-proxy/tests/proxy.rs` (fake agent → `FakeAuthenticator`)

**Interfaces:**
- Consumes: Task 5.
- Produces: `Deps { auth: Arc<dyn Authenticator>, keys: Arc<RwLock<Vec<EnrolledKey>>>, .. }`
  replacing `signer` and `reset_signer`; `pub fn harden_process() -> std::io::Result<()>` in
  `main.rs` (`PR_SET_DUMPABLE` 0, `RLIMIT_CORE` 0) called first in `main`; `SIGHUP` reloads `keys`.

- [ ] **Step 1: Failing tests** (in `proxy.rs`): every existing test, on the fake authenticator;
  plus `key_listing_comes_from_config`, `key_not_allowed_for_purpose_refused_without_card`,
  `unplugged_key_refused_without_turn_or_card`, `three_keys_one_plugged_one_card` (Review Focus 4),
  `unplug_between_probe_and_touch_refuses_in_time` (Review Focus 1),
  `restart_while_waiting_for_turn_leaves_no_card` (Review Focus 5), `process_is_not_dumpable`,
  `hop_root_login_card_says_the_hop_controls_the_session` (a forwarded login as `root` adds a
  `warning` row: `"<first hop> will control this root session"`).
- [ ] **Step 2:** `just check seat-agent-proxy` → FAIL.
- [ ] **Step 3: Implement** the order in the spec's "One signature, step by step": allowed check,
  probe, turn and lock, card, sign. Escape, lock, withdrawn request and deadline set `ended`.
- [ ] **Step 4:** `just check-all` → PASS.
- [ ] **Step 5: Commit** `feat(seat-agent-proxy): allowed check and probe before the turn`.

### Task 7: The PIN channel and `card-pin`

**Files:**
- Create: `crates/seat-agent-proxy/src/pin.rs`; `crates/card-pin/{Cargo.toml,src/main.rs}`
- Modify: `crates/card-client/src/lib.rs` (`CardState::Pin { tries: Option<u32> }`, `pin_socket`
  and `helper` fields in the payload), `conn.rs` (PIN step and the failure table)
- Test: `crates/seat-agent-proxy/tests/pin.rs`, `crates/card-pin/tests/card_pin.rs`

**Interfaces:**
- Consumes: Task 3 `PinBuf`; Task 5 `needs_pin`, `retries`; Task 6 flow.
- Produces:
  - `pin::PinChannel::open(runtime: &Path, request_key: &str, card_text: CardText) -> io::Result<PinChannel>`:
    socket `<runtime>/remote-approval/pin/<request_key>.sock`, directory 0700, socket 0600.
    `fn take(&self, deadline: Instant, keep_going: &dyn Fn() -> bool) -> Option<PinBuf>`: accepts one
    connection whose peer exe is the installed `card-pin` and whose parent is the running desktop
    shell (`quickshell` exe, same uid); serves `FETCH` (the card text as JSON) and then one `PIN`
    message; anything else, a second PIN or a wrong peer closes the connection and is logged
    without content.
  - `card-pin fetch <socket>` prints the verified card text JSON; `card-pin send <socket>` reads the
    PIN from stdin into a `PinBuf` and sends it. Both first check the peer: uid, and
    `/proc/<pid>/exe` equals `~/.local/lib/remote-approval/seat-agent-proxy`. On a failed check
    they print `untrusted` and exit 3 without sending.
  - Card texts for the spec's "PIN failures" table, exact strings:
    `"Wrong PIN, {n} tries left"`, `"Wrong PIN. One try left: a wrong PIN now blocks the key"`,
    `"Unplug and replug the key to try again"`,
    `"This key's PIN is blocked. Only a FIDO reset, which erases its credentials, unblocks it."`,
    `"This key has no PIN set"`.

- [ ] **Step 1: Failing tests:** `forged_summon_never_gets_a_pin` (a `card-pin send` against a
  socket served by a non-service process exits 3, nothing sent), `wrong_peer_refused`,
  `second_pin_refused`, `oversized_pin_refused`, `closed_card_refuses_pin`,
  `lock_during_pin_entry_discards_pin` (Review Focus 3),
  `shell_restart_ends_the_request_and_removes_socket` (Review Focus 2), each failure-table row on
  `FakeAuthenticator`, `pin_never_logged` (logger output contains no PIN bytes across all tests).
- [ ] **Step 2:** `just check-all` → FAIL.
- [ ] **Step 3: Implement.** Peer checks use `SO_PEERCRED` (`rustix::net::sockopt::socket_peercred`)
  then `/proc/<pid>/exe` and `/proc/<pid>/stat` start time; for tests the expected exe paths come
  from `Deps`.
- [ ] **Step 4:** `just check-all` → PASS.
- [ ] **Step 5: Commit** `feat: PIN channel between the card and the key service`.

### Task 8: auth-cards PIN mode

**Files:**
- Modify: `/mnt/work/projects/auth-cards/protocol/card-v1.schema.json` (state `pin`, optional
  `pinTries`, `pinSocket` matching `^/run/user/[0-9]+/remote-approval/pin/[A-Za-z0-9_-]{8,64}\.sock$`,
  `pinHelper` path), `protocol/examples/pin.json`
- Modify: `plugin/AuthCard.qml`, `plugin/CardModel.js`, `plugin/test-card-model.js`
- Test: `node plugin/test-card-model.js`; `card-client`'s contract test against `pin.json`

- [ ] **Step 1: Failing tests:** model tests `pin_state_shows_field_only_after_verified_fetch`,
  `untrusted_fetch_shows_warning_and_no_field`, `enter_sends_and_clears_field`,
  `escape_cancels_without_sending`; contract test for `pin.json` in `card-client`.
- [ ] **Step 2:** `just check` (auth-cards) and `just check card-client` → FAIL.
- [ ] **Step 3: Implement.** On `pin` state the card runs `pinHelper fetch pinSocket` and shows the
  returned text; only then the masked PIN field. Enter runs `pinHelper send pinSocket` with the
  field on stdin, then clears the field. Exit 3 from the helper shows
  "This card could not be verified" and no field.
- [ ] **Step 4:** both gates PASS; check the card in `gui-sandbox` with `tools/preview.sh` and
  `pin.json` (screenshot in the ledger).
- [ ] **Step 5: Commit** both repos: `feat(auth-cards): PIN mode`.

### Task 9: The local socket

**Files:**
- Create: `crates/seat-agent-proxy/src/local.rs`
- Modify: `crates/seat-agent-proxy/src/{lib.rs,main.rs,conn.rs,card.rs}`
- Test: `crates/seat-agent-proxy/tests/local.rs`

**Interfaces:**
- Consumes: Tasks 5–7.
- Produces: `pub fn serve_local(listener: &UnixListener, state: Arc<State>)`;
  `local::Caller { pid: i32, start: u64, verified: bool, destination: Option<String> }` from
  `fn caller(stream: &UnixStream, ssh_exe: &Path) -> Caller`.

- [ ] **Step 1: Failing tests:** `verified_ssh_caller` (peer exe = configured ssh path),
  `non_ssh_caller_unverified_and_pin_key_refused`,
  `ssh_with_security_key_provider_override_unverified` (also `PKCS11Provider`, `ProxyCommand` in
  `/proc/<pid>/cmdline`), `plain_publickey_login_shows_reported_destination`,
  `hostbound_login_shows_verified_destination`, `login_not_in_key_logins_refused_without_card`,
  `approval_on_local_socket_refused`.
- [ ] **Step 2:** `just check seat-agent-proxy` → FAIL.
- [ ] **Step 3: Implement.** The reported destination for a plain `publickey` login is the host
  argument of the peer's `ssh` command line, shown as a `reported` row.
- [ ] **Step 4:** `just check-all` → PASS.
- [ ] **Step 5: Commit** `feat(seat-agent-proxy): local socket for the seat's own ssh`.

### Task 10: Units, install and live rollout

**Files:**
- Create: `crates/remote-approval-install/assets/remote-approval-{seat,local}.socket`
- Modify: `assets/remote-approval-proxy.service` (socket activation via `LISTEN_FDS`,
  `Restart=on-failure`, `NoNewPrivileges=yes`, `ProtectProc=invisible`, `LockPersonality=yes`,
  `LimitCORE=0`), `seat.rs` (`START_SERVICES`, install `card-pin`)
- Delete: `assets/remote-approval-signer.service`, the `keys` file writer
- Test: install tests; `main.rs` takes listeners from `LISTEN_FDS` (test with two fds)

- [ ] **Step 1: Failing tests:** `takes_both_listeners_from_systemd`, `install_removes_signer_unit`,
  `start_services_restart_the_proxy`.
- [ ] **Step 2:** `just check-all` → FAIL. **Step 3:** implement. **Step 4:** `just check-all` → PASS.
  **Step 5: Commit** `feat(install): socket-activated key service, stock agent removed`.
- [ ] **Step 6: Live on main** (owner at the seat, no `pkexec` waiting). Write `seat.toml` with one
  host, back up `~/.ssh/config`, move that host's `yk-has-cred` blocks out by hand, install,
  then check: a touch login; a root PIN login; a wrong PIN; Escape during the touch (the key stops
  blinking); two keys plugged; `systemctl --user kill remote-approval-proxy` mid-login, then a
  retry; a remote approval from the Legion. Then the remaining hosts one at a time.
- [ ] **Step 7: Live on the Legion,** same list.
- [ ] **Step 8:** Record results in `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md`
  and mark the design `Status: built` in the spec.
