# Remote approval: spike and signature core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove on real machines that a forwarded agent can approve a `pkexec` on another host, and build the two crates every later slice depends on: the challenge format and the signature checks.

**Architecture:** Part A is a throwaway spike on two machines: omarchy-main as the seat, the Legion laptop (`omarchy-legion-laptop`, SSH alias `laptop`) as B. Main's installed system is not touched. A shell script runs from `pam_exec` in the Legion's `polkit-1` stack and a polkit rule records requests. It answers four questions the design leaves to the spike, then everything is removed. Part B creates the `remote-approval` Rust workspace with `approval-msg` (challenge encode and decode) and `trust` (trusted credential list and every signature check). Neither crate touches a live system.

**Tech Stack:** Bash, polkit JavaScript rules and stock OpenSSH tools for the spike. Rust stable (cargo 1.99.1 on main), `ssh-key` and `ed25519-dalek` crates for Part B.

**Spec:** `docs/specs/2026-11-22-remote-approval-design.md` in the omarchy-auth-prompts repo. Read it before any task.

**Scope:** This plan covers build-order slices 1 (spike) and 2 (`approval-msg`, `trust`). Slices 3 to 10 get their own plan after the spike, because its answers decide how the requester, session-agent and herdr pieces are built.

## Global Constraints

- The installed omarchy-auth-prompts system is frozen. Change nothing it installed, except the spike's one PAM line and rule, which Part A removes again.
- Before any live step, read `skills/security-keys/SKILL.md` in omarchy-auth-prompts. Never run a libfido2 tool (`ssh`, `ssh-keygen -K`, `fido2-*`, `ykman`) while a `pkexec` may be waiting on the same machine.
- Root commands run as `pkexec-queued <command>`, never `sudo`. Say in chat before each one that a dialog is coming, and put an instruction in the command where it can show, for example a path containing `APPROVE-spike-1`.
- `sudo` and `/etc/pam.d/sudo` are never touched.
- PAM line form, verbatim: `auth [success=done default=ignore] pam_exec.so <path>`, first in the `auth` section of `/etc/pam.d/polkit-1`, before `auth-turn-pam`. No `quiet`.
- Overall deadline for anything run from PAM: 25 seconds.
- Challenge prefix's first byte: `0xFF`. One format version.
- Accepted key type: `sk-ssh-ed25519@openssh.com` only. The user-presence flag must be set.
- Logs cited by docs go to `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/` with a `SHA256SUMS`. Remove your own `/tmp` leftovers after each step.
- Rust gate per crate: `cargo fmt --check`, `cargo clippy -p <crate> --all-targets -- -D warnings -W clippy::pedantic`, `cargo test -p <crate>`. Load the `writing-rust` skill before writing Rust.

## Review Focus

- **A huge or hostile challenge** (argv of 100,000 entries, a 10 MB string) must be rejected by `decode` with a length error, not allocate it. Test in Task 3.
- **The same signature submitted twice in one run** must be rejected the second time. Test in Task 4.
- **A challenge checked exactly at its expiry second** must be rejected (`now >= expires`). Test in Task 4.
- **A trusted key's valid signature over other bytes**, such as an SSHSIG blob or a challenge without the prefix, must be rejected. Test in Task 4.
- **A trusted list with comments, blank lines and a non-sk key** must load the sk entries, skip comments and blanks, and fail with the line number on the non-sk line. Test in Task 4.

---

## Part A: Spike (throwaway, owner present)

All spike files live in `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/` and are never committed to any repo. Results go into the spec in Task 2. The owner sits at main with a touch key plugged in. The Legion is B and is the only machine that changes. Files are written on main and copied to `~/remote-approval-spike/` on the Legion; logs are copied back to main's spike folder. The install and remove dialogs open on the Legion's own screen, so the owner approves those two at the Legion with a key plugged in there.

### Task 1: Install the spike on the Legion and run the five checks

**Files (all spike-only):**
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/approve-spike` (bash, run by `pam_exec`)
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/record-spike` (bash, run by the polkit rule)
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/00-remote-approval-spike.rules`
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/allowed_signers` (main's touch key public line, as `ntw <key>`)
- Create: `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/findings.md`
- Installed copies, root-owned: `/usr/local/lib/remote-approval-spike/{approve-spike,record-spike,allowed_signers}`, `/etc/polkit-1/rules.d/00-remote-approval-spike.rules`, and the PAM line in `/etc/pam.d/polkit-1`. A backup goes to `/etc/pam.d/polkit-1.spike-backup`.

**Interfaces:**
- Produces: `findings.md` answering the four questions in Step 7, which Task 2 copies into the spec.

- [ ] **Step 1: Write `record-spike`.** It receives `action_id subject_pid subject_uid program command_line` as arguments and appends one JSON line with those fields plus the subject's `/proc/<pid>/stat` start time to `/run/remote-approval-spike/records.jsonl`. polkitd runs rules as the `polkitd` user, so that directory is created `polkitd`-owned by the install step. It exits 0 within 1 second.

- [ ] **Step 2: Write the rule.** `polkit.addRule` calls `polkit.spawn` with `/usr/local/lib/remote-approval-spike/record-spike`, `action.id`, `subject.pid`, `subject.user`, `action.lookup("program")` and `action.lookup("command_line")` (empty string when undefined), catches any error, and returns nothing so other rules decide.

- [ ] **Step 3: Write `approve-spike`.** It runs under `timeout 25`. It logs to the journal with `logger -t remote-approval-spike` and writes no output for PAM. Steps:
  - Log `$PAM_USER`, `$PAM_SERVICE`, its own cgroup from `/proc/self/cgroup` (the helper unit name), and the last 3 lines of `records.jsonl`.
  - Log `runuser -u "$PAM_USER" -- herdr client list` and its exit code.
  - List sockets in `/home/$PAM_USER/.ssh/agent/` and pick the newest one.
  - Build the message `0xFF` + `remote-approval-spike` + the last record line + 32 random bytes.
  - Sign it with `SSH_AUTH_SOCK=<socket> ssh-keygen -Y sign -n remote-approval-spike -f /usr/local/lib/remote-approval-spike/key.pub`, using the public key from `allowed_signers` written to `key.pub`.
  - Verify with `ssh-keygen -Y verify -f allowed_signers -I ntw -n remote-approval-spike`.
  - Exit 0 only if verification passes, otherwise exit 1. Log each step's result.

- [ ] **Step 4: Prepare main as the seat.** On main, with no `pkexec` waiting on main or the Legion:
  - Find the touch credential's handle file by listing `~/.ssh` only. Do not run `ssh-keygen -K`.
  - Start `ssh-agent -a "$XDG_RUNTIME_DIR/spike-agent.sock"` and `ssh-add` that handle. Loading a handle does not contact the key.
  - Copy the matching `.pub` line into `allowed_signers`.
  - Expected: `SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/spike-agent.sock ssh-add -L` shows exactly one `sk-ssh-ed25519@openssh.com` key.

- [ ] **Step 5: Install on the Legion.** Copy the spike folder with `scp -r` to `laptop:~/remote-approval-spike/`. Say in chat that one dialog is coming on the Legion's screen. Then, in a terminal on the Legion,  run a single labelled command:
  `pkexec-queued ~/remote-approval-spike/install-APPROVE-spike-1`
  It is a small script you write here. It backs up `/etc/pam.d/polkit-1`, records its sha256 in `findings.md`, copies the files, creates `/run/remote-approval-spike` owned by `polkitd`, and inserts the PAM line first in the `auth` section. Keep a root shell open on the Legion until Task 1 Step 8 is done.
  Expected: `grep -n pam_exec /etc/pam.d/polkit-1` shows the new line above `auth-turn-pam`. A local `pkexec /usr/bin/true APPROVE-local-1` on the Legion still works with the Legion's own key; the spike script fails and falls through.

- [ ] **Step 6: Run the checks from main,** one at a time, waiting for each to finish:
  1. `ssh -o ForwardAgent=$XDG_RUNTIME_DIR/spike-agent.sock -o ControlPath=none -t laptop pkexec /usr/bin/true APPROVE-spike-tty`
     Expected: main's key blinks, you touch it, the command exits 0, and the journal on the Legion shows `verify ok`.
  2. The same, but without `-t`: `ssh -o ForwardAgent=... -o ControlPath=none laptop pkexec /usr/bin/true APPROVE-spike-notty`
     Record whether `pkexec` reaches PAM or fails first, and its message.
  3. In that SSH session, start `herdr` and attach. In a pane run `pkexec /usr/bin/true APPROVE-spike-herdr`.
     Record which agent answered (a card on the Legion's screen, or text in the pane), whether `approve-spike` ran, and the `herdr client list` log.
  4. From main, `herdr --remote laptop`. Check on the Legion whether a new socket appeared in `~/.ssh/agent/`.
  5. At the Legion's desktop, trigger a desktop request, `timedatectl set-ntp true`, and record whether the rule logged a record with a subject pid.

- [ ] **Step 7: Write `findings.md`.** Answer each question with the journal lines as evidence:
  - Can the PAM script reach the forwarded socket and get a verified touch signature?
  - Does the rule's record carry the subject, action and resolved program for `pkexec` and for the desktop request? Can a record be matched to the helper's unit name?
  - Does `pkexec` with no terminal reach PAM? Is `session-agent` needed?
  - What can herdr tell the script, and does `--remote` forward the agent?

- [ ] **Step 8: Remove the spike.** Say in chat that one dialog is coming on the Legion's screen. Then, on the Legion, run `pkexec-queued ~/remote-approval-spike/remove-APPROVE-spike-2`. It restores `/etc/pam.d/polkit-1` from the backup, deletes the rule, `/usr/local/lib/remote-approval-spike` and `/run/remote-approval-spike`.
  Expected: `sha256sum /etc/pam.d/polkit-1` equals the value in `findings.md`, and `pkexec /usr/bin/true APPROVE-local-2` on the Legion works with the Legion's key. Then copy the Legion's logs and `findings.md` back to main's spike folder, delete `~/remote-approval-spike/` on the Legion, kill main's spike agent, write `SHA256SUMS` for the logs, and close the root shell.

### Task 2: Fold the spike results into the spec

**Files:**
- Modify: `docs/specs/2026-11-22-remote-approval-design.md` (omarchy-auth-prompts)

- [ ] **Step 1:** Add a "Spike results (date)" section citing `findings.md`. Update the sections each answer affects: "How it works" steps 2 and 4, "Sessions with no polkit agent", seat sources 4 and 5, and the `session-agent` row.
- [ ] **Step 2:** If an answer breaks the design, stop and bring it to the owner before planning slices 3 and 4.
- [ ] **Step 3:** Commit, only once the owner has said to commit in this repo:
```bash
git add docs/specs/2026-11-22-remote-approval-design.md
git commit -m "docs(remote-approval): record spike results"
```

## Part B: Signature core (`remote-approval` workspace)

### Task 3: Workspace and `approval-msg`

**Files:**
- Create: `/mnt/work/projects/remote-approval/Cargo.toml` (workspace, `members = ["crates/*"]`, `resolver = "3"`, edition 2024)
- Create: `/mnt/work/projects/remote-approval/AGENTS.md`, with `CLAUDE.md` as a symlink to it. It holds the gate commands, the rule "one crate, one job; binaries hold no rules", and a link to the spec. Under 40 lines.
- Create: `/mnt/work/projects/remote-approval/justfile` with `check crate` running the three gate commands for one crate, and `check-all` for the workspace.
- Create: `crates/approval-msg/Cargo.toml`, `crates/approval-msg/src/lib.rs`
- Test: `crates/approval-msg/tests/roundtrip.rs`

**Interfaces:**
- Produces:
  - `pub const PREFIX: &[u8] = b"\xFFremote-approval/1\0";`
  - `pub struct Challenge { pub host_key_fingerprint: String, pub user: String, pub uid: u32, pub request_hash: [u8; 32], pub action_id: String, pub program: String, pub argv: Vec<String>, pub reported_chain: Vec<String>, pub nonce: [u8; 32], pub expires_unix: u64 }` deriving `Debug, Clone, PartialEq, Eq`
  - `pub fn encode(c: &Challenge) -> Vec<u8>`
  - `pub fn decode(bytes: &[u8]) -> Result<Challenge, DecodeError>`
  - `pub fn has_prefix(bytes: &[u8]) -> bool`
  - `pub enum DecodeError { MissingPrefix, Truncated, TrailingBytes, TooLong { field: &'static str }, InvalidUtf8 { field: &'static str } }`, implementing `std::error::Error`
  - Limits: `pub const MAX_STRING: usize = 4096; pub const MAX_LIST: usize = 256;`

- [ ] **Step 1: `git init` the repo** at `/mnt/work/projects/remote-approval` on branch `main`, with the workspace files above.
- [ ] **Step 2: Write failing tests** in `tests/roundtrip.rs`:
  - `roundtrip_preserves_every_field`: encode then decode equals the original.
  - `encoding_starts_with_prefix`: `encode(..).starts_with(PREFIX)` and `PREFIX[0] == 0xFF`.
  - `rejects_trailing_byte`: `decode(&[encode(..), vec![0]].concat())` is `Err(TrailingBytes)`.
  - `rejects_missing_prefix`: `decode(b"SSHSIG...")` is `Err(MissingPrefix)`.
  - `rejects_truncation_at_every_length`: every proper prefix of a valid encoding fails with `Truncated` or `MissingPrefix`.
  - `rejects_oversized_list_without_allocating`: a hand-built buffer whose argv count field is `u32::MAX` is `Err(TooLong { field: "argv" })`.
  - `rejects_oversized_string`: a 4097-byte `program` is `Err(TooLong { field: "program" })`.
  - `rejects_invalid_utf8`: a `user` field of `[0xC3, 0x28]` is `Err(InvalidUtf8 { field: "user" })`.
- [ ] **Step 3: Run** `just check approval-msg`. Expected: the tests fail to compile, because the items are not defined.
- [ ] **Step 4: Implement** in `src/lib.rs`. Fields are encoded in the struct's order after `PREFIX`, with no tags. Strings and byte arrays are SSH-style, a `u32` big-endian length followed by the bytes. Lists are a `u32` count followed by the strings. Integers are big-endian. Check a length before allocating for it. With fixed order there are no field tags, so duplicate or unknown fields cannot occur.
- [ ] **Step 5: Run** `just check approval-msg`. Expected: fmt clean, clippy clean, 8 tests pass.
- [ ] **Step 6: Commit**
```bash
git add -A && git commit -m "feat(approval-msg): challenge format with strict decoding"
```

### Task 4: `trust`

**Files:**
- Create: `crates/trust/Cargo.toml` (depends on `approval-msg`, `ssh-key` with features `ed25519`, and `sha2`; dev-depends on `ed25519-dalek` with `rand_core`)
- Create: `crates/trust/src/lib.rs`, `crates/trust/src/list.rs` (loading the trusted list), `crates/trust/src/sk.rs` (sk signature parsing and verification)
- Create: `crates/trust/src/testkit.rs`, behind `#[cfg(any(test, feature = "testkit"))]`. It builds sk-format signatures from a software ed25519 key, so tests never need hardware.
- Test: `crates/trust/tests/verify.rs`, `crates/trust/tests/list.rs`

**Interfaces:**
- Consumes: `approval_msg::{Challenge, encode, PREFIX}`
- Produces:
  - `pub enum CredentialKind { SshSk }`
  - `pub struct TrustedCredential { pub kind: CredentialKind, pub key: ssh_key::PublicKey }`
  - `pub fn load_trusted(text: &str) -> Result<Vec<TrustedCredential>, ListError>`. The format is one entry per line, `ssh-sk <openssh public key line>`. `#` comments and blank lines are skipped.
  - `pub enum ListError { UnknownKind { line: usize }, BadKey { line: usize }, WrongKeyType { line: usize } }`
  - `pub struct Issued { bytes: Vec<u8>, nonce: [u8; 32], expires_unix: u64 }` with `pub fn issue(c: &Challenge) -> Issued`
  - `pub struct NonceLedger` with `pub fn new() -> Self`. It records nonces already accepted in this run.
  - `pub fn verify(trusted: &[TrustedCredential], issued: &Issued, ledger: &mut NonceLedger, now_unix: u64, signer: &ssh_key::PublicKey, signature: &[u8]) -> Result<(), VerifyError>`. `signature` is the agent's SSH signature blob.
  - `pub enum VerifyError { NotTrusted, WrongKeyType, BadSignature, NoUserPresence, Expired, Replayed }`
  - `testkit::{SoftSkKey, SoftSkKey::generate(), SoftSkKey::public() -> ssh_key::PublicKey, SoftSkKey::sign(data: &[u8], flags: u8) -> Vec<u8>}`
- Rule: an sk signature covers `sha256(application) || flags || counter (u32 BE) || sha256(data)`. User presence is flag bit `0x01`.

- [ ] **Step 1: Write failing tests** in `tests/verify.rs`, all using `testkit`:
  - `accepts_touch_signature_over_issued_challenge`
  - `rejects_untrusted_key` → `NotTrusted`
  - `rejects_missing_user_presence`: flags `0x00` → `NoUserPresence`
  - `rejects_signature_over_other_bytes`: signing the encoding without its first byte, or an SSHSIG blob → `BadSignature`
  - `rejects_replay_in_same_run`: the same signature verified twice with one ledger → `Replayed` the second time
  - `rejects_at_expiry_second`: `now_unix == expires_unix` → `Expired`
  - `rejects_non_sk_signer`: a plain ed25519 key listed and signing → `WrongKeyType`

  And in `tests/list.rs`:
  - `loads_sk_entries_skipping_comments_and_blanks`
  - `reports_line_of_non_sk_key`: an `ssh-sk ssh-ed25519 AAAA…` on line 3 → `WrongKeyType { line: 3 }`
  - `reports_line_of_unknown_kind`: `webauthn …` on line 2 → `UnknownKind { line: 2 }`
- [ ] **Step 2: Run** `just check trust`. Expected: the tests fail to compile.
- [ ] **Step 3: Implement** `list.rs`, `sk.rs` and `verify` in `lib.rs`. Check in this order: key is trusted, key type is `sk-ssh-ed25519@openssh.com`, signature math, presence flag, expiry, nonce in ledger. Add the nonce to the ledger only after every check passes. Use `ssh-key` to parse keys. Parse the sk signature blob yourself in `sk.rs` if `ssh-key` does not expose the flags.
- [ ] **Step 4: Run** `just check trust`. Expected: fmt clean, clippy clean, 10 tests pass.
- [ ] **Step 5: Commit**
```bash
git add -A && git commit -m "feat(trust): trusted list and sk signature checks"
```
- [ ] **Step 6: Run** `just check-all` once. Expected: everything passes. Remove any `/tmp` leftovers you created.
