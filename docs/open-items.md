---
kind: process
status: active
last_verified: 2026-12-05
---

# remote-approval open items and gaps

Most of what the 28 November handoff left open is done. The open work is a short list of owner decisions, a few tests, and some contracts that only one side of a repository boundary writes down.

Reviewed on 2026-12-01 against master `b3db416`, on branch `review-20261201`. Sources: [`AGENTS.md`](../AGENTS.md), [`docs/architecture.md`](architecture.md), the 28 November handoff in omarchy-auth-prompts, `git log`, the branches and worktrees, the code, and the shared facts that `knowledge-remember search remote-approval` returns. Nothing here was checked on a live machine.

Documentation migration update, 2026-12-05: code references were checked against `5231eab`.
Live-state claims, branch-ahead counts, and old-worktree lists below remain dated review
snapshots; they were not revalidated as current state. The
[intent map](context/intent-map.md) keeps unfinished design intent. The
[retirement log](context/decisions.md) records promoted sources.

## Open items

Each item gives its state, the evidence, and the next step. Done items stay listed once, so the next reader does not reopen them.

### Still open

1. **Master is 11 commits ahead of origin.** `git status -sb` on the primary checkout reads `ahead 11`. The shared fact `remote-approval-private-origin`, checked 2026-11-25, says master is pushed. That fact is now stale. Next step: the owner decides when to push. Then recheck and update the fact.
2. **Asus has not approved anything as a seat.** The fact `asus-ssh-seat-to-main-live-20261129` tested SSH signing from Asus, not remote PAM approval. The 28 November handoff lists the same gap. Next step: with the owner at Asus, run one labelled `pkexec` on main from an SSH session that started on Asus.
3. **The records behind the 1 December 2026 basement and Legion step-asides are unidentified.**

   Basement logged “ambiguous request” at 09:30:15. Its journal shows one request that minute. The spool is gone. The 09:31 retry passed. See omarchy-auth-prompts open item 15c and release fact `auth-prompts-release-5b8b864-20261201`.

   Legion logged the same message at 21:43:32 EST for `APPROVE-RELEASE-03a7039-legion`, 15 seconds after the installer restarted its shell. The next check, 32 seconds later, cleared record selection. The locked screen explains why the local card dismissed the checks. The timing alone cannot identify a request from the shell. See release fact `auth-prompts-release-03a7039-20261202`.

   In the matcher before `ca4e4bd`, a record qualified if it was at most 25 seconds old and its subject PID still had the recorded process start time. A single qualifying record with a UID different from the PAM lookup UID could trigger the message. Multiple qualifying records could also trigger it. The rule can record a check that polkit authorizes without a prompt, so the journal's prompt count cannot distinguish these cases.

   The missing observation on each target is the PAM lookup UID and the qualifying spool entries at the failed lookup, including their UIDs, subject PIDs and start times, write times and action IDs. Those would distinguish the two cases and identify the recorded actions. Since `ca4e4bd`, the ambiguity log gives the count and up to four subjects' UIDs, PIDs, ages and process names. It omits action IDs. The historical evidence supports keeping the requirement for exactly one qualifying record belonging to the lookup UID.
4. **The Herdr-client seat source is not built.** That is step 4 of the 22 November design's seat order. It waits on `herdr client list` saying which machine is attached to which pane. `crates/seat-locator/src/lib.rs` records this. Next step: none until Herdr exposes that.
5. **`herdr-ssh-keeper` was stopped on 2026-11-27.** The handoff says to ask the owner before starting it, because it can open touch cards. No later fact says it was restarted. Next step: ask the owner.
6. **The seat key service design is marked built.** Done 2026-12-05. It and the 22 November design, with their eight implementation plans, moved here from omarchy-auth-prompts into `docs/specs/` and `docs/plans/`.
7. **Three old worktrees and their branches are left over.** Under `/mnt/work/worktrees/remote-approval/`: `module-split-review` on `review/remote-approval-split` and `session-pane-choice` on `fix/session-pane-choice` are fully merged into master. `card-waits` on `feat/configurable-card-waits` (`adcbdd0`) is not merged, but master already has the same setting from `c64b370`, merged in `342f6d8`. Next step: after the owner agrees, remove those three worktrees and delete their three branches. This review's own worktree, `review-20261201`, is not part of this item.
8. **Handoff item 7 is not recorded as done.** It asks for the live findings to be appended to the findings file, the YubiKey names updated in `/mnt/work/projects/machine-configuration-omarchy-main/hardware/hardware-inventory.md`, and the ledger rulings sent to the owner. No fact or commit seen in this review shows it. Next step: the omarchy-auth-prompts session checks and closes it there.

### Owner decisions from this review

<!-- The item numbers continue the earlier review list. -->
<!-- markdownlint-disable MD029 -->
9. **The `seat-choice` charter does not list `sha2`.** `d24665b` added the `sha2` dependency for the pane socket digest. The charter's `external` still reads `["rustix"]`. Sprawl does not check Rust externals, so nothing fails. This review did not widen the charter. Next step: the owner adds `sha2` to `seat-choice-src`'s `external`.
10. **The `seat-agent-proxy` split is by charter only.** The six new charters map the files as they are today. Rust imports inside one crate are not checked by sprawl, so `may_import` between the six is a record, not a rule. `card` and `conn` import each other, and so do `service` and `conn`. Next step: if the owner wants the boundary enforced, move `card.rs` and `pin/` into a crate of their own. That is a larger change than this review.

<!-- markdownlint-enable MD029 -->

### Done, with evidence

- **`HostName` and `CanonicalizeHostname` make a local caller unverified.** Built in `0d778ce`. They are in `OVERRIDES` in `crates/seat-agent-proxy/src/local.rs`, and `crates/seat-agent-proxy/tests/local.rs` covers them. `docs/architecture.md` listed this as remaining work until this review.
- **The first PIN ask refuses an unknown try count.** Built in `6643be4`. `first_pin_ask` in `crates/seat-agent-proxy/src/conn/pin_flow.rs` returns no PIN card for `Ok(None)`. The test is `an_unknown_pin_try_count_opens_no_pin_card` in `crates/seat-agent-proxy/tests/pin.rs`.
- **The module split is finished and merged.** `6643be4` split the code by responsibility, and merge `342f6d8` brought it to master. This was item 2 of the 28 November handoff.
- **The card wait is configurable.** `c64b370` added `[card_wait]` to `seat.toml`. The fact `seat-proxy-delayed-touch-20261129` records a 26.31-second login with a 27-second touch wait on main. These were items 3 and 4 of the handoff.
- **The local pkexec card uses the auth-cards card.** The fact `laptop-local-auth-cards-live-20261129` records the release on Legion and Asus, and `auth-prompts-release-5b8b864-20261201` records it on all four machines. This was item 5 of the handoff.
- **The old signer, askpass, seat delegation, broker and `yk-has-cred` are retired.** Commit `9955e36` in omarchy-auth-prompts removed the delegated signer and the broker, and release `5b8b864` stopped installing the askpass, `yk-has-cred` and `yk-ssh` on all four machines. The fact `numbered-key-handles-retired-20261201` records the Asus seat reinstall without its `yk-has-cred` rules. The stock `ssh-agent` that held only the touch keys is removed by every seat install (`remove_signer` in `crates/remote-approval-install/src/seat.rs`). This was item 6 of the handoff.
- **`pkexec-queued` works on Legion.** The handoff said it refused there. The fact `auth-prompts-release-5b8b864-20261201` records a passing `APPROVE-RELEASE-5b8b864-legion` from a Herdr pane.
- **`seat-choice` is back under its budget.** It was 321 lines against 318. Commit `22b0a9a` writes the digest with its own hex format, which also removes an `expect()` from library code.
- **`seat-agent-proxy` is under the 2,500-line warning.** It was 3,564 source lines in one charter. Commit `7b45ea1` splits it into six charters. Each gets its share of the old 3,772-line budget in proportion to its size, rounded down, so together they hold 3,769.
- **The pane choice file name is pinned.** Live targets keep choice files named by the SHA-256 of the Herdr socket path. Commit `22b0a9a` adds `a_pane_file_name_is_the_lowercase_sha256_of_the_socket_path` in `crates/seat-choice/tests/choice.rs`.
- **`agent-wire` has tests of its own.** Commit `30767c2` adds [`crates/agent-wire/tests/wire.rs`](../crates/agent-wire/tests/wire.rs). The tests cover a message in pieces and a length at and over the 64 KiB cap. They also cover a zero length, a peer that closes mid-message, a silent peer, a passed deadline, one exchange, and SSH strings.
- **A second seat install changes no file.** `seat_install_writes_units_and_ssh_block` already ran the seat install twice, but checked only for one managed block and one plugin entry. `a_second_seat_install_changes_no_file` in `crates/remote-approval-install/tests/install.rs` now compares every file under the home directory. Every upgrade is such a second install.
- **Two crate descriptions match the code.** `classify` said everything except an approval is refused, and `seat-agent-proxy` mentioned approval cards only. Commit `7b45ea1` corrects both.

## Gaps

### Missing tests

- **`approval-record` and `session-agent` have no tests.** Each binary is thin. `approval-record` must always exit 0, because the polkit rule must never fail. A test that runs it with bad arguments and checks the exit code would hold that.
- **The default gate does not exercise the real `auth-turn`.** `AuthTurn` runs register, one
  full-deadline wait, and release. The ignored test `sibling_auth_turn_registers_waits_and_releases`
  in [queue.rs](../crates/seat-agent-proxy/tests/queue.rs) runs the real tool when
  `OMARCHY_AUTH_TURN` is supplied and the test is explicitly selected. This migration did not
  run it. Next step: choose when to include that external contract in verification.

### Code that sprawl warns about

- **The sprawl smells are not yet acted on.** `crates/approval-seat/src/main.rs` and `crates/remote-approval-install/src/seat.rs` each carry a `smell-file-complexity` warning. `crates/requester/src/testkit.rs::fake_proc_with_herdr` carries `smell-too-many-parameters`. They warn and do not fail. Next step: move `approval-seat`'s Herdr pane listing into its own file the next time that file changes.

### Contracts that only one side writes down

- **`auth-turn`'s arguments and its path.** The path `~/.local/bin/auth-turn` is written in `crates/seat-agent-proxy/src/main.rs`, not in `layout`. omarchy-auth-prompts documents the turn list but not this caller. The proxy registers as kind `ssh`, so the turn list cannot tell a seat card from an SSH login.
- **The PAM line order on a target.** The installer tests place this repo's two lines before
  a fixture containing the auth-turn PAM waiter. The
  [integration page](architecture/installation-and-integration.md) now names that contract.
  The tests do not inspect every installed sibling release. Next step: the sibling migration
  records its side and any remaining runtime check.
- **The desktop shell path.** `card-pin` is served only when its parent is `/usr/bin/quickshell` (`DESKTOP_SHELL` in `crates/layout/src/lib.rs`). A Quickshell installed at another path would break every PIN card. This repository does not say which package or repository must keep that path.
- **The card summon command and `shell.json`.** `card-client` runs `omarchy-shell shell summon remote-approval.auth-cards`. The seat install edits the `plugins` list in `~/.config/omarchy/shell.json`. Both are Omarchy interfaces with no test here beyond the installer's own fixtures.
- **Herdr's environment and pane list.** `approval-seat` reads `HERDR_PANE_ID` and `HERDR_SOCKET_PATH` and runs `herdr pane list` to drop choices for closed panes. This repository does not record which Herdr build provides them.
- **The protocol examples path is now documented.** `crates/card-client/tests/contract.rs`
  reads `/mnt/work/projects/auth-cards/protocol/examples` unless `AUTH_CARDS_PROTOCOL` is set.
  The [README](../README.md#check-the-source) now names this prerequisite. A clone still needs
  those examples to run the gate.
- **`knowledge-owner-ssh` is now named as a consumer.** The
  [integration page](architecture/installation-and-integration.md) records its `local.sock`
  dependency. Fact `knowledge-owner-seat-login-20261201` records its configured login use.
  Changes to the socket or login allowlist still need coordination with its owning repository;
  this migration adds no external consumer test.

### Drift between docs and code

- **`AGENTS.md` lists 2 of the 24 crates.** Its Crates section names only `approval-msg` and `trust`. Next step: list all 24, or point at `agent-practice-sprawl.toml`, whose charters now describe every module.
- **Architecture chronology drift is closed by the 2026-12-05 migration.** Topic pages replace
  the obsolete PR plan and describe current waits, module ownership, typed trust entries,
  pane/server choices, and login relay with source/test evidence. Build and Sprawl configuration
  stay unchanged. See [architecture](architecture/README.md).
- **omarchy-auth-prompts' three-repository map contradicts itself on the `privilege-ssh` wrapper.** That session refreshed `docs/architecture/three-repositories.md` in `c6b1bc5` during this review. Its line 199 says the wrapper was removed from all four machines. Its line 222 still lists the wrapper as reached by `herdr --remote` on this machine. Next step: the omarchy-auth-prompts session fixes line 222.

### Risky spots

- **Every polkit check spawns a process.** `polkit/90-remote-approval.rules` runs `approval-record`
  for each check no earlier rule decided. Each check pays for that process spawn. Before a new
  write, the recorder prunes existing records to 256; the write can bring the count to 257.
  This bounds growth but does not resolve the historical ambiguity in open item 3.
- **An unknown lock state is treated two ways.** The target treats unknown as unlocked and steps aside. The seat treats unknown as locked and refuses. Both are deliberate and documented in `docs/architecture.md`. A Hyprland socket problem on a seat therefore looks like a refused approval, not like a broken seat.
- **There is no rollback copy on install.** The installer overwrites binaries in place. The facts record rollback folders made by hand, such as `~/.local/state/remote-approval/rollback-20261125T210138`. An install that writes a bad `approve-pam` takes effect on the next `pkexec`. The local `pam_u2f` lines still run after a step aside, so the owner keeps a way in.
- **The test gate depends on a sibling checkout.** See the protocol examples path above.
