---
kind: architecture
status: built
last_verified: 2026-12-05
---

# Configuration, installation, and external contracts

`remote-approval-install` generates seat and target files from their role configurations.
The operator guide contains [installation and rollback steps](../../README.md).
This page describes ownership and ordering, not an instruction to change a live machine.

## Generate files from one parser

`machine-config` parses the same TOML for the installer, service, and doctor.
Seat configuration is `~/.config/remote-approval/seat.toml`; target configuration is
root-owned `/etc/remote-approval/target.toml`. Examples live in
[seat.toml](../../examples/seat.toml) and [target.toml](../../examples/target.toml).

The installer rewrites its marked block in `~/.ssh/config`, leaving text outside it alone.
`IdentityAgent` selects `local.sock`; `ForwardAgent` selects `seat.sock` only for a host whose
`forward` is true. `IdentityFile` entries offer public files of login keys allowed for that
host, never approval-only keys. The block carries `Tag no-auth-turn` because the service
takes its own auth turn. The installer does not edit the shared basement Git include.

Target generation writes `/etc/remote-approval/trusted` and `/etc/remote-approval/seats`.
Uninstall removes generated files and leaves the role configuration files.
The old generated seat key list is removed; the service reads `seat.toml` directly.

## Order installation around fallback

A seat install copies `seat-agent-proxy` and `card-pin`, writes the service and both socket
units, links the card plugin when supplied, and updates the SSH block. It reloads user
systemd, stops the old service, and starts the sockets. It closes configured SSH control
masters so later connections forward the new socket. Only then does it remove an older
stock-agent signer. Failure stops at the named command.

The target's user portion installs `session-agent`, SSH rc integration, `approval-seat`,
and agent skills. Its staged root step uses `pkexec-queued` with the label
`APPROVE-install-target`. It installs helpers, rule, tmpfiles, generated trust and seats,
and the polkit-helper drop-in before editing PAM last. It backs up `polkit-1` and records
its SHA-256. This is not a general binary rollback store: binaries are overwritten in place.

![The installer prepares seat service and sockets before retiring the old signer. The target root step writes support files before adding PAM lines last, then doctor checks the generated state.](../diagrams/sequence-install-upgrade.svg)

[Editable installation sequence](../diagrams/sequence-install-upgrade.puml).

`doctor` reports `ok`, `FAIL`, warnings, or an inability to inspect as the current user.
It compares generated files with configuration. On a seat it also warns when a login host
has no readable name in `known_hosts`; hashed-only names cannot satisfy that name check.

The helper drop-in permits writes to refusal and usage directories and sets
`ProtectHome=read-only` so forwarded agent sockets remain readable. Shared runtime paths live
in `layout`. Seat runtime directories use mode 0700; agent and PIN sockets use mode 0600.

PAM uninstall restores its validated original backup only when later edits permit that.
Otherwise it removes this project's lines while preserving the other edits. This differs
from transactional rollback: a failed install can leave earlier file writes in place.

## Read diagnostics without changing decisions

`journal` sends info-priority syslog lines using `authpriv` for the authentication path and
`user` for seat programs. Failed sends are dropped without changing an outcome. Debug builds
can use `REMOTE_APPROVAL_TEST_LOG`; release builds do not read it. Target messages identify
request, seats, sockets, race, and result. Seat messages record refusal reasons and signing
progress. There is no metrics endpoint or automatic refusal alert.

`fido-probe` is a separate hardware diagnostic that reports credential discovery, including
`found_by`. It is not part of doc verification and was not run in this migration.

## Name the external contracts

![Remote approval calls auth-turn and pkexec-queued from omarchy-auth-prompts, shows auth-cards UI, reads Herdr pane context, and serves configured SSH consumers through local.sock.](../diagrams/landscape-repos.svg)

[Editable repository map](../diagrams/landscape-repos.puml).

| Provider or consumer | Contract used here | Verification limit |
| --- | --- | --- |
| `auth-cards` | `omarchy-shell shell summon remote-approval.auth-cards`; JSON display protocol v1; FIFO replies `SHOWN`, `APPROVE`, `CANCEL`, `EXPIRED`, `CLOSED` | Contract tests read sibling examples, default `/mnt/work/projects/auth-cards/protocol/examples`, or `AUTH_CARDS_PROTOCOL` |
| `omarchy-auth-prompts` | `~/.local/bin/auth-turn` register/wait/release; `pkexec-queued` for the target root step | Real auth-turn test is opt-in via `OMARCHY_AUTH_TURN`, ignored by the normal gate |
| Target PAM stack | This repo's two lines precede later user-facing modules, including a PAM waiter | Installer tests pin local line order against a waiter fixture; this does not inspect installed sibling files |
| Quickshell and Omarchy | `/usr/bin/quickshell` parent identity; plugin ID and `shell.json` plugin list | Helper peer tests and installer fixtures cover this repo's side |
| Herdr | `HERDR_PANE_ID`, `HERDR_SOCKET_PATH`, `herdr pane list` | Pane/socket identity is tested; attachment-based discovery is absent |
| OpenSSH | Agent framing, session-bind, host-bound userauth, forwarding, known-host keys | Codec and signature fixtures exercise the protocol without a hardware key |
| Configured helpers such as `knowledge-owner-ssh` | `local.sock` plus allowed `user@host` login credentials | External consumer deployment belongs to its own repository |

The [historical deployment picture](../diagrams/deployment-machines.svg) preserves recorded
machine roles through 2026-12-01. It is not a current deployment inventory.
The [picture index](../diagrams/README.md) gives its scope and the other runtime stories.

## Verify without live authentication

`just check <crate>` runs formatting, pedantic clippy, and the crate's tests.
`just check-all` applies the same gate to the workspace. Tests use fake authenticators,
software security-key signatures, temporary sockets, and filesystem fixtures. The opt-in
hardware probes and deployment checks in historical plans are not part of this docs migration.

## Evidence

- Code: [installer](../../crates/remote-approval-install/src/lib.rs),
  [seat generation](../../crates/remote-approval-install/src/seat.rs),
  [target installation](../../crates/remote-approval-install/src/target.rs),
  [configuration](../../crates/machine-config/src/lib.rs),
  [card protocol](../../crates/card-client/src/lib.rs), [paths](../../crates/layout/src/lib.rs).
- Tests: [installation](../../crates/remote-approval-install/tests/install.rs), including
  `a_second_seat_install_changes_no_file`, `pam_line_is_first_auth_line`, and
  `the_refusal_line_follows_the_approve_line`;
  [card contract](../../crates/card-client/tests/contract.rs);
  [turn queue](../../crates/seat-agent-proxy/tests/queue.rs), including ignored
  `sibling_auth_turn_registers_waits_and_releases`.
- Diagnostics: [journal code](../../crates/journal/src/lib.rs),
  [journal tests](../../crates/journal/tests/journal.rs), including `a_missing_socket_is_dropped_quietly`.
- Artifacts: installer and repository SVGs above; no install or live doctor run.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
