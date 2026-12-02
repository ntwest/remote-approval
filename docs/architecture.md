# remote-approval, as built

| | |
|---|---|
| Author | (placeholder) |
| Date | 2026-11-25 |
| Status | Written against master `903a4a0`. Rechecked against `b3db416` on 2026-12-01: the two remaining-work items are built, and the integration, workflow and end-to-end pictures were added. Open work is in [open-items.md](open-items.md). |
| Repo | `/mnt/work/projects/remote-approval`, branch `master`, pushed to `https://github.com/ntwest/remote-approval.git` |

A touch on a security key at the seat approves a root action on the target. The seat signs the target's challenge through `libfido2`. The target checks that signature and lets the action through.

This document walks the system that is already on master. It does not propose a rebuild. The picture index and the C4 pictures are committed. `2bc21b40796319847345188d63c8eb374214e109` embedded them. `903a4a0` deleted the `.cmapx` image maps PlantUML wrote beside the PNGs. Do not add those `.cmapx` files back. The original detail design is the approved spec of 2026-11-22. Where the code has moved on, this document says so and cites the code. Crate module docs are the current detail. Each link below names the file. The text is not copied out in full.

Each picture below is an embedded PNG. The image is a Markdown link to the next picture. A text link beside it, labeled SVG, opens that picture's SVG, which is the same drawing. Click the PNG to follow the path. Sequence sources have no `$link` to another picture. The C4 drawings use `$link` for a box inside one picture. That box link is not this page's click path. The installer is not on the pictures.

The context picture opens the container picture. The container picture opens the seat key service. That picture opens the approval flow. Approval opens the PIN check. The PIN picture returns to approval. The login picture returns to the seat key service. The same path is in the [picture index](diagrams/README.md).

## Overview

The owner sits at a seat, the machine where the security key is plugged in. A program on the target runs `pkexec`. polkit records the request and runs `approve-pam` through PAM. `approve-pam` builds one challenge, sends it over the SSH-forwarded agent socket, and accepts the action only when a trusted key signs that challenge with a touch.

The seat process is `seat-agent-proxy`. It is the key service. It does not sit in front of a dedicated `ssh-agent`. It signs with `libfido2` using the handles in `seat.toml`. A card from `auth-cards` shows what is being asked. Escape refuses the request on the target, unless that cancel has fewer than 1.5 seconds left, which is treated as the deadline. A lock, an expiry, or a withdrawn asker does not refuse. When the asker goes away after its card was summoned, the seat also raises a desktop notice, "Login gave up before the touch", so a late touch is not a mystery. If the key is still held by the cancelled sign, the "Security key still waiting" notice says that instead.

PIN keys exist in the code. The 2026-11-22 spec said there would be none. A PIN is checked with no touch. An accepted PIN continues into the sign. The touch is still the approval.

## Background and motivation

The approved spec is [`/mnt/work/projects/omarchy-auth-prompts/docs/specs/2026-11-22-remote-approval-design.md`](/mnt/work/projects/omarchy-auth-prompts/docs/specs/2026-11-22-remote-approval-design.md). The owner approved it on 2026-11-22. It replaces an older remote-root broker with a small Rust workspace on stock OpenSSH agent forwarding. The frozen local prompts stay installed. This project does not move them.

The pain the spec names is still the reason the system exists. The old broker was large, had several protocol versions, and was slow to change. The replacement has one challenge version, one job per crate, and no network service of its own. The seat path uses SSH connections the owner already has.

What changed after that spec is the signer. The spec puts a dedicated `ssh-agent` behind `seat-agent-proxy` and says touch only, with no PIN. Master signs in-process through `libfido2`, supports PIN keys, and listens on two sockets. Those are decisions already in the code. They are recorded under [Key decisions](#key-decisions).

## Goals and non-goals

Goals, as the running system meets them:

- Approve `pkexec` on the target with one touch at the seat, through the forwarded agent socket, including hops.
- Show the program and the command from polkit's own record, plus the requester's reported parent chain as a hint.
- Let the owner pick the seat with `approval-seat`. With no choice, the target finds the seat from the requester's SSH session.
- Race every qualifying seat on one challenge. The first signature `trust` accepts wins. Escape at any seat ends the race as a refusal.
- Sign onward SSH logins from the forwarded socket, and the seat's own `ssh` logins from `local.sock`. Each login has its own card and its own touch.
- Keep one crate to one job. Binaries hold no rules. Tests do not touch a live security key. Signatures in tests come from `trust`'s `testkit` software key. `trust` also keeps one recorded hardware blob from 2026-11-23 in [`crates/trust/src/sk.rs`](../crates/trust/src/sk.rs). That blob is a fixture, not a live key.

Non-goals, still in force:

- No `sudo`. The spec left `sudo` untouched on 2026-11-22.
- No phone seat.
- No move of the frozen local polkit card or ssh-askpass onto `auth-cards`.
- No second wire-format version. The challenge prefix is one version.
- No network service in this system. No per-host hand-written install scripts.
- No upgrader, hash pinning, or provenance records. The spec defers those until a working version has been used.

Two spec non-goals are not what the code does. "No PIN" is stale. "A dedicated `ssh-agent` is the signer" is stale. Both are described below, not treated as open design work.

The spec's step 4, herdr clients attached to the requester's pane, is not in `seat-locator`. The spec says `herdr client list` does not yet say which machine is attached or which pane it shows, so that source cannot be built. A request inside a herdr pane with no explicit choice steps aside. See [`crates/seat-locator/src/lib.rs`](../crates/seat-locator/src/lib.rs).

## Proposed design

Three layers. Each one links to the picture that matches the code, and then to the crate docs that are the detail.

### High level: one system

One system approves a root action on the target from a key at the seat. Around it sit the owner, the target's polkit, OpenSSH, the `auth-cards` UI, and the FIDO2 security key. polkit runs on the target machine. The card and the key are on the seat machine. OpenSSH runs on both.

Picture: [`diagrams/context.puml`](diagrams/context.puml) and [`diagrams/context.svg`](diagrams/context.svg). The index is [`diagrams/README.md`](diagrams/README.md). Labels live in [`names.puml`](diagrams/names.puml), which is not a picture.

[![System zoom. Click the picture to open the container zoom.](diagrams/context.png)](diagrams/container.png)

[SVG](diagrams/context.svg)



The owner runs `pkexec` on the target. polkit asks remote-approval for a decision. OpenSSH carries the agent socket from the seat. remote-approval shows a card through `auth-cards`. It checks a PIN when the key requires one, then asks the key to sign. The owner touches the key. That touch is the approval.

Detail for this layer is the spec's "How it works", read against the drift section below, and the workspace rules in [`../CLAUDE.md`](../CLAUDE.md).

### Mid level: containers

The system splits into a target and a seat. The picture labels those as the target machine, where `pkexec` runs, and the seat machine, where the key is plugged in. One computer can run both roles. The installer is not on this picture.

Picture: [`diagrams/container.puml`](diagrams/container.puml) and [`diagrams/container.svg`](diagrams/container.svg). The remote-approval boundary links back to `context.svg`. The `seat-agent-proxy` box links to the component picture.

[![Container zoom. Click the picture to open the seat key service.](diagrams/container.png)](diagrams/component-seat_agent_proxy.png)

[SVG](diagrams/container.svg)



**Target.** Four programs. None of them signs.

- `approval-record` is spawned by the polkit rule [`polkit/90-remote-approval.rules`](../polkit/90-remote-approval.rules). It writes one JSON record and always exits 0. Detail: [`crates/approval-record/src/main.rs`](../crates/approval-record/src/main.rs) and [`crates/requester/src/lib.rs`](../crates/requester/src/lib.rs).
- `approve-pam` is the first `auth` line in `polkit-1`, run by `pam_exec`. It finds the record, locates a seat, issues a challenge, races the seats, and checks the signature with `trust`. Detail: [`crates/approve-pam/src/lib.rs`](../crates/approve-pam/src/lib.rs).
- `session-agent` is a polkit agent that never prompts. It exists so `pkexec` in an SSH session reaches PAM. PAM decides. Detail: [`crates/session-agent/src/main.rs`](../crates/session-agent/src/main.rs) and [`crates/polkit-agent/src/lib.rs`](../crates/polkit-agent/src/lib.rs).
- `approval-seat` stores the owner's seat choice under `$XDG_RUNTIME_DIR/remote-approval/choices/`. A choice lasts 8 hours without use (`DEFAULT_IDLE_SECS` is `8 * 3600`) unless `--for` says otherwise, up to 30 days. Detail: [`crates/approval-seat/src/main.rs`](../crates/approval-seat/src/main.rs) and [`crates/seat-choice/src/lib.rs`](../crates/seat-choice/src/lib.rs).

`approve-pam` does not contain the rules it applies. It calls `requester`, `seat-locator`, `socket-resolver`, `seat-choice`, `host-lock`, `race`, `seat`, `approval-msg`, and `trust`. Paths those crates share live only in [`crates/layout/src/lib.rs`](../crates/layout/src/lib.rs).

Seat choice order, in `seat-locator`, is the spec's order with step 4 absent:

1. The owner's choice for the requester's herdr pane.
2. The owner's choice for everything.
3. The requester's own SSH session, and never inside a herdr pane. If the requester is in herdr and neither choice is live, the locator returns no seat.
4. Not built. The spec's herdr-client source is not in the code.
5. A desktop request while this host is locked goes to every connected seat. While the host is unlocked, or the lock state is unknown, the locator steps aside so this host's own prompt can run. The spec records that the frozen local agent cancels a request while the target is locked, before PAM runs, so this path cannot happen in practice until those local prompts move.

`socket-resolver` turns a seat name into one checked forwarded socket. logind's `RemoteHost` must be one of the seat's addresses in `/etc/remote-approval/seats`. The socket owner must be the user child of that session's leader. Detail: [`crates/socket-resolver/src/lib.rs`](../crates/socket-resolver/src/lib.rs).

`race` gives every seat the same challenge. The first signature the caller's `accept` passes wins. Escape at any seat is a refusal and ends the race. A seat that cannot answer drops out. When the race ends, other connections are shut, which closes their cards. Detail: [`crates/race/src/lib.rs`](../crates/race/src/lib.rs) and [`crates/seat/src/lib.rs`](../crates/seat/src/lib.rs).

**Seat.** Two programs.

- `seat-agent-proxy` is the key service. It listens on two sockets. `seat.sock` is the one SSH forwards (`$XDG_RUNTIME_DIR/remote-approval/seat.sock`, systemd `FileDescriptorName=seat`). `local.sock` is the seat's own `ssh` (`local.sock`, `FileDescriptorName=local`). Both are mode `0600`. The user unit is `remote-approval-proxy.service`. `SIGHUP` reloads `seat.toml`. The service unsets `SSH_ASKPASS`. Detail: [`crates/seat-agent-proxy/src/lib.rs`](../crates/seat-agent-proxy/src/lib.rs) and [`crates/seat-agent-proxy/src/main.rs`](../crates/seat-agent-proxy/src/main.rs).
- `card-pin` is the helper the card runs. `fetch` prints the card text the service sends. `send` reads one PIN from stdin and writes it only to the pin socket. It trusts only the main process of `remote-approval-proxy.service`. Detail: [`crates/card-pin/src/lib.rs`](../crates/card-pin/src/lib.rs).

A host-bound login from the seat's own `ssh` can also be signed at another seat: `seat-agent-proxy` opens that seat's forwarded socket on this host, found with `socket-resolver` as `approve-pam` finds it, and asks it. Detail: [`crates/seat-agent-proxy/src/relay.rs`](../crates/seat-agent-proxy/src/relay.rs).

The managed block in `~/.ssh/config` points the seat's own `ssh` at `local.sock` with `IdentityAgent`, and forwards `seat.sock` with `ForwardAgent` only for a `[[host]]` whose `forward` is true. Login keys for that host are listed as `IdentityFile` entries. Approval-only keys are not. The block is generated by [`crates/remote-approval-install/src/seat.rs`](../crates/remote-approval-install/src/seat.rs).

### Mid level: inside the seat key service

`seat-agent-proxy` is six pieces. `classify`, `trust`, `approval-msg`, `fido`, and `machine-config` stay separate crates. They are not components inside the proxy.

Picture: [`diagrams/component-seat_agent_proxy.puml`](diagrams/component-seat_agent_proxy.puml) and [`diagrams/component-seat_agent_proxy.svg`](diagrams/component-seat_agent_proxy.svg). This service runs on the seat machine. The boundary links back to `container.svg`.

[![Seat key service. Click the picture to open one approval.](diagrams/component-seat_agent_proxy.png)](diagrams/sequence-approval.png)

[SVG](diagrams/component-seat_agent_proxy.svg)


| Piece | File | Job |
|---|---|---|
| `conn` | [`crates/seat-agent-proxy/src/conn/mod.rs`](../crates/seat-agent-proxy/src/conn/mod.rs) | Reads each agent message and runs the checks in order. |
| `queue` | [`crates/seat-agent-proxy/src/queue.rs`](../crates/seat-agent-proxy/src/queue.rs) | Takes one auth turn at a time, through the `auth-turn` command at `~/.local/bin/auth-turn`. |
| `card` | [`crates/seat-agent-proxy/src/card.rs`](../crates/seat-agent-proxy/src/card.rs) | Builds the rows the card shows. |
| `pin` | [`crates/seat-agent-proxy/src/pin.rs`](../crates/seat-agent-proxy/src/pin.rs) | One socket per PIN ask. The socket is removed after one PIN. |
| `keyops` | [`crates/seat-agent-proxy/src/keyops.rs`](../crates/seat-agent-proxy/src/keyops.rs) | Finds the device and keeps one sign on it. |
| `relay` | [`crates/seat-agent-proxy/src/relay.rs`](../crates/seat-agent-proxy/src/relay.rs) | Passes a login this seat cannot sign, or that the owner sent elsewhere, to a connected seat. |

`conn` calls the other five. `card` talks to `auth-cards` with `show`, `update`, and `close`. `card-pin` talks to `pin` with `FETCH`, then `PIN`. `keyops` talks to the security key through `libfido2`: check the PIN, then sign.

Separate crates, and who calls them:

- `classify` sorts sign data into an approval, a login, or a refusal. It also verifies `session-bind@openssh.com` and matches a host-bound login to those binds. Detail: [`crates/classify/src/lib.rs`](../crates/classify/src/lib.rs), [`crates/classify/src/login.rs`](../crates/classify/src/login.rs), [`crates/classify/src/session_bind.rs`](../crates/classify/src/session_bind.rs). The proxy keeps binds in [`crates/seat-agent-proxy/src/binds.rs`](../crates/seat-agent-proxy/src/binds.rs), at most 8 per connection.
- `approval-msg` is the challenge bytes. `classify` decodes them on the seat. `approve-pam` encodes them on the target. Detail: [`crates/approval-msg/src/lib.rs`](../crates/approval-msg/src/lib.rs).
- `fido` is the only crate in the workspace with `unsafe`. It lists devices, asks whether a device holds a credential, reads PIN retries, checks a PIN, signs, and cancels. Detail: [`crates/fido/src/lib.rs`](../crates/fido/src/lib.rs). The proxy calls it through the `Authenticator` trait in [`crates/seat-agent-proxy/src/auth.rs`](../crates/seat-agent-proxy/src/auth.rs). Production uses `Libfido2`. Tests use a fake.
- `machine-config` parses `seat.toml` and `target.toml` once, so the service, the installer, and `doctor` agree. Detail: [`crates/machine-config/src/lib.rs`](../crates/machine-config/src/lib.rs). The proxy loads handles in [`crates/seat-agent-proxy/src/keys.rs`](../crates/seat-agent-proxy/src/keys.rs).
- `trust` does not run inside the seat service. `approve-pam` is the only production caller of `trust::verify`. `seat` depends on `trust` with no feature flag and re-exports `trust::TrustedCredential` so it can pick a listed key. `seat` does not call `verify`. `race` gets that type through `seat`. `seat-agent-proxy` links `trust` only behind the `testkit` feature.

A sign request on either socket goes in this order. Anything refused before the card shows no card.

1. The request's own checks. On `seat.sock`: an unexpired approval challenge, or a host-bound login tied to this connection's verified binds. On `local.sock`: no approvals. A plain `publickey` login takes its destination from the caller's command line, through `seat.toml` `[[host]]` aliases. A host-bound login on `local.sock` still uses the binds.
2. The allowed check. The key blob must be listed. An approval needs `purposes.approval`. A login needs `purposes.login` and a `logins` entry for that user and destination.
3. The relay, local socket only. A verified caller's host-bound login may go to another seat and be answered there: first, before the turn, on a live choice or a locked seat; and again if the turn finds no plugged key, after releasing it. It shows no card. See "Login relayed to a remote seat".
4. The unverified-caller check, local socket only. An unverified caller that asks for a PIN key gets `FAILURE` and no card.
5. The seat must be unlocked, then the socket's pending cap, then the auth turn. The probe runs inside the turn, so nothing else on the seat is at the key.
6. The card. For a PIN key, a pin socket is opened first. The key is not asked until the plugin writes `SHOWN`.
7. PIN check with no touch, when the key needs a PIN. Then the sign. One sign runs per device.

`finish` in `conn/` is the only place a sign becomes an agent reply:

- `(Reply::Stopped, Some(Ok(signature)))` returns `SIGN_RESPONSE` (byte 14), unless the signature blob does not fit an SSH string, in which case the reply is `FAILURE` (byte 5).
- `Reply::Cancel` returns `REFUSED_BY_OWNER` (byte 28).
- Anything else, including `Reply::Approve`, returns byte 5.

`Reply::Stopped` is not the card's `APPROVE` line. `Shown::wait` returns `Stopped` when its `keep_going` callback returns false. The key-wait callback returns false when the key has answered, and also when the seat locks or the asker is gone. The lock and the gone asker are tested first, so a signature that arrives in the same moment is not taken. A card line `APPROVE` is `Reply::Approve` and is not the sign path.

A `CANCEL` with fewer than 1.5 seconds left (`CANCEL_IS_TIMEOUT_WITHIN`, 1500 ms) is rewritten to `Reply::Deadline` before `finish`. That late cancel is byte 5, not byte 28. The constant is there because an older plugin's timeout can look like Escape.

Default limits in `Limits::default`, used by `main`, are `total` 1, `local_total` 8, `card_secs` 20, `pin_card_secs` 45, `connections` 16, and `hello_secs` 30. `total` caps pending requests on the forwarded socket, so a flood from the target cannot fill the turn queue. `local_total` is separate: the seat's own `ssh` may have several logins at once, and they queue. A PIN card uses `pin_card_secs`, and an approval never waits past its own expiry. The key's own touch wait is 30 seconds (`KEY_TOUCH_SECS`). `KEY_WAIT` is 35 seconds. The card for a touch key is shorter than that, so the card closes before the key gives up on its own.

The optional `[card_wait]` table in `seat.toml` overrides these defaults with `touch_secs` and `pin_secs`. The proxy reloads both waits on `SIGHUP`. Touch waits must be between 1 and 29 seconds. PIN waits must be positive. Requests already showing a card keep their deadline.

### The four runtime stories

The picture index states the same outcomes in prose: [`diagrams/README.md`](diagrams/README.md).

#### Approval

Picture: [`diagrams/sequence-approval.puml`](diagrams/sequence-approval.puml) and [`sequence-approval.svg`](diagrams/sequence-approval.svg). Click the picture to follow the flow. polkit and `approve-pam` are grouped on the target machine. The key service, the card, and the key are grouped on the seat machine.

[![One approval, from pkexec through the signature check. Click the picture to open the PIN check.](diagrams/sequence-approval.png)](diagrams/sequence-pin.png)

[SVG](diagrams/sequence-approval.svg)



`approve-pam` has 25 seconds, `CHALLENGE_SECS`. A watchdog thread exits 1 one second after that. It also watches the requester with a pidfd and exits 1 when that process exits. The challenge's `expires_unix` is the same 25 seconds. The seat shortens the card to whatever remains, and to at most `card_secs` or `pin_card_secs`.

The first PAM line is `auth [success=done default=ignore]`. It is [`PAM_LINE`](../crates/remote-approval-install/src/pam.rs). Exit 0 skips the rest of the stack. Exit 1 does not, by itself, stop later lines.

Byte 28 is `Verdict::Refused`. `approve-pam` writes an empty note at `/run/remote-approval/refused/<helper-pid>` and exits 1. The next line is `auth [success=die default=ignore]` running `approve-pam --was-refused`. That line exits 0 when the note is a regular file no older than 60 seconds, and `success=die` stops the stack. The target does not ask its own key. Detail: [`crates/approve-pam/src/refusal.rs`](../crates/approve-pam/src/refusal.rs) and [`crates/approve-pam/src/main.rs`](../crates/approve-pam/src/main.rs).

Byte 5 is `Verdict::StepAside`. No note is written. `--was-refused` exits 1, `default=ignore` applies, and later PAM lines can run.

`trust::verify` checks, in order: the signer is in the trusted list, the key type is `sk-ssh-ed25519@openssh.com`, the signature is valid over exactly the issued bytes, the user-presence flag is set (`USER_PRESENT` is `0x01`), and `now` is still before `expires_unix`. The 32-byte nonce is inside those issued bytes. A signature over an earlier challenge does not match. There is no nonce ledger. The spec dropped that ledger on 2026-11-23. Detail: [`crates/trust/src/lib.rs`](../crates/trust/src/lib.rs).

`at_the_card` calls `ask_key` after `SHOWN`, then waits. The sign is already at the key when the outcome splits. `SIGN_RESPONSE` is still only `(Reply::Stopped, Some(Ok(signature)))`. A card line `APPROVE` is not that path. If it arrives with no signature, `finish` returns byte 5.

`release` runs whenever that wait ends with no key answer. That includes `Reply::Cancel`, a lock, expiry, and a gone asker. The card is closed first. If the sign is still at the key after 400 ms (`CANCEL_GRACE`), `keyops` holds the device, throws the answer away, and the owner sees "Security key still waiting". If the key answers inside those 400 ms, the signature is thrown away and there is no notice. The next card on that device stays Busy until this sign is the one at the key. A release touch, or the key's own timeout, clears the hold. The service does not restart an agent to do this. That restart was the spec's dedicated-agent design.

A `CANCEL` with fewer than 1.5 seconds left is `Reply::Deadline` and byte 5, not byte 28. The same rewrite applies on the PIN wait. A gone asker returns byte 5 directly, after `release`, without calling `finish`. Lock and expiry go through `finish` as byte 5. None of those three records a refusal.

#### PIN before the touch

Picture: [`diagrams/sequence-pin.puml`](diagrams/sequence-pin.puml) and [`sequence-pin.svg`](diagrams/sequence-pin.svg). Click the picture to follow the flow. Every program in this picture runs on the seat machine. It runs only when the enrolled key has the verify-required flag (`USER_VERIFICATION` is `0x04`).

[![PIN check before the touch. Click the picture to return to one approval.](diagrams/sequence-pin.png)](diagrams/sequence-approval.png)

[SVG](diagrams/sequence-pin.svg)



The check uses `fido::Device::check_pin`. No touch is requested. A wrong PIN costs one try, the same as a wrong PIN at a sign. The PIN sits in a `PinBuf`: one page, locked when `mlock` works, wiped on drop, 4 to 63 bytes. It travels from `card-pin`'s buffer to the pin socket and then to the key. The card payload carries the socket path, not the PIN.

A wrong PIN drops the current `PinChannel`, which removes its socket, and `next_pin_ask` opens another while tries remain. The card says how many are left.

Key refusals show an error card and return byte 5. Those are `PinBlocked`, `PinNotSet`, `PinAuthBlocked`, and a repeat whose try count is unknown (`next_pin_ask` returns no text, and `key_failed` still sets the card to Error). `refuse_on_card` does the same when the first ask already knows the PIN is blocked, unset, or auth-blocked. Escape during the PIN wait is not that path. `take_pin` or `check_pin` ends, `ended_at_pin` closes the card, and `finish` runs with no error card. `Reply::Cancel` is byte 28, unless fewer than 1.5 seconds remain, in which case `owner_reply` rewrites it to `Deadline` and the reply is byte 5. A lock, an expiry, or a gone asker during the PIN wait is byte 5 with no error card. A gone asker returns that byte before `finish`.

`CouldNotCheck` stays off the picture. It means the key could not check the PIN without a touch. The service logs that and continues into the sign with the same PIN. The sign checks it. That is fail-open into the sign, not a skip of the PIN.

`keyops::retries` returns `Ok(None)` when a sign of ours is already at that device or the device is held. An error that `pin::refusal` does not map is also an unknown count. Since `6643be4`, `first_pin_ask` refuses an unknown count with no PIN card and logs "refused: the key did not say its tries left". `next_pin_ask` refuses a repeat the same way. The test is `an_unknown_pin_try_count_opens_no_pin_card` in `crates/seat-agent-proxy/tests/pin.rs`.

A PIN key hides itself from a no-PIN probe, so `seat.toml` must set `found_by` to a touch key on the same security key. The service finds the device through that touch credential, then signs with the PIN key. A missing `found_by`, or a `found_by` that itself needs a PIN, refuses the load. Detail: [`crates/seat-agent-proxy/src/keys.rs`](../crates/seat-agent-proxy/src/keys.rs).

#### Onward login and the seat's own ssh

Picture: [`diagrams/sequence-login.puml`](diagrams/sequence-login.puml) and [`sequence-login.svg`](diagrams/sequence-login.svg). Click the picture to follow the flow. An onward login is OpenSSH on the target machine. The seat's own `ssh` is OpenSSH on the seat machine.

[![Login on the forwarded socket and from the seat's own ssh. Click the picture to return to the seat key service.](diagrams/sequence-login.png)](diagrams/component-seat_agent_proxy.png)

[SVG](diagrams/sequence-login.svg)



On the forwarded socket the only accepted login method for a destination is `publickey-hostbound-v00@openssh.com`. `login_target` requires a non-forwarding last bind, forwarding binds before it, the same session id, and the same host key. A plain `publickey` login on that socket is refused ("SSH login without a host-bound key"). Only `ssh-ed25519` host keys verify. A bad bind marks the connection, and every later login on it is refused. An approval on that connection still runs. Its host row warns. Servers older than OpenSSH 8.9 cannot do this host-bound login. The key inside the userauth data must be the key asked to sign.

On `local.sock` the service lists only login keys. An approval challenge is refused. The seat's own `ssh` often sends plain `publickey`, which names no host. The destination is the host on the caller's command line, mapped through `[[host]]` aliases when the alias is listed. A name that is not an alias stays as typed. The card shows that reported host. `known_hosts` is not required for that reported name. A verified host-bound login, on either socket, matches a `logins` entry against any name that host key has in `known_hosts`.

The third branch shows no card. `sign` returns byte 5 before the turn and before `card::build`, and logs "a PIN key asked for by an unverified caller". A touch key asked by the same caller still gets a card. The subtitle says the caller is unverified.

Verified means all of the following, read from `/proc/<pid>` in [`crates/seat-agent-proxy/src/local.rs`](../crates/seat-agent-proxy/src/local.rs). The peer is this user. The executable is `/usr/bin/ssh`, the path `main` sets. The environment has no `LD_` variable. The command line has no `-I`, and no `-o` of `SecurityKeyProvider`, `PKCS11Provider`, `ProxyCommand`, `HostName`, `CanonicalizeHostname`, `Include` or `Match`. Each `-F` file is read and must be plain: an absolute path to a regular file, not a link, owned by this user in a folder this user owns, neither writable by anyone else, under folders that are not links, are owned by root or this user, and are not writable by others unless sticky like `/tmp`, printable ASCII only, at most 64 KiB, and holding only comments, `Host` lines, `Include` of `~/.ssh/config` or `/etc/ssh/ssh_config`, and one-word values of `ServerAliveInterval`, `ServerAliveCountMax`, `ConnectTimeout`, `ConnectionAttempts`, `TCPKeepAlive`, `BatchMode`, `Compression`, `LogLevel` or `NumberOfPasswordPrompts`. Herdr's remote connections pass such a file; before this, every one showed as an unverified caller. `-F none` passes. The process start time is unchanged after those reads. `HostName` and `CanonicalizeHostname` joined `OVERRIDES` in `0d778ce`; the command-line tests in `crates/seat-agent-proxy/tests/local.rs` cover both.

The same file records three accepted limits. Verified means only what `/proc/<pid>` shows. A same-user process can still use a `ProxyCommand`, `PKCS11Provider`, or `SecurityKeyProvider` in `~/.ssh/config` or a file it includes. A process can connect, then have the connecting process exec `ssh`, while a child it forked keeps the socket. The same user can ptrace a running `ssh`. The same applies to `HostName` or `CanonicalizeHostname` set in `~/.ssh/config`: only the command line is read.

#### Login relayed to a remote seat

Picture: [`diagrams/sequence-login.puml`](diagrams/sequence-login.puml) and [`sequence-login.svg`](diagrams/sequence-login.svg). It is the third branch of the login picture. The seat's own `ssh` and its key service are on the seat machine that relays. The remote seat is another seat machine that is connected to it.

[![Login relayed to a remote seat. Click the picture to return to the seat key service.](diagrams/sequence-login.png)](diagrams/component-seat_agent_proxy.png)

[SVG](diagrams/sequence-login.svg)



A seat that cannot sign one of its own logins passes it to a seat the owner can reach. Without this, every reconnect after a seat reinstall waited for a touch at the seat that was not in front of the owner. The plan is [`docs/plans/2026-12-02-relay-logins-to-a-remote-seat.md`](plans/2026-12-02-relay-logins-to-a-remote-seat.md).

The relay applies only to a request on `local.sock` that passed the allowed check, from a verified caller, and that is a host-bound login (`publickey-hostbound-v00@openssh.com`) whose binds this connection verified. A remote seat refuses a plain `publickey` login on its forwarded socket, so a plain one is not relayed, and the log says why. An unverified caller is not relayed either. Anything not relayed goes on as in the previous story.

Where it goes comes from the owner's `approval-seat` choices, read through `seat-locator` with a requester built from the caller's pid, as `approve-pam` builds one. Only a live choice counts here: the other sources `seat-locator` has are not used. The caller's start time under `/proc` must still match the one read when it connected. If the process cannot be read, or is another process now, the login fails with a logged reason and is not signed here instead.

1. A live choice decides: the caller's herdr pane, else the choice for everything. The login goes to that seat only, even when this seat could sign. If that seat is not connected, the reply is `FAILURE`, nothing is signed here, and the log says "<seat> chosen but not connected".
2. With no choice and an unlocked seat, the login takes the usual local path. This is the previous story, unchanged.
3. With no choice and a locked seat, the login goes to every connected seat at once. The lock check needs no key. If the seat is unlocked but the turn finds no plugged key holding the credential, the turn is released before any card is shown, and then the login goes to every connected seat. No key is touched outside the auth turn. If none is connected, the log says "no connected seat to relay to" and the request fails with its usual reason.

A connected seat is a name in `/etc/remote-approval/seats` with a live forwarded socket, resolved by `socket-resolver`. For each seat the service opens that socket and sends the binds its own `ssh` sent on this connection, in order and as received, then the sign request unchanged. The remote `ssh` has already added its own bind. The remote seat then checks the login as an onward login, shows its card with the hops, and waits for a touch. The first answer decides:

- `SIGN_RESPONSE` from any seat is returned whole, and the other connections are shut, which closes their cards.
- `REFUSED_BY_OWNER` (byte 28) from any seat is returned as byte 28, and the other connections are shut.
- No answer by the card's deadline plus 5 seconds is `FAILURE`. So is the local `ssh` going away, which also shuts every connection. A seat that refuses a bind or answers anything else drops out and the others keep going.

This seat shows no card for a relayed login and holds no auth turn while it is relayed. It does hold one of the local socket's places (`local_total`, 8 by default) until the relay ends, so relays are bounded like local signs. With none free the log says "refused: too many requests" and the reply is `FAILURE`. It logs "relayed to <seat>" and the outcome. A choice's idle clock restarts when an approval uses it, and `approve-pam` writes that note as root. The key service runs as the user and cannot, so a relayed login does not restart it. The choice still lasts its 8 hours, or what `--for` set.

The relay gives a process on this host no reach it lacks. Any process of the same user can already open the forwarded socket and ask the remote seat to sign. The relay is narrower: it needs a verified caller, a host-bound login and this seat's own allowed check, and the remote seat applies its own checks and shows its own card. The touch at the remote seat is still the approval. The card there names the hops. The caller's command line is not sent.

Tests: `crates/seat-agent-proxy/tests/local.rs` runs the relay against fake seats, and `crates/seat-agent-proxy/tests/relay_seats.rs` covers the choice order.

## Integration, machines, workflows and end-to-end sequences

These pictures were added on 2026-12-01. The [picture index](diagrams/README.md) lists them with a sentence each.

- [Repositories](diagrams/landscape-repos.svg): what remote-approval needs from omarchy-auth-prompts (`auth-turn`, `pkexec-queued`), auth-cards (the card plugin and protocol), Herdr (`HERDR_PANE_ID`, `HERDR_SOCKET_PATH`) and machine-configuration (`knowledge-owner-ssh` on `local.sock`).
- [Machines](diagrams/deployment-machines.svg): seat and target roles on omarchy-main, Legion, Asus and basement, as the shared facts recorded them.
- [approve-pam outcomes](diagrams/activity-approve-pam.svg) and [seat key service checks](diagrams/activity-sign-request.svg): the two decision flows.
- [Local pkexec](diagrams/sequence-local-pkexec.svg), [remote approval end to end](diagrams/sequence-remote-approval-e2e.svg), [SSH login](diagrams/sequence-ssh-login-touch.svg), and [install and upgrade](diagrams/sequence-install-upgrade.svg).

[![remote-approval and the repositories it depends on](diagrams/landscape-repos.png)](diagrams/landscape-repos.svg)

[![Remote approval end to end](diagrams/sequence-remote-approval-e2e.png)](diagrams/sequence-remote-approval-e2e.svg)

## Where the 2026-11-22 spec has drifted

The spec remains the original detail design. These parts of it are not what master does.

| Spec | Code on master |
|---|---|
| Non-goal: no PIN. Touch only. | PIN keys exist. Flag `0x04`. Pin socket, `card-pin`, a check with no touch, then the sign. |
| `seat-agent-proxy` sits in front of a dedicated `ssh-agent`. One sign reaches that agent. A stuck sign restarts it after `held_secs` (35 s). | No signer process. `Libfido2` in this service signs. `keyops` holds a device that ignores cancel. Nothing restarts an agent. `SSH_ASKPASS` is unset on the service unit. |
| One proxy socket, forwarded. The seat's own SSH logins stay on `yk-ssh` and askpass. | Two sockets. `seat.sock` is forwarded. `local.sock` serves the seat's own `ssh`. Install disables `remote-approval-signer.service` last. |
| Module table, "as built 2026-11-23", lists the proxy's dedicated agent (`signer`) and does not list `fido`, `machine-config`, or `card-pin`. | Those three crates are on master. `trust` gained no new job. `approve-pam` is the only production caller of `verify`. `seat` links `trust` and does not call `verify`. The proxy links `trust` only behind `testkit`. |
| "Checking the signature" still mentions a nonce that has not been used. The narrative above that says the ledger was removed on 2026-11-23. | No ledger. The nonce is 32 bytes inside the issued challenge. `verify` compares the signature to those bytes. |
| Seat install enrolls keys without `verify-required`, because the agent would refuse. | `verify-required` is supported. A PIN key must name `found_by`. |

The spec's PAM lines, byte 28 for Escape, byte 5 for a lock or a timeout, the 25-second budget, the challenge prefix, and the seat-choice order that is actually implemented still match the code. One code detail is narrower than the spec's Escape sentence: a `CANCEL` with fewer than 1.5 seconds left is byte 5, on the approval wait and on the PIN wait. The spec already treats an expired card as nobody answering.

Rollback of the signer cut is already documented in [`../README.md`](../README.md). The seat goes back by uninstalling this build, then installing commit `7abb6b8`, which still has the stock agent. `seat.toml` stays.

## Interfaces

Agent replies the seat returns, from [`crates/agent-wire/src/lib.rs`](../crates/agent-wire/src/lib.rs):

```rust
pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const SIGN_RESPONSE: u8 = 14;
pub const REFUSED_BY_OWNER: u8 = 28;
```

`seat::ask` maps those three sign outcomes to `Signed`, `CannotAnswer`, and `Refused`. A listing is `REQUEST_IDENTITIES` (11) and `IDENTITIES_ANSWER` (12). A bind is extension 27, name `session-bind@openssh.com`. Messages are a `u32` length, a type byte, and a payload, capped at 64 KiB.

PAM lines, verbatim from `remote-approval-install`:

```text
auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam
auth [success=die default=ignore] pam_exec.so quiet quiet_log /usr/local/lib/remote-approval/approve-pam --was-refused
```

Challenge prefix, the only version:

```rust
pub const PREFIX: &[u8] = b"\xFFremote-approval/1\0";
pub const CHALLENGE_SECS: u64 = 25;
```

Fields, in order: host key fingerprint, user, uid, request hash (32 bytes), action id, program, argv, reported chain, nonce (32 bytes), `expires_unix`. Strings are SSH strings. Decode rejects a missing prefix, a short buffer, a field over 4096 bytes, a list over 256 entries, bad UTF-8, and trailing bytes. Encode refuses a field decode would reject.

Card replies on the FIFO, protocol v1: `SHOWN`, `APPROVE`, `CANCEL`, `EXPIRED`, `CLOSED`. The schema lives in the `auth-cards` repo. `card-client` is the speaker. Detail: [`crates/card-client/src/lib.rs`](../crates/card-client/src/lib.rs). `APPROVE` does not produce `SIGN_RESPONSE`.

Pin socket, one line per message. The helper writes `FETCH` and reads one JSON line, or writes `PIN` and then the PIN line and reads `OK`. A connection is served only when the peer is a same-user process named `card-pin` whose parent is the desktop shell that served the first connection on that channel. The helper is known by its name in `/proc/<pid>/stat`, not by its exe path, because it is non-dumpable before it connects. Detail: [`crates/seat-agent-proxy/src/pin.rs`](../crates/seat-agent-proxy/src/pin.rs).

## Data the system stores

No database. Files and sockets only.

**Challenge.** Not stored as a row. `approve-pam` holds the issued bytes for the run. The request record that was hashed is removed after a successful verify when `consume` can unlink it. A record that cannot be removed expires with the 25-second window. The spool keeps at most 256 records.

**Request record.** JSON at `/run/remote-approval/requests/<uid>-<subject_pid>-<subject_start>.json`. Fields: `action_id`, `subject_pid`, `subject_start`, `uid`, `program`, `command_line`, `written_unix`. Written by rename so a reader never sees half a file. Two live records for the user, or a live record of another user, are ambiguous and `approve-pam` steps aside, logging `ambiguous request: N live records: uid=U pid=P age=Ns comm=C; …` (at most four listed, then `+K more`; `comm` is cut to 16 printable ASCII characters). Detail: [`crates/requester/src/record.rs`](../crates/requester/src/record.rs).

**Trust list and seats.** Generated from `/etc/remote-approval/target.toml` into `/etc/remote-approval/trusted` and `/etc/remote-approval/seats`. Root owns them. Example: [`examples/target.toml`](../examples/target.toml).

**Seat config.** `~/.config/remote-approval/seat.toml`. `[[security_key]]` names a physical key once (`name` is 1 to 32 letters, digits, `-` or `_`). `[[key]]` is a handle file, purposes `approval` and `login`, optional `on`, optional `found_by`, and `logins` as `user@host` when the key may log in. `[[host]]` is an alias, the `known_hosts` name, and whether to forward `seat.sock`. Example: [`examples/seat.toml`](../examples/seat.toml). The old generated key list `~/.config/remote-approval/keys` is removed on install. The service reads `seat.toml` itself.

**Choices.** Under `$XDG_RUNTIME_DIR/remote-approval/choices/`, the file `all` holds the global choice. Each pane choice uses `pane-@<socket-hash>-<pane-id>`, where the hash is the lowercase SHA-256 digest of the Herdr server socket path. Each file records `seat`, `set`, and `idle`. After upgrading, set any explicit pane choice again. Older pane files lack the session identity. `approve-pam` reads them only when they are regular files the user owns. It cannot write there from the polkit sandbox, so a used choice leaves a note in root-owned `/run/remote-approval/used`, which restarts the idle clock.

**Refusal note.** `/run/remote-approval/refused/<helper-pid>`, empty, for at most 60 seconds. The helper drop-in allows that directory and `/run/remote-approval/used` to be written. [`crates/remote-approval-install/assets/helper-dropin.conf`](../crates/remote-approval-install/assets/helper-dropin.conf) sets `ProtectHome=read-only` so the helper can read `~/.ssh/agent/`.

**Runtime on the seat.** Under `$XDG_RUNTIME_DIR/remote-approval/`: `seat.sock`, `local.sock`, `cards/` reply FIFOs, and `pin/` sockets. Directory mode `0700`. Sockets mode `0600`.

There is no migration of stored approvals. An install rewrites generated files from the config. Uninstall removes generated files and leaves both config files.

## Alternatives considered

These were decided before or during the build. They are not reopen proposals.

**Stock `pam_rssh` with agent forwarding.** Least code. Rejected in the spec. The card could not show the program. Stock modules sign bytes the seat cannot explain. `pam_rssh` once accepted an sk signature with no user-presence flag. `trust` rejects that case.

**A separate approval service.** The shape of the old broker. Rejected in the spec. It brings back protocol versions, lifecycle, and upgrade work. The chosen shape is a helper on each side over the agent socket the owner already forwards.

**A dedicated `ssh-agent` as the signer.** This is what the spec specified, and what master did through commit `7abb6b8`. The agent held the touch-key handles, with no `-c` and no `verify-required`. The proxy forwarded one sign at a time and restarted the agent when a sign stuck. Replaced on `feat/seat-key-service`. The service now speaks CTAP through `libfido2`, so it can check a PIN without a touch, find a PIN key through `found_by`, cancel one device without dropping every other request, and serve `local.sock` without a second agent. The cost is that this process holds PIN bytes and is the only crate allowed `unsafe`. `harden_process` makes it undumpable and sets no core file. `card-pin` does the same before it reads a PIN. The dedicated agent remains the rollback at `7abb6b8`, not a second signer kept running.

## Key decisions

Decisions already in the spec or the code, with why.

**One challenge, prefix `0xFF`.** The first byte cannot start an SSH userauth length or an `SSHSIG` blob. One version means both sides change together. `approval-msg` is the only encoder and decoder.

**The touch is the approval.** `SIGN_RESPONSE` is returned only for `(Reply::Stopped, Some(Ok(signature)))`. A card reply of `APPROVE` is byte 5. The owner approves by touching the key, which sets the user-presence flag. `trust` rejects a signature without that flag, so a key enrolled `no-touch-required` cannot approve even if it is listed.

**Escape is a hard no. A lock or a timeout is not.** Byte 28 records a refusal and the following PAM line stops the stack, so the target does not ask its own key. Byte 5 writes nothing, and later lines can run. A cancel in the last 1.5 seconds is treated as the card's deadline. The owner asked for the hard no on 2026-11-23. Before that, Escape fell through and the target's own key waited.

**The nonce is single-use because it is inside the signed bytes.** Each run reads 32 bytes from `/dev/urandom`. `verify` requires a signature over this run's issued bytes. An earlier signature does not verify. A ledger was removed because it could not succeed where this check fails.

**The seat signs through `libfido2`, not a dedicated `ssh-agent`.** The spec's signer could not check a PIN without a touch, and a restart threw away the only signal that a cancelled touch had finished. In-process signing keeps one sign per device, cancels that sign, and notices when the key lets go. `fido` is the only `unsafe` crate. Every libfido2 object is owned by a Rust value that frees it on drop.

**PIN support exists even though the 2026-11-22 spec said no PIN.** Current keys include verify-required credentials. The code checks the PIN with no touch, on a socket the card's helper alone can use, and only then shows the touch. A wrong PIN opens a new socket while tries remain. The check does not replace the touch. `trust` still requires user presence on an approval.

**Two sockets.** `seat.sock` is what SSH forwards. Anything that can open it may ask, so approvals and host-bound logins are the only signs, and the pending cap is 1. `local.sock` is the seat's own `ssh`. It lists login keys only, refuses approvals, and queues up to 8. A PIN key on `local.sock` requires a verified caller. Splitting the sockets keeps the seat's own logins off the forwarded flood cap, and keeps forwarded callers from presenting a plain `publickey` login with a typed destination.

**One crate, one job.** A rule lives in one library and is tested there. `trust` is the only signature judge. `approval-msg` is the only challenge codec. `layout` is the only copy of shared paths. `machine-config` is the only config parser. Binaries wire those libraries to the host. The gate is `just check <crate>` before a commit and `just check-all` before a merge.

**B's own seat does not join the race while the frozen local path is still installed.** If the owner may be at the target, `approve-pam` steps aside and the local prompt runs. An explicit seat choice overrides that. The two machines do not treat an unknown Hyprland reading the same way. On the target, `seat-locator` steps aside unless the state is `Lock::Locked`, so unknown counts as unlocked. On the seat, `HyprlandLock::locked` is `hyprland(...) != Lock::Unlocked`, so unknown counts as locked: no card and byte 5. See [`crates/seat-agent-proxy/src/lock.rs`](../crates/seat-agent-proxy/src/lock.rs). The spec records why the target stays out of the race: the frozen companion takes the auth-turn queue, and the target would show two cards.

**Forwarded logins are destination-constrained. Local plain logins are reported.** A hop can see agent traffic, so an onward login must be tied to a verified host key. The seat's own `ssh` does not send a host-bound request for a local login, so the service reads the destination from that process's command line and shows it as reported. The unverified-caller rule is what stops a different local program from using a PIN key on that path.

## Security and privacy

The threat model from the spec still holds, with the signer and PIN changes folded in.

**What an approval proves.** The target built the challenge from a root-written polkit record. The signed bytes include that record's hash, the action, the resolved program, and the arguments. A user `PATH` cannot make the card say `apt` while root runs another file. The reported parent chain is marked reported, because a user can rewrite a command line. The signature must be from a listed `sk-ssh-ed25519` key, over those exact bytes, with the touch flag, before expiry.

**What a caller on the forwarded socket can do.** Anything on the target that can open the forwarded socket can ask the seat to sign. The seat refuses anything that is not an unexpired approval challenge or a host-bound login tied to verified binds. It will not sign `SSHSIG` or a git signature. A flood hits `total` 1 and `connections` 16. A new connection has 30 seconds to send a first message, then the idle wait is 3600 seconds. A fake agent can send byte 28 and deny a request. It cannot turn that byte into an approval. `approve-pam` approves only on a signature `trust` accepts.

**PIN.** The PIN is not an approval. It is checked with no touch so a wrong PIN never reaches the touch prompt. The bytes are wiped. The service and `card-pin` are non-dumpable, with no core file, so a same-user process cannot read them through ptrace or `/proc/<pid>/mem`. The pin socket accepts only `card-pin` parented by the desktop shell (`/usr/bin/quickshell` in `layout`). The log records why a peer was refused and never what was sent. An unverified caller on `local.sock` cannot start this path for a PIN key.

**Local caller overrides.** Since `0d778ce`, `HostName` and `CanonicalizeHostname` on the command line make a local caller unverified, so it cannot use a PIN key. The check is only as wide as `OVERRIDES` in `local.rs`, and it reads only the command line. The three accepted limits stay: a `ProxyCommand`, `PKCS11Provider`, or `SecurityKeyProvider` in `~/.ssh/config` or a file it includes; the connecting process execing `ssh` while a child it forked keeps the socket; and ptrace of a running `ssh` by the same user.

**First PIN with an unknown try count.** Since `6643be4`, the first ask refuses an unknown count with no PIN card, the same as a repeat.

**Seat lock.** Both the target and the seat read Hyprland through `host_lock::hyprland`, not logind's `LockedHint`, because Omarchy's locker does not set it. They do not treat `Lock::Unknown` the same way. On the target, `seat-locator` steps aside unless the state is `Lock::Locked`, so unknown counts as unlocked and the local prompt runs. On the seat, `HyprlandLock::locked` is `hyprland(...) != Lock::Unlocked`. The comment in [`crates/seat-agent-proxy/src/lock.rs`](../crates/seat-agent-proxy/src/lock.rs) says an unknown state counts as locked, which is the safe side. The seat then refuses before the card and again before the probe: no card and byte 5. A known locked seat does the same. Detail for the Hyprland read: [`crates/host-lock/src/lib.rs`](../crates/host-lock/src/lib.rs).

**Helper sandbox.** The polkit helper runs with `ProtectHome=read-only` so it can read the forwarded socket and not write the home directory. It may write only the refusal directory and the used-choice directory. `approve-pam` writes nothing to stdout or stderr. The frozen local card treats any PAM message as the key cue.

The two medium gaps this page listed on 2026-11-25 are closed. Gaps found on 2026-12-01 are in [open-items.md](open-items.md).

## Observability

Every `approve-pam` step writes one journal line: the request, the seats and why, each seat's socket or miss, the race, and the result (`verified by`, `refused by the seat`, or `step aside: …`). The proxy logs each refusal in the same style (`refused: …`, `PIN accepted`, `signed`). Lines go to syslog through [`crates/journal/src/lib.rs`](../crates/journal/src/lib.rs), facility `authpriv` on the authentication path and `user` for the seat's own programs, priority info. A failed send is dropped. Logging does not change an outcome. A debug build can be pointed at `REMOTE_APPROVAL_TEST_LOG`. A release build never reads that variable.

`remote-approval-install doctor` reports each installed piece as ok or FAIL and names a generated file that no longer matches its config. On a seat it also warns when a `logins` host is not a name in `~/.ssh/known_hosts`. A hashed `known_hosts` entry cannot be read, so a host named only that way is warned of too. There is no metrics endpoint and no alert on a refused approval. The spec says reading the journal is not a built feature. That is still true.

`fido-probe` prints, per key, whether a plugged device holds it. No touch and no PIN. A `found_by` key is reported through the touch key it names.

## Rollout

The system is already merged to master and pushed. Rollout is the installer, not a feature flag.

`remote-approval-install install --role seat` writes the user units, the `ssh` config block, and the `auth-cards` plugin link. It stops a running key service, starts `remote-approval-seat.socket` and `remote-approval-local.socket`, and only then disables `remote-approval-signer.service`. A failed step stops the install and leaves the older agent in place. `install --role target` copies the binaries under `/usr/local/lib/remote-approval/`, writes the trust list, the seats file, the polkit rule, and the helper drop-in, and inserts the two PAM lines first among `auth` lines. The root step runs through `pkexec-queued`. Its dialog is named `APPROVE-install-target`. A backup of `polkit-1` and its sha256 are kept.

There is no second signer beside the key service. Rollback of a seat to the dedicated-agent build is the procedure in the README: uninstall this build, check out `7abb6b8`, and install that build with the old flags. `seat.toml` is kept. Target rollback is `uninstall --role target`, which removes the PAM lines and the generated files and leaves `target.toml`.

`0a37e53` added an observe-only size baseline. `b3db416` moved it to Agent Practice Sprawl: `agent-practice-sprawl.toml`, `.agent-practice-sprawl/baseline.json`, the `just agent-practice-sprawl` recipe, and a pre-commit hook that runs it. On 2026-12-01 every module got a plain-word charter, and `seat-agent-proxy` was split into six charters by file (service, conn, context, card, key, testkit). Observe mode does not change runtime behavior.

## Open questions

None remain. The two holes in the local PIN path are remaining work, not undecided design. The spec's herdr-client source stays blocked on herdr, which the spec already records.

## References

- Original detail design: [`/mnt/work/projects/omarchy-auth-prompts/docs/specs/2026-11-22-remote-approval-design.md`](/mnt/work/projects/omarchy-auth-prompts/docs/specs/2026-11-22-remote-approval-design.md)
- Picture index: [`diagrams/README.md`](diagrams/README.md)
- Context: [`context.puml`](diagrams/context.puml), [`context.svg`](diagrams/context.svg)
- Containers: [`container.puml`](diagrams/container.puml), [`container.svg`](diagrams/container.svg)
- Seat key service: [`component-seat_agent_proxy.puml`](diagrams/component-seat_agent_proxy.puml), [`component-seat_agent_proxy.svg`](diagrams/component-seat_agent_proxy.svg)
- Approval: [`sequence-approval.puml`](diagrams/sequence-approval.puml), [`sequence-approval.svg`](diagrams/sequence-approval.svg)
- PIN: [`sequence-pin.puml`](diagrams/sequence-pin.puml), [`sequence-pin.svg`](diagrams/sequence-pin.svg)
- Login: [`sequence-login.puml`](diagrams/sequence-login.puml), [`sequence-login.svg`](diagrams/sequence-login.svg)
- Workspace rules: [`../CLAUDE.md`](../CLAUDE.md)
- Operator README, including seat rollback to `7abb6b8`: [`../README.md`](../README.md)
- Current detail is the module docs cited inline. Start with [`crates/seat-agent-proxy/src/lib.rs`](../crates/seat-agent-proxy/src/lib.rs), [`crates/approve-pam/src/lib.rs`](../crates/approve-pam/src/lib.rs), [`crates/approval-msg/src/lib.rs`](../crates/approval-msg/src/lib.rs), and [`crates/trust/src/lib.rs`](../crates/trust/src/lib.rs).

## PR plan

The implementation is already merged to master and pushed. The code this page describes is `903a4a0`. Nothing below is a from-scratch build. Slice 1 in the spec was a throwaway spike and is not in this repo. Slice 8, herdr clients as a seat source, was never merged. The dedicated-agent rollback target stays `7abb6b8`.

Landed slices, in the order master received them. Crate lists follow the commit subjects in each span. A crate is named only when a subject names it, or when the span is what put that crate on the tree.

1. **Slice 2, challenge and signature checks.** Merged on the initial line, tip `06b5740` (`test(trust): verify a real hardware sk signature`). Crates: `approval-msg`, `trust`.
2. **Slice 3, approve `pkexec` through a named seat.** Tip `f8e5e1a` (`fix: harden root reads and record matching after slice 3 review`). Commit subjects name `requester`, `socket-resolver`, `seat`, `approve-pam`, and `session-agent`. The same span puts `approval-record` and `polkit-agent` on the tree. The rule spawns `approval-record`. `session-agent` is a `polkit-agent` that does not decide.
3. **Slice 4, card, touch, and install.** From `de58c8b` (`feat: card-client and classify`) through `f5511e3` (`fix: second review findings for the seat proxy`), still before the slices-5-6 merge. Crates: `card-client`, `classify`, `seat-agent-proxy`, `remote-approval-install`, and `agent-wire`. `66f150b` (`feat(seat-agent-proxy): card and touch for approval challenges`) is what put `agent-wire` on the tree. The refusal work in this span also touches `approve-pam` (`d09eb18`, a seat's refusal ends the request on the target; `2288f51`, only Escape does that).
4. **Slices 5 and 6, seat choice and SSH session detection.** Fast-forward merge `79f49b1`. Crates: `seat-choice`, `approval-seat`, `seat-locator`, `socket-resolver`, `approve-pam`.
5. **Seat skills.** Fast-forward merge `1c39331`. Crates: `approval-seat`, `remote-approval-install`.
6. **Slice 9, desktop requests by lock state.** Fast-forward merge `2669878`. Crates: `host-lock`, `seat-locator`, `approve-pam`.
7. **Modularize.** Fast-forward merge `8f65e6c`. Crates the subjects name: `layout`, `seat-choice`, `requester`, `seat-agent-proxy`, `card-client`, `classify`, `journal`, `remote-approval-install`. The subject of `26d78f1` (`refactor: one journal writer and one SSH string reader`) does not name `agent-wire`. That commit edits the existing `agent-wire` crate while adding `journal` and updating the crates that moved their logging: `approve-pam`, `classify`, `polkit-agent`, `seat-agent-proxy`, `session-agent`, and `trust`. `journal` stays in this list because this span adds it. Review fixes in that span also touch the locating and approving crates (`seat-locator`, `approve-pam`).
8. **Slices 7 and 10, the race and onward logins.** Fast-forward merge `048389e`. Crates: `seat-locator`, `race`, `approve-pam`, `seat-agent-proxy`, `classify`, `remote-approval-install`.
9. **Still-waiting notice closes when the key lets go.** Fast-forward merge `7abb6b8`. Crate: `seat-agent-proxy`. This commit is the dedicated-agent rollback target.
10. **Seat key service.** Fast-forward merge of `feat/seat-key-service` to `3e7bc8d`. This is the move from a dedicated `ssh-agent` to `libfido2`, the PIN path, and `local.sock`. Commit subjects name `machine-config`, `remote-approval-install`, `fido`, `seat-agent-proxy`, `card-pin`, and `card-client`. Two subjects say `auth-cards`. That UI is the other repo. This repo's side of those commits is the card protocol in `card-client` and the helper in `card-pin`.
11. **Sprawl baseline.** `0a37e53` (`chore: add sprawl limits and baseline`). No crate. Files: `sprawl.toml`, `.sprawl/baseline.json`, the `just sprawl` recipe in the justfile, and `.pre-commit-config.yaml`, whose hook runs `just sprawl`. Observe mode does not change runtime behavior.
12. **Picture index and architecture page.** `2bc21b4` (`docs: embed the request-path pictures in the architecture notes`) embeds the pictures. `903a4a0` (`docs: drop the unused picture image maps`) deletes the `.cmapx` files PlantUML wrote beside the PNGs. Do not add those `.cmapx` files back.

Both remaining-work items below are now built. Each heading says where. Current open work is in [open-items.md](open-items.md).
### Treat HostName and canonicalization as overrides (done in `0d778ce`)

- **Files:** [`crates/seat-agent-proxy/src/local.rs`](../crates/seat-agent-proxy/src/local.rs) (`OVERRIDES` and the command-line tests), [`crates/seat-agent-proxy/tests/local.rs`](../crates/seat-agent-proxy/tests/local.rs).
- **Dependencies:** none.
- **Description:** `SecurityKeyProvider`, `PKCS11Provider`, and `ProxyCommand` already make a local caller unverified. `HostName` and canonicalization are not in `OVERRIDES`, so a caller that sets them stays verified and may use a PIN key. Add them to that list so the caller becomes unverified. An unverified caller of a PIN key already returns `FAILURE` and shows no card. Do not treat this as a new login design. The three accepted limits in `local.rs` stay: those three options in `~/.ssh/config` or a file it includes, the connecting process execing `ssh` while a forked child keeps the socket, and ptrace by the same user.

### Refuse the first PIN prompt when the try count is unknown (done in `6643be4`)

- **Files:** [`crates/seat-agent-proxy/src/conn/pin_flow.rs`](../crates/seat-agent-proxy/src/conn/pin_flow.rs) (`first_pin_ask`), [`crates/seat-agent-proxy/tests/pin.rs`](../crates/seat-agent-proxy/tests/pin.rs).
- **Dependencies:** none.
- **Description:** `next_pin_ask` already refuses a repeat when the key does not say how many tries are left. `first_pin_ask` still opens a PIN card when `retries` returns `Ok(None)` or an error `pin::refusal` does not map. Refuse that first ask the same way, with no PIN card. A known count of zero stays the blocked-PIN error. A known count above zero stays the current prompt.
