---
kind: plan
status: active
owner: ntw
created: 2026-12-02
last_verified: 2026-12-02
---

# Relay a seat's own logins to a remote seat

When a seat cannot sign one of its own SSH logins, it passes the login to another seat that is
connected to it, and the owner touches the key there. On 2 December the owner was at Legion and
asked to approve main's outgoing logins from the laptop. Main's seat could only use the key
plugged into main, so every reconnect after a seat reinstall waited for a touch at main.

> The owner asked for this on 2026-12-02: "remote approval should do this for logins." The
> design below is reviewed with the owner before the branch is merged or installed.

## What exists already

- **The path.** A seat that logs in to another machine forwards its `seat.sock` there. Legion's
  herdr connection to main does: main's `sshd-session` 237846 had
  `SSH_AUTH_SOCK=~/.ssh/agent/s.….sshd.237846.…` on 2 December. Anything running as `ntw` on
  main can already ask Legion's seat to sign through that socket.
- **Finding the socket.** `socket-resolver` turns a seat name from `/etc/remote-approval/seats`
  into a checked, connected forwarded socket. `approve-pam` uses it for approvals.
- **Racing seats.** `race` asks several seats at once and takes the first answer; Escape at any
  seat is a refusal.
- **The remote check.** A login that reaches a seat through its forwarded socket is an onward
  login. That seat checks it as it does today: host-bound only, binds verified, the key listed
  for that user and destination in its own `seat.toml`, a card that names the hops
  (`main → omarchy-basement`), and a touch.
- **The keys.** Main's `seat.toml` already lists every key, including Legion's `ntw-nano-c`
  login keys. Main's ssh offers them, and main's allowed check passes them. Today main's probe
  finds no such key plugged in and the sign fails.

## The design

### When main relays, and to which seat

The owner says where they are with the existing `approval-seat` command, on main, as for
approvals: `approval-seat legion` for everything, or for one herdr pane. Main's seat reads those
choices through `seat-locator`, with a requester built from the local caller, the same way
`approve-pam` does.

1. **A live choice decides.** If the caller's herdr pane has a choice, or there is a choice for
   everything, main relays to that seat, even when main could sign itself. If the chosen seat is
   not connected, the request fails and the log says "legion chosen but not connected"; it does
   not fall back to main's key, because the owner said they are elsewhere.
2. **No choice: main signs when it can.** An unlocked main with the requested key plugged in
   signs as today.
3. **No choice and main cannot sign** (main is locked, or no plugged key holds the credential):
   main relays to every connected seat at once.

A relay also requires all of these, or the request is handled as today:

- The caller is verified, as `local.rs` defines it.
- The request is a host-bound login (`publickey-hostbound-v00@openssh.com`) whose binds this
  connection verified. A remote seat refuses a plain `publickey` login on its forwarded socket,
  so a plain one is not relayed; the log says why.
- Main's own allowed check passes for that key, user and destination.

A connected seat is one named in `/etc/remote-approval/seats` with a live forwarded socket on
main, found through `socket-resolver` exactly as `approve-pam` finds it. With none, the request
fails as today and the log says "no connected seat to relay to".

A choice's clock restarts when an approval uses it. `approve-pam` writes that note as root; the
seat service runs as the user and cannot, so a relayed login does not restart the clock. The
choice still lasts its 8 hours, or what `--for` set.

### How it goes

For each seat, main opens the forwarded socket. The remote ssh client adds its own
`session-bind` (main, forwarding) when the channel opens. Main sends the binds its own ssh sent
on this `local.sock` connection, in order, as received, then the sign request unchanged. Several
seats are asked at once, and the first answer decides:

- `SIGN_RESPONSE` from any seat: main returns it to its ssh and shuts the other connections,
  which closes their cards.
- `REFUSED_BY_OWNER` (byte 28) from any seat: main returns byte 28.
- No seat answers before main's card deadline plus 5 s: main returns `FAILURE`.

Main shows no card of its own for a relayed request. It logs `relayed to legion` and the outcome.

### What the remote card says

The card on Legion is today's onward-login card: "Log in to omarchy-basement as ntw", with hops
`main → omarchy-basement`. The owner sees that the login comes from main. Main's caller command
line is not sent; a later step can add it as reported text through an agent extension.

## Security

The relay gives a process on main no reach it lacks today. Any `ntw` process on main can already
open the forwarded socket in `~/.ssh/agent/` and ask Legion to sign. The relay is narrower than
that: it requires a verified caller, a host-bound login, and main's own allowed check, and the
remote seat then applies its own checks and shows its own card. The touch on Legion is still the
approval.

## Complexity budget

| Item | Budget | Planned | Over by | Reason |
|---|---|---|---|---|
| New modules or packages | 0 | 1 | 1 | One relay file in the seat service, its own charter module |
| New external services or daemons | 0 | 0 | 0 | |
| New protocols or wire formats | 0 | 0 | 0 | |
| New abstraction layers or wrappers around a framework | 0 | 0 | 0 | |
| New lines, estimated | 300 | 300 | 0 | |

The new module is `crates/seat-agent-proxy/src/relay.rs`, charter `seat-agent-proxy-relay`, which
may import `agent-wire-src`, `requester-src`, `seat-choice-src`, `seat-locator-src`,
`socket-resolver-src` and `seat-agent-proxy-context`. The charter
`seat-agent-proxy-conn` gains `seat-agent-proxy-relay` in `may_import`. Both changes need the
owner's agreement.

Owner approved over-budget items: 2026-12-02: "approved"

## Library search

not needed: the change reuses the workspace's socket-resolver, race pattern and agent-wire code

## Steps

1. `relay.rs`: locate the seat through `seat-locator`, resolve the connected seats, open each, replay the binds and the sign request,
   take the first answer. Tests with the existing testkit sockets: one seat signs; one refuses;
   none connected; one slow and one fast; a plain `publickey` login is not relayed; a choice for
   everything relays even when main could sign; a chosen seat that is not connected fails with no
   local sign; a pane choice wins over the choice for everything.
2. `conn`: keep each `local.sock` connection's raw bind messages; call the relay as the rules above
   say. Tests: locked main relays; unplugged key relays; unlocked with the key plugged and no
   choice signs locally; unverified caller is not relayed.
3. Docs: `docs/architecture.md` (a fourth runtime story), `docs/diagrams/sequence-login.puml`.
4. Owner review, then install on main and Legion. Live check: with main locked and Legion's
   herdr connected to main, `ssh omarchy-basement true` on main shows the card on Legion, a touch
   there logs in, and Escape there refuses. Then unlocked, with `approval-seat legion` on main:
   the same login goes to Legion, not main's key.
