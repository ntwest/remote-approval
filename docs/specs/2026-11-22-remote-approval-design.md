---
kind: spec
status: approved
last_verified: 2026-11-22
---

# Approve a pkexec on another machine by touching the key at your seat

You sit at a seat: a machine with your YubiKey plugged in. Something on machine B runs `pkexec`.
B may be reached over SSH through several hops, or you may be attached to a herdr pane on B. A card
appears at your seat saying which program on B is asking and what it wants to run. You touch the key
and B runs the command. The key is the credential: if the seat has the key, you touch it, and B
trusts that key, the request goes through.

This replaces the remote-approval part of the current system with a small Rust project built on
stock OpenSSH agent forwarding. The current system stays installed and frozen while this is built.

The owner approved the design on 2026-11-22. Three reviews followed the same day (security,
feasibility on omarchy-main, and modularity); their findings are folded in below.

## Why

The current repo grew to 392k lines. About 300k of it is a remote-root broker with three protocol
versions, an unused upgrader and per-host hand-written rollouts. A small change took Codex hours,
mostly because of that scope and the review and proof process around it. The owner wants the same
result from a design small enough to change in minutes.

## Goals

- Approve `pkexec` on B with one touch at the seat, through any number of SSH hops.
- The card shows which program on B asked and what will run as root, from polkit's own record of
  the request, plus the program's parent chain as a hint.
- Nothing on B without root, and nothing on a hop, can make a valid approval for a command other
  than the one shown.
- You can say which seat gets the card, from a shell, a slash command in Codex, Grok or Claude, or
  Collie. Without a choice, B finds the seat itself.
- Onward SSH logins from B can use the seat's key, each with its own card and touch. The owner
  accepted this on 2026-11-22: every signature still needs a touch on the physical key.
- Every part is its own module with one job, tested on its own.
- One shared card module, `auth-cards`, for the look and feel.
- Room for a phone seat later (see "Phone seat, deferred").

## Non-goals

- No PIN. Touch only, as all current credentials are.
- No `sudo`. The owner decided on 2026-11-22 to leave `sudo` untouched: Omarchy updates run
  through the automatic updaters, so remote `sudo` approval is not needed.
- No phone seat in this version.
- No moving the frozen local polkit card or ssh-askpass onto `auth-cards` in this project. That is
  a later project; in this one the seat's proxy is the only consumer.
- No upgrader, no hash pinning, no provenance records until the owner has used a working version.
  These come later as separate steps, per the owner's standing rule.
- No changes to the installed system. It is frozen.

## Anti-goals

These would make the project a failure even if it worked:

- More than one wire format version in the code at once.
- A rule enforced in two places, or a format written in two languages.
- A network service in this version. The seat path uses only the SSH connections you already have.
- Per-host install scripts written by hand for each release.
- A gate that checks the whole tree on every change, or mandatory reviewer passes on small changes.

## Prior art

- **`pam_rssh`** (Rust) and `pam_ssh_agent_auth` (C) authenticate `sudo` by asking a forwarded
  agent to sign. `pam_rssh` supports `sk-ssh-ed25519`. Neither fits as is: they find the agent
  through `SSH_AUTH_SOCK`, which the polkit helper does not have; they sign random bytes, so the
  seat cannot show what is being approved; and `pam_rssh` accepted sk signatures without the
  user-presence flag until its issue #38. `trust` rejects that case.
- **Rust polkit agents** such as `waycrate/zbus_polkit_agent` (GPL-3.0), `badged` and `soteria`
  implement the agent D-Bus interface and the helper socket protocol. `session-agent` follows the
  same protocol with its own code. The full licence and reuse scan, with a clean-room description
  of the helper protocol, is `/mnt/scratch/omarchy-auth-prompts/prior-art-scan/report.md`.

## Approaches considered

1. **Stock `pam_rssh` with agent forwarding.** The least code, but the card could only show the
   hosts, not the program, and stock PAM modules do not check what polkit is authorizing.
   Rejected.
2. **A small Rust helper on each side, over stock agent forwarding.** B builds a challenge that
   carries the label, the seat shows it and signs it, and B checks the signature over its own
   challenge. **Chosen** by the owner on 2026-11-22.
3. **A separate approval service.** Roughly the current design. Rejected: it brings back protocol
   versions, lifecycle and upgrade work.

## How it works

```
B: pkexec ─▶ polkitd ─▶ polkit rule records the request (root)
                │
                ▼
     polkit-agent-helper@ (root) ─PAM─▶ pam_exec ▶ approve-pam
                                                       │ reads the record, picks seats,
                                                       │ builds the challenge
                                                       ▼
        forwarded agent socket ◀── ssh -A ── hops ── ssh -A ── seat: seat-agent-proxy
                                                                     │ classify, queue turn, card
                                                                     ▼
                                                  dedicated ssh-agent ▶ YubiKey touch
```

1. **A request starts.** A user process on B runs `pkexec cmd`. polkitd evaluates its rules.
2. **A polkit rule records it.** A rule in `/etc/polkit-1/rules.d` sees the action id, the
   subject pid and uid, and for `pkexec` the resolved program path and command line. It writes them
   to a root-owned spool through `polkit.spawn`, keyed by subject pid and start time, and returns
   no decision. This record is the only source of the label's trusted part. It is root-written and
   uses the program path polkit resolved, so a user's `PATH` cannot make the card show `apt` while
   root runs `~/x/apt`. The spike showed it works for `pkexec` and for desktop D-Bus requests; see
   "Spike results". The recorded subject pid is `pkexec`'s parent, not `pkexec`.
3. **The helper runs PAM.** polkit starts `polkit-agent-helper@`, which runs the `polkit-1` PAM
   stack. Its first `auth` line runs `approve-pam` through `pam_exec`.
4. **`approve-pam` finds the request.** The helper's unit name carries the socket peer's pid and
   the uid (`lib/pam_waiter.py` already parses it). `approve-pam` matches it to the rule's record
   for that user; it never builds the label from the peer pid itself, because any user process can
   register as a polkit agent and become the peer. It adds the subject's parent chain from `/proc`,
   marked as reported, since user processes can rewrite their own command lines. If no record
   matches, it steps aside.
5. **It picks seats.** See "Choosing the seat".
6. **It builds a challenge** with `approval-msg`: B's host key fingerprint, the user and uid, a
   hash of the polkit request, the action id, the resolved program and arguments, the reported
   parent chain, a random nonce and an expiry. The format is described under
   "Challenge format".
7. **It asks each seat to sign** through its forwarded agent socket. The request travels back
   through each hop's forwarded agent to the seat.
8. **The seat's proxy shows a card.** `seat-agent-proxy` sits in front of a dedicated ssh-agent used
   only for forwarded connections. The seat's own SSH logins keep working as today, through `yk-ssh`
   and the askpass. The proxy classifies the request (see "Classifying signing requests"), waits
   for a turn in the seat's auth-turn queue, and only then shows the card. Requests waiting for a
   turn are shown as queued. The card opens asking for the touch, and the proxy sends the sign
   request to the dedicated agent at the same moment: the touch is the approval, with no Enter
   first. Escape, or the seat locking while the card shows, refuses; a signature that arrives
   after that is thrown away. One sign reaches the dedicated agent at a time, so a late touch can
   never sign the next request. The proxy leaves `SSH_ASKPASS` unset for that agent, so its own
   touch notice never appears. (Changed 2026-11-23 after the first live run: the card used to
   wait for Enter before asking the key.)
9. **B checks the signature** with `trust` and exits 0. PAM skips the rest of the `auth` stack and
   `pkexec` runs the command. `approve-pam` accepts only a signature over the challenge it just issued,
   and the nonce makes every challenge unique, so no record of used nonces is kept. (Changed
   2026-11-23: a per-run nonce ledger was dead code and was removed.)

Any failure exits non-zero and PAM falls through to B's existing lines, as if no seat had
answered. Failures include no record, no seat, no trusted key, a locked seat, a timeout, a card
that could not be shown and a bad signature. Each one writes a log line (see "Logging").

**Escape is a hard no.** Escape or Cancel on the card ends the request on B at once: B does not go
on to its own key or password. Only that explicit no does this; a lock or a timeout means nobody
answered, and B falls through as above. The proxy answers a sign request it was told no to with
`SSH_AGENT_EXTENSION_FAILURE` (28) instead of `SSH_AGENT_FAILURE` (5), and the card plugin answers
`EXPIRED`, not `CANCEL`, when a card's deadline passes. `pam_exec` reports every non-zero exit the
same way, so on a no `approve-pam` leaves a note under `/run/remote-approval/refused` for its
helper process, and a second line after ours, `auth [success=die default=ignore] pam_exec.so quiet
quiet_log approve-pam --was-refused`, ends the stack when it finds one (libpam turns `die` on a
module's success into `PAM_PERM_DENIED`). No note, or a missing program, falls through. A no can
only deny a request, never approve one, so a fake agent sending it can at worst refuse.
(Changed 2026-11-23 at the owner's request. This was a non-goal, "No hard deny from a seat": a
cancel fell through to B's own key, which waited 30 s, and a retry in that time was ambiguous.)

**What the card shows.** The face carries the title "Approve root on <host>", the user and uid,
the command, any warning, and the key icon with "Touch your security key to approve · Escape
cancels". Everything else sits behind a Details button, as on the frozen card.

**When the key is still busy.** After Escape, a lock or a timeout with the sign at the key, the key
keeps blinking until its own timeout. Main shows a "Security key still waiting" notification:
touch to release it (the cancelled request will not run), or wait about 30 s. The proxy leaves
that sign with the dedicated agent and throws its answer away, so the agent hears when the key
lets go: the notification closes at the release touch, or when the key's own wait ends. A card
opened in that time is in the busy state, with the frozen polkit card's wording: "Key held by the
cancelled request '…'. Touch to release it (it will not run), then touch again to approve." Its
sign waits behind the cancelled one, and the card turns into the normal touch card once the key
asks for this request. (Changed 2026-11-24: the proxy used to restart the agent, which ended the
sign but left nothing to hear the release touch, so the notification stayed up until it expired.)

- B's host by name, from the seat's `~/.ssh/known_hosts`. People do not remember fingerprints, so
  the fingerprint is only a Details row. When the observed first hop differs from B and both are
  known, the card names both as two hops. Only an unknown or unverified host is a warning.
  Hashed `known_hosts` entries give no name.
- Trusted: B's host, the user and uid, the polkit action, and the resolved program and arguments.
  A program in a user-writable directory is flagged.
- Reported, as a hint: the parent chain, such as Codex in a herdr pane.
- Observed by the seat: the first hop, which the proxy knows from the local `ssh` process that owns
  the forwarded connection. Hops beyond the first cannot be tied to this request: `approve-pam` is
  not an SSH client, so its agent connection carries no session-bind records. They are not shown.
- Text is cleaned before display: control characters and direction overrides are escaped, length
  is capped, and a cut shows "… N more characters" with the full text behind an expand action.

**Signing requests that pretend to be approvals.** Anything on B or a hop that can reach the
forwarded socket can send a request that looks like an approval for any claimed command. The card
for it would look real, but the signature is useless: B accepts only a signature over a challenge it
issued itself in this PAM conversation. The remaining risk is a misleading card, which is why the
card marks the host it observed separately from what the request claims.

## Challenge format

`approval-msg` owns this format; nothing else encodes or decodes it.

- **A prefix that cannot be mistaken for other signed data.** Its first byte is `0xFF`, which can
  never begin the 4-byte length that starts SSH user-authentication data, and it differs from
  `SSHSIG`.
- **Strict decoding.** One canonical encoding. Trailing bytes, duplicate or unknown fields and
  invalid UTF-8 are rejected.
- **One version.** Changing it changes `approval-msg` and both sides together.

## Checking the signature

`trust` owns every check on a signature, and no other module repeats them:

- The key is in B's trusted credential list, with the exact key type the entry names. Entries carry
  a kind tag; this version has one kind, an SSH security key.
- The signature's user-presence flag is set. A key enrolled with `no-touch-required`, or a software
  key, is rejected even if listed.
- The signed bytes equal a challenge this `approve-pam` run issued, the nonce has not been used,
  and the expiry has not passed.

## Classifying signing requests

The proxy has one `classify` module, with its own tests, that returns approval, login or refuse:

- **Approval:** the bytes decode as an `approval-msg` challenge.
- **Login:** the bytes parse exactly as SSH user-authentication data, and the connection has a
  session-bind record whose signature the proxy verified itself, whose session id equals the one
  in the data. The card says "Log in to <destination> as <user>, asked from <first hop>", naming the
  destination's host key from the seat's `known_hosts` or showing it as unverified. Built
  2026-11-24 (slice 10), matching binds the way OpenSSH's agent checks a destination-constrained
  key (`ssh-agent.c` `process_ext_session_bind`, `identity_permitted`, `parse_userauth_request`):
  - The proxy keeps every bind on a connection, outermost hop first: at most 8 (OpenSSH keeps
    16), none after a login's non-forwarding bind, a repeat taking no place, the same session with
    another key refused.
  - A login is accepted only when the last bind is non-forwarding and every earlier one is
    forwarding, the data's session id and host key equal the last bind's, and the key in the data
    is the key asked to sign. A login for a forwarding bind, such as the seat's own hop to B whose
    session id B knows, is refused. The card names every hop.
  - Only the host-bound method (`publickey-hostbound-v00@openssh.com`) is accepted, as OpenSSH
    requires once there is more than one bind, which through the proxy is always. Servers older
    than OpenSSH 8.9 cannot be logged into this way.
  - Only `ssh-ed25519` host keys are verified. A bind that fails to verify marks its connection,
    and every login on it is refused with the bind's reason, since a hop may be missing; an
    approval's host row then warns. Hosts reached by ECDSA or RSA host keys need more verifiers.
- **Refuse:** anything else, including SSH file and git signatures and anything that does not
  parse.

## Limits and deadlines

- `approve-pam` has an overall deadline of 25 seconds, plus short per-seat connect and read
  deadlines. It cannot hold B's local PAM lines longer than that.
- `approve-pam` watches the requester's pid, since `pam_exec` gives it no way to see the polkit
  agent cancel, and stops when the requester exits.
- The proxy allows one pending request per connection and a small total, and refuses new requests
  while the seat is locked. A flood of requests cannot bury the real card or hold the seat's queue.
- After a cancelled or lost race, a sign still waiting at the key stays with the dedicated agent
  until the key lets go, and its answer is thrown away; one sign reaches the agent at a time, so a
  later touch can only release it, never sign the next request with it. A sign still out after
  `held_secs` (35 s, past the key's own wait) gets the agent restarted, as stuck.
  `ssh-agent` answers nothing else while a security-key sign waits, so the proxy answers key
  listings from its last listing that had keys. The key itself keeps waiting for the touch until
  its own timeout, about 30 s; nothing on the computer can stop that.

## Choosing the seat

Two modules do this. `seat-choice` stores and expires your choices; `seat-locator` turns the
request and those choices into seat names. A third, the socket resolver, maps a seat name to a
forwarded agent socket on B. Each source in `seat-locator` is its own piece with fixture tests.

`seat-locator` tries these in order and stops at the first that gives an answer:

1. **Your explicit choice for this pane**, set with `approval-seat use <seat>` from inside a herdr
   pane and found through `HERDR_PANE_ID`.
2. **Your explicit choice for everything**, `approval-seat use <seat> --all`.
3. **The requester's own SSH session, outside herdr.** If the requester is in an SSH session and not
   in a herdr pane, that session's seat. A herdr pane inherits its environment from the herdr
   server, which may come from whichever seat first started it, so this step never applies inside
   a pane. The requester counts as inside a pane when it or any ancestor has a `HERDR_PANE_ID` in
   its environment, valid or not, so a tool that clears its own environment cannot reach the
   session that started herdr. The session is found by walking the requester's ancestors in
   `/proc` (at most 64) to a logind SSH session leader; its address must be in the seats file. For
   `pkexec`, polkit's subject is pkexec's parent, the shell.
4. **The herdr clients looking at the requester's pane.** Only seats with a herdr client attached
   to B right now qualify. Take every client whose selected pane is the requester's pane, failing
   that every client on the same workspace, failing that every attached client. The query runs as
   the user, since herdr's socket is the user's; the spike showed `runuser` from PAM works. But
   `herdr client list` returned `"pid":null`, `"process_start_time":null` and `"selection":null`
   for the attached client, so it cannot yet say which machine is attached or which pane it shows.
   This source needs a herdr change that fills those fields, or another way to see attached
   clients, before slice 8.
5. **Every connected seat, for requests from outside any terminal or pane,** such as an Omarchy
   menu action or an app asking for root. The spike showed the rule records desktop requests,
   such as `org.freedesktop.timedate1.set-ntp`, with the caller's pid and start time and an empty
   program and command line. Every connected seat is raced (slice 7, 2026-11-24). **Blocked in practice:** the frozen local
   polkit agent cancels every request while B is locked, before PAM runs (slice 9 live check,
   2026-11-23), so this step cannot happen until B's local prompts are rebuilt on `auth-cards`.
6. **Nothing found.** Step aside to B's local lines.

**B's own seat never joins.** If you might be at B, B's local lines handle it after `approve-pam`
steps aside. Racing B's own seat is not possible while the frozen local path runs: its companion
takes B's auth-turn queue two seconds after a request starts and holds it, so B's own proxy could
never get a turn. B would also show two cards, its frozen local card and its proxy's.

So B decides up front, as step 0 before the sources below run. The owner accepted this on
2026-11-22:

- If B is unlocked and has a local herdr client on the requester's pane, you are probably at B:
  `approve-pam` steps aside at once and B's local card handles the request with no wait.
- If the request comes from B's own desktop and B is unlocked, you are probably at B: `approve-pam`
  steps aside at once. A request counts as from the desktop when its requester is in no SSH login
  session and has no `HERDR_PANE_ID` in its environment. Added on 2026-11-23, after the slice 3
  check showed B's key doing nothing while `approve-pam` waited on a remote seat.
- If B is locked, the request goes to the remote seats.
- An explicit seat choice overrides all of these.
- B's lock state is read as root from Hyprland's socket (`j/monitors`, `LOCK` in
  `solitaryBlockedBy`), the way `omarchy-hyprland-session-locked` reads it; logind's `LockedHint`
  is not set by Omarchy's locker. Unknown counts as unlocked, so the request stays with B. The
  check takes at most 750 ms, follows no symlinks and uses only the user's own sockets.

This limit ends when the local prompts are rebuilt on `auth-cards` in a later project. B's local
card and B's seat then become the same thing, and B can join the race. Revisit every step-0 rule
then: with B in the race, desktop and herdr requests can go to every seat at once, B included, and
the first touch wins.

**When several seats qualify, `approve-pam` races them.** The `race` module owns this; `seat` only
talks to one seat:

- The same challenge goes to every seat at once. The first signature that `trust` accepts wins,
  and the other seats are told to close their cards: `race` shuts their connections, and the
  proxy drops a request whose connection has closed, whether it waits for its turn, shows its
  card or waits at the key. The same happens when `pkexec` is cancelled. Built 2026-11-24
  (slice 7); every request goes through the race, so one seat is a race of one. Each seat's
  outcome is logged.
- A seat that cannot answer drops out and the others keep going. Cannot answer means locked, no
  key present, the card timing out, or a broken connection.
- Escape at a seat ends the race and the request (see "Escape is a hard no"). A plain refusal
  counts as dropping out. A fake agent can end a request by sending a no, but only ever to deny
  it.

**Seat names and the socket resolver.** A seat name is a host such as `laptop` or `main`, or
`auto`, which clears the choice. The resolver finds the user's SSH sessions on B from logind and
sshd's own records, never from a process's environment. Forwarded sockets live in `~/.ssh/agent/`
(OpenSSH 10.6's default `AgentSocketPath`), named with the pid of the session's `sshd-session`
child that runs as the user; logind's leader is that child's root parent. Before use, the resolver
checks the owner's parent is a session leader from the seat, that the path is a socket whose peer
is that owner with the requester's uid, and holds a pidfd for the owner so a reused pid cannot swap
sessions. Seat names map to addresses through a root-owned `/etc/remote-approval/seats`, because
the helper has no network for DNS. If you named a seat with no such session, `approve-pam` steps aside; it
never sends the card to a different seat.

**Choices expire.** They are stored in `$XDG_RUNTIME_DIR` on B, which can live for days while a
herdr server keeps your session open:

- An `--all` choice expires after 8 hours without use. Each approval that uses it restarts the
  clock. `--for <duration>` sets a different length.
- A pane choice ends when the pane closes, and otherwise follows the same idle rule.
- An expired choice means `auto`.
- `approval-seat show` prints each choice with its remaining time.
- Choices are files under `$XDG_RUNTIME_DIR/remote-approval/choices/` (`all`, `pane-<id>`),
  written by `approval-seat` and read by `approve-pam` only if they are regular files the user
  owns. `approve-pam` cannot write there from polkit's sandbox, so each approval that used a
  choice leaves a note in the root-owned `/run/remote-approval/used`, which restarts the clock.
- `approval-seat` drops a pane's choice once `herdr pane list` no longer lists the pane; it gives
  herdr 2 seconds and drops nothing when herdr cannot answer. This is lazy: `approve-pam` does not
  ask herdr.

**Ways to set it,** all calling `approval-seat` on B:

- From a shell: `approval-seat use laptop`, `approval-seat use auto`, `approval-seat show`.
- From an agent: two skills that `remote-approval-install` puts in `~/.claude/skills` and
  `~/.codex/skills` with `approval-seat` (Grok reads the Claude folder), marked as its own and
  removed on uninstall. `seat` is the command you type: `/seat main` in Claude and Grok, `$seat
  main` in Codex; no agent invokes it on its own. In Claude it runs `approval-seat` before the model
  sees the prompt; in Codex and Grok it takes a model turn. `approval-seat` is the skill an agent
  uses when asked to change or show the seat. (Changed 2026-11-23: the owner keeps shipped
  projects' skills out of the agent-plugins marketplace.)
- From Collie: a trick or button that runs `approval-seat`. `collie sessions` reports a seat per
  agent session and can become a `seat-locator` source later.

## Locked seats

A seat is locked when `/usr/share/omarchy/bin/omarchy-hyprland-session-locked` exits 0. Omarchy
locks through Quickshell's session lock and never sets logind's `LockedHint`, so logind cannot be
used. Only the proxy checks this; a locked seat refuses, and the race treats the refusal as dropping
out.

## Sessions with no polkit agent

`session-agent` is required, for every SSH-started session, with or without a terminal. The
spike found two failures:

- With no terminal, as in a Codex or Claude tool shell, `pkexec` fails before PAM runs: it cannot
  open `/dev/tty` for its text agent.
- With a terminal, `pkexec`'s own text agent runs as root. `approve-pam` succeeded, but polkitd
  rejected the helper's answer with "No session for cookie", and `pkexec` exited 127. This is
  upstream polkit issue #686: the socket-started helper takes the agent's uid from `SO_PEERCRED`,
  which is the effective uid, so `pkexec`'s setuid text agent shows as root and never matches. It
  affects every `pkexec` from a terminal on polkit 127 and 128, with or without this project. The
  fix, pull request #693, is not merged. Any agent running as the user works, including
  `pkttyagent` and the desktop agent.

`session-agent` is a polkit agent with no terminal that registers for such sessions, so `pkexec`
never starts its text agent. It holds no rules and makes no decision; the request still goes
through PAM and `approve-pam`. Slice 3 must show that polkitd accepts a helper's success through it
before anything else builds on it.

## Spike results (2026-11-23)

Seat omarchy-main, target omarchy-legion-laptop. Evidence, logs and checksums:
`/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/findings.md`.

- **Approval works through the desktop agent.** A `pkexec` on the Legion, answered by its desktop
  agent, ran a PAM script that signed through the forwarded agent with a touch on main's key.
  The signature verified and `pkexec` exited 0. The spike's own removal was approved this way.
- **The script reaches the forwarded agent from inside the helper.** The socket was
  `~/.ssh/agent/s.<random>.sshd.<pid>.<random>`; root in the sandboxed helper listed and used it.
- **`pkexec`'s own text agent fails after PAM succeeds**, with "No session for cookie". See
  "Sessions with no polkit agent".
- **No terminal:** `pkexec` fails before PAM. `session-agent` is required.
- **The polkit rule** records `pkexec` requests with program and command line, and desktop requests
  with the caller's pid. Matching a record to a helper works by uid and time in the spike; the
  helper unit name ends in the peer uid, `-1000` for the desktop agent and `-0` for `pkexec`'s
  root text agent.
- **herdr:** `herdr client list` works from PAM, but returns no client pid or selection. A herdr
  pane on the Legion runs outside any login session, like a transient user unit, which the
  desktop agent answered. Not run in a real pane.
- **Seat side:** `SSH_AUTH_SOCK` must be set for forwarding, and the frozen watchdog must not see
  agent signing as the key being taken. See "Install".
- **Unrelated, found on the way:** the frozen `pkexec-queued` on the Legion refused every call
  after the first with "remote privilege scope could not be verified". The spike used plain
  `pkexec` instead.

**Slice 3 live check (2026-11-23).** On the Legion, with main as the seat:
- `session-agent` approved `pkexec` over SSH with and without a terminal.
- `approve-pam`, `approval-record` and the real rule approved both cases. The journal logged the
  seat, the request, the checked socket, then `verified`.
- With no seat chosen, `approve-pam` stepped aside within 40 ms.
- Install and removal were approved through these pieces with main's key, and the PAM file's
  checksum came back to the original.

Evidence: `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice3/findings.md`.

One finding for slice 4. For a desktop request on B, B's own card appears at once, but B's own key
does nothing while `approve-pam` waits for the remote seat, because `pam_u2f` runs after it. The
card must either say it is waiting for a remote seat, or B must not show a key cue until
`approve-pam` steps aside.

**Slice 4 live check (2026-11-23).** On the Legion, with main as the seat running
`seat-agent-proxy`, the dedicated agent and the `auth-cards` plugin:
- A touch alone approved `pkexec` in 2 to 3 s, also in a one-line `ssh` right after login, with no
  kill from the frozen watchdog.
- Escape refused, and nothing was signed. The Legion then waited 30 s on its password fallback and
  `pkexec` failed.
- With main locked, the proxy refused within 1 s and showed no card.
- A file signature through the forwarded agent was refused at once with no card. The forwarded
  agent lists only the approval key.
- Uninstall on both machines left the Legion's PAM file at its original checksum and main's SSH
  config and `shell.json` equal to their backups.

Later the same day, after the review fixes:
- An approval right after a cancel used to find no approval key for about a minute; it now works.
- Escape ends the Legion's request at once, and a card opened while the key was still held showed
  the busy state; a release touch and a second touch approved it.
- Three cancel tests got a touch instead of Escape. As soon as a card appears the key blinks for
  it, and touching a blinking key is a strong habit.

Evidence: `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md`.

## Phone seat, deferred

The owner wants to approve from a phone later. This version does not build it, but keeps room for
it.

**What exists:** a working dry run from 2026-11-21 in
`/mnt/scratch/omarchy-auth-prompts/phone-dry-run/`, with no doc of its own. A small Node server
(`server.mjs`, `@simplewebauthn/server`) listened on `127.0.0.1:18547` and was published over
Tailscale at `https://omarchy-main.tailb052f9.ts.net:8447`. The Collie trick `phone-approval-flow`
(`~/.config/collie/tricks/`) read its state file every 5 seconds and posted a Hill card linking to
the page. The page signed a WebAuthn challenge, `sha256(["omarchy-phone-dry-run-v1", request,
nonce])`, and the server verified it. One approval was verified. Nothing ran.

**What the owner decided for the phone:**

- The YubiKey stays the credential. You tap your NFC YubiKey to the phone, so the page asks for a
  `cross-platform` credential. The dry run used `platform`, the phone's own passkey.
- The phone's own passkey, or one stored in Bitwarden, may be added later as an explicit extra
  credential with its own line in each host's trusted list. Its known downside: it syncs to every
  unlocked Google or Bitwarden client, and B cannot tell where it lives.
- Collie only carries the notification and the link. A button tap never approves anything.

**What this version keeps open for it:**

- `seat` is one operation, "sign this challenge, or refuse". A phone seat becomes a second kind.
- `trust` entries carry a kind tag, so a WebAuthn kind with its site name can be added.
- `approval-msg` does not depend on how a challenge travels, so a phone seat can hash the same
  challenge into a WebAuthn request.
- The phone needs a network relay, because the helper has `PrivateNetwork=yes` and the phone is not
  on the SSH path. The relay would be an untrusted courier over a local socket. It is the one
  planned exception to the "no network service" anti-goal, and not part of this version.

## Modules

Two new repos. Each module has one job and depends only on the modules listed for it.

### `auth-cards` (new repo, QML)

The shared look and feel, starting from `auth-ui/AuthCard.qml`. That file imports Quickshell's
`qs.Commons` theme and has polkit-specific properties, so the new module defines a small theme
interface and generic rows instead.

- **Owns:** card layout, states (queued, waiting, touch, busy, error, cancelled), the one Quickshell
  plugin that hosts cards, and the display protocol.
- **Display protocol:** reuses the pattern ssh-askpass already uses, a JSON payload plus a reply
  channel, not a new one. Payload: title, optional subtitle and command for the card face, rows (each marked trusted, reported or observed), state,
  deadline, and a reply path. Replies: shown, approve, cancel, expired, closed. The protocol's schema is one JSON
  file in this repo, with a contract test here and in `card-client`.
- **Consumers in this project:** `seat-agent-proxy` only.
- Knows nothing about PAM, SSH or keys.

### `remote-approval` (new repo, Rust workspace)

As built (2026-11-23, after the modularizing pass; `cargo metadata`). Shared paths and names
live only in `layout`; the installer's asset files are tested against it.

| Crate | Job | Depends on |
|---|---|---|
| `layout` | Every path and name more than one part uses: run, etc and lib paths, sockets, the PAM flag, the cards plugin id. | none |
| `agent-wire` | The ssh-agent wire format: messages, SSH strings, deadlines. | none |
| `journal` | One syslog line, for every program; a debug-only test socket. | none |
| `approval-msg` | Challenge format: encode, decode, prefix, and the challenge's life (`CHALLENGE_SECS`, the request path's whole budget). No I/O. | none |
| `trust` | Trusted credential list and every signature check: key type, presence flag, issued challenge, expiry. | `agent-wire`, `approval-msg` |
| `requester` | The polkit rule's record and the requester's `/proc` lineage (parents, herdr pane ids), under a given proc root so tests use a fake tree. | `approval-msg` |
| `seat-choice` | Seat names and the seats file; storing, expiring and showing seat choices. | none |
| `host-lock` | This host's lock state from Hyprland's socket, bounded and owner-checked. | none |
| `socket-resolver` | Seat name to a checked forwarded agent socket, from logind and sshd records. | `requester`, `seat-choice` |
| `seat-locator` | The request and choices to a seat, from the sources in order, with the desktop rule. | `requester`, `seat-choice`, `socket-resolver`, `host-lock` |
| `seat` | Talk to one seat: "sign this challenge, or refuse", with refusals marked cannot-answer or refused. | `agent-wire`, `trust` |
| `race` | Run several seats against one challenge; the first accepted signature wins, Escape anywhere ends it, the rest are shut. | `seat` |
| `classify` | On the seat: what a sign request is (approval, onward login, refuse), session-binds and login matching, and naming the host that asked. | `agent-wire`, `approval-msg` |
| `card-client` | Speak the `auth-cards` display protocol, including its text cleaning. | `layout` |
| `polkit-agent` | A polkit agent for one session, driving the helper. | `agent-wire` |
| `approve-pam` (bin, B) | Glue: record, locate, resolve, race the seats, verify, note the refusal. | `approval-msg`, `host-lock`, `journal`, `layout`, `race`, `requester`, `seat-choice`, `seat-locator`, `socket-resolver`, `trust` |
| `approval-record` (bin, B) | Run by the polkit rule: write the request record. | `layout`, `requester` |
| `approval-seat` (bin, B) | The seat choice command. | `layout`, `seat-choice` |
| `seat-agent-proxy` (bin, seat) | Classify, a connection's binds (`binds`), lock check, limits, queue turn, card (`card`), the dedicated agent (`signer`), dropping a withdrawn request. | `agent-wire`, `approval-msg`, `card-client`, `classify`, `host-lock`, `journal`, `layout` |
| `session-agent` (bin, B) | polkit agent for every SSH-started session, so `pkexec` never starts its own text agent. | `journal`, `polkit-agent` |
| `remote-approval-install` (bin) | `install --role seat|target`, `uninstall`, `doctor`; the PAM edit (`pam`) and agent skills (`skills`). | `layout` |

`seat` depends on `trust` only to choose which key to offer; the owner may narrow that later.

Rules for the workspace:

- Each crate has its own tests; `cargo test -p <crate>` and `cargo clippy -p <crate>` run in
  seconds. A full check is the whole workspace, run once at the end.
- No crate reaches into another's internals. Binaries hold no rules of their own.

## Logging

Every step of `approve-pam` and the proxy writes one line to the journal: the request, the seats
chosen and why, each seat's outcome, and the final result, such as no record, no seat, cancelled,
deadline or bad signature. `remote-approval-install doctor` checks each host's setup; reading
these lines is not built yet. `pam_exec` runs without `quiet`, so a fall-through is visible in the journal too.
`approve-pam` writes nothing to PAM's output: the frozen local card treats any message as the key
cue and would claim the key was reached.

## Install

`remote-approval-install` does every host's setup, so no per-release scripts are written:

- **Target role (B):** a drop-in for `polkit-agent-helper@.service` setting `ProtectHome=read-only`
  (upstream sets `yes`; main and the Legion only see `~/.ssh/agent/` because the pam-u2f package
  ships that override; `doctor` checks the effective value), the seats file, the polkit rule, the
  spool directory, the trusted credential list, and one
  line first in the `auth` section of `/etc/pam.d/polkit-1`:
  `auth [success=done default=ignore] pam_exec.so <path>/approve-pam`, followed by the
  `--was-refused` line from "Escape is a hard no". Both sit before `auth-turn-pam`, so that line's
  `[success=1 ...]` skip still lands where it does today. Every failure other than the owner's no,
  and any crash or missing binary, falls through. The polkit helper's drop-in also allows writing
  `/run/remote-approval/refused`. The PAM edit follows the security-keys skill,
  with a root shell kept open and `sudo` untouched as the way back. Plus `session-agent`.
- **Seat role:** a dedicated ssh-agent holding only the touch keys' handles, added without `-c`
  or `-h` and enrolled without `verify-required`, since each makes the agent refuse at once, `seat-agent-proxy` in
  front of it, both user services, and the `auth-cards` plugin.
- **SSH config:** per host, `ForwardAgent <proxy socket path>`. Every host block in
  `~/.ssh/config` uses `ControlMaster auto`, so the master decides forwarding: install closes open
  masters, including any opened by `herdr-ssh-keeper`. `herdr --remote` reuses that master, so it
  gets the agent only when the master forwards it.
- **`SSH_AUTH_SOCK` on the seat:** `ssh` silently drops agent forwarding when its own
  `SSH_AUTH_SOCK` reaches no agent, even with `ForwardAgent <path>`. The spike hit this from an
  agent shell. Install and `doctor` must make sure it is set wherever `ssh` starts.
- **The seat's frozen ssh watchdog:** while a security-key login's turn is open, the frozen
  `lib/watchdog.py` treats any other process using the key as taking it. It killed the SSH session
  when the forwarded agent's `ssh-sk-helper` signed, which cut the agent. The spike used
  `ssh -P no-auth-turn`. The proxy's signing must hold its own turn in a way the watchdog accepts,
  or the seat role must opt its forwarding connections out. Handled: the proxy takes the seat's
  auth-turn before it signs, and the slice 4 live check saw no kill.
- `uninstall` removes each piece and restores the PAM file. `doctor` checks each piece; reading
  the log is not built yet.

## Constraints

- Arch on all hosts. polkit 128 with its socket-started helper; OpenSSH 10.6p1.
- The helper unit runs with `PrivateTmp`, `PrivateNetwork`, `ProtectHome=read-only`,
  `RestrictAddressFamilies=AF_UNIX`, `NoNewPrivileges` and `@system-service`, but without
  `ProtectProc` or a capability limit. Root in it can read `/proc` and connect to sockets under
  `~/.ssh/agent/`. Checked on omarchy-main on 2026-11-22; the spike signed through such a socket
  from inside the helper on omarchy-legion-laptop on 2026-11-23.
- On main, `ssh` resolves to the frozen `privilege-ssh` wrapper before `/usr/bin/ssh`.
- `approve-pam` runs as root from PAM: small, fast to start, and failing to the next PAM line.
- The frozen system keeps running alongside. `herdr --remote` currently runs through the frozen
  `privilege-ssh` wrapper, so that attach style depends on the old system until it is replaced.

## Left to the builder

- Which Rust crates to use for the ssh-agent protocol and SSH key types.
- The exact challenge fields' encoding, the card's timeout and the stored-choice file format.
- The spool format the polkit rule writes, and how `approve-pam` matches a record to the helper.
- How `seat-agent-proxy` finds the dedicated agent, and how both start.
- The test approach for the full path. A software ed25519 key in a real ssh-agent and a localhost
  sshd are enough for most of it, with a test-only trusted entry; no VMs.

## Build order

Thin slices, each usable on its own:

1. **Spike, throwaway. Done 2026-11-23; see "Spike results".** On two machines, prove:
   - polkit's helper runs `pam_exec`, the script reaches the forwarded agent under `~/.ssh/agent/`,
     signs through one hop with a touch, and `pkexec` succeeds;
   - a polkit rule can record the subject, action and resolved command for `pkexec` and for a
     desktop request;
   - `pkexec` from a Codex or Claude tool shell, with no terminal, in an SSH-started session;
   - herdr queries as the user, for both `ssh main` then `herdr` and `herdr --remote main`.
2. `approval-msg` and `trust`, with round-trip, tamper, presence-flag and replay tests.
3. `approve-pam` with `requester`, an explicit seat and one hop, against a fake agent, with logging.
4. `seat-agent-proxy` with a minimal card through the display protocol, a real touch and the queue
   turn, plus `remote-approval-install` for both roles. The first real end-to-end slice.
5. `seat-choice`, `approval-seat` and the slash commands. Done 2026-11-23.
6. SSH session detection, step 3. Done 2026-11-23.
7. The race across several seats. Done 2026-11-24.
8. herdr sources, step 4.
9. Desktop requests, step 5, if the spike's polkit rule records them. Done 2026-11-23: step 0's
   desktop rule works live; step 5 is built but blocked by the frozen local agent (see step 5).
10. Onward logins. Done 2026-11-24.
