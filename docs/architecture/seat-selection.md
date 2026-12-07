---
kind: architecture
status: built
last_verified: 2026-12-07
---

# Seat choices and forwarded socket discovery

An explicit seat choice takes precedence over automatic discovery. Without a choice,
the target uses the requester's SSH session or, for a locked desktop request, connected seats.
A Herdr request without a choice steps aside.

## Apply the choice order

`seat-locator` applies these sources in order:

1. A live choice for the requester's Herdr pane and server socket.
2. A live choice for everything.
3. The requester's SSH session, only outside Herdr.
4. For a desktop request, all connected seats when the target is locked.

An unlocked or unknown target lock state steps aside. On a seat, unknown lock state instead
prevents signing. These defaults protect different boundaries: local fallback on the target,
and card privacy at the seat. `host-lock` bounds discovery and queries to 750 milliseconds
in total. It checks all discovered Hyprland instances for the user.

The original design's Herdr-client attachment source is absent. Pane context does not prove
which client is watching it. The [intent map](../context/intent-map.md) records that dependency.

![A pane choice wins over a global choice. Without either, SSH identifies the seat outside Herdr; a locked desktop request can race connected seats; other requests step aside.](../diagrams/activity-approve-pam.svg)

[Editable selection and approval flow](../diagrams/activity-approve-pam.puml).

## Store choices without losing their origin

`approval-seat` manages files below `$XDG_RUNTIME_DIR/remote-approval/choices/`.
`all` holds the global choice. Pane filenames are
`pane-@<socket-hash>-<pane-id>`, using the lowercase SHA-256 of the Herdr server socket path.
Equal pane IDs on different servers therefore do not share choices. Old pane choices must
be set again after upgrading from filenames without server identity.

The default idle lifetime is 8 hours. `--for` changes it, up to 30 days.
Files record `seat`, `set`, and `idle`. The helper accepts regular files owned by the user.
Successful approvals write root-owned usage notes under `/run/remote-approval/used`, allowing
the idle clock to restart without writing the user's choice directory from the PAM sandbox.
A refused request does not restart that clock. Relayed requests do not write usage notes.

The CLI reads `HERDR_PANE_ID` and `HERDR_SOCKET_PATH` and uses `herdr pane list` to prune
choices for closed panes. Installed agent skills expose the same choice operation;
they contain user instructions rather than a second implementation of selection rules.

## Resolve a seat to a checked socket

`socket-resolver` maps a configured seat name to logind SSH sessions. A session's `RemoteHost`
must match one of the seat's configured addresses. A socket must belong to the appropriate
user child of that session's leader. A file merely named like a forwarded agent does not qualify.
The resolver prefers the requester's session where requested and the newest eligible socket
within a session.

The generated seat-address file is `/etc/remote-approval/seats`. SSH-created agent sockets
are found beneath the user's SSH agent directory. The helper drop-in allows that directory
to be read. No listener on a new network port is needed.

## Evidence

- Code: [locator](../../crates/seat-locator/src/lib.rs),
  [process ancestry](../../crates/seat-locator/src/proc.rs),
  [choice store](../../crates/seat-choice/src/lib.rs),
  [choice filenames](../../crates/seat-choice/src/choice_file.rs),
  [resolver](../../crates/socket-resolver/src/lib.rs), [lock checks](../../crates/host-lock/src/lib.rs).
- Tests: [selection](../../crates/seat-locator/tests/locate.rs), including
  `a_pane_choice_from_another_server_does_not_match`,
  `inside_a_herdr_pane_the_ssh_session_is_not_used`, and `unknown_lock_counts_as_unlocked`;
  [choices](../../crates/seat-choice/tests/choice.rs), including
  `a_pane_file_name_is_the_lowercase_sha256_of_the_socket_path`;
  [resolution](../../crates/socket-resolver/tests/resolve.rs), including
  `socket_with_wrong_listener_pid_is_none` and `a_named_leader_only_takes_its_own_sessions_socket`.
- Artifacts: selection flow above; no live seat queried.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
