---
name: approval-seat
description: Use when the user asks which machine approves root (pkexec or polkit) requests on this host, or asks to use, switch, clear or show the approval seat, for example "use main as my seat", "approve from the laptop" or "which seat approves this pane?". Runs the approval-seat command.
---

# approval-seat

Remote approval lets the owner approve a root request on this host by touching a security key on
another machine, called the seat. `approval-seat` chooses the seat.

- `approval-seat` shows each choice and how long it has left.
- `approval-seat <seat>` chooses a seat for the herdr pane it runs in. Outside a pane it refuses
  and asks for `--all`.
- `approval-seat <seat> --all` chooses a seat for every request on this host.
- `--for <duration>`, such as `30m`, `8h` or `2d`, sets how long a choice lasts without use. The
  default is 8 hours; the most is 30 days.
- `approval-seat auto` clears the pane's choice; `approval-seat auto --all` clears the other.

Seat names come from `/etc/remote-approval/seats`. An unknown name is refused, with the known
names listed.

With no choice, a request from an SSH shell goes to the machine that SSH session came from. Inside
a herdr pane nothing is sent, and the host's own prompt handles the request.

Run only `approval-seat`, and report its output plainly. Never run `pkexec`, `sudo` or anything
that touches a security key to test a choice: the owner tests it.
