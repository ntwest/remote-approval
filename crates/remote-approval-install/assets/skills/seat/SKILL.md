---
name: seat
description: Show or change which seat approves this host's root requests (remote approval). Type /seat to show the choices, /seat <seat> to choose one for this herdr pane, /seat <seat> --all for everything, /seat auto to clear.
argument-hint: "[<seat>|auto] [--all] [--for <duration>]"
disable-model-invocation: true
allowed-tools: Bash(approval-seat *)
---

# /seat

!`approval-seat $ARGUMENTS`

If the line above is the output of `approval-seat`, your agent already ran it: report that output
in one short line and stop.

If the line above still shows the command, run `approval-seat` yourself with exactly the arguments
the user typed after the command, or with none if they typed none, and report its output in one
short line.

Run nothing else. In particular, never ask for root or touch a security key to test the choice.
