---
kind: architecture
status: built
last_verified: 2026-12-05
---

# Remote approval architecture

The architecture now lives in [topic pages](architecture/README.md), checked against master
`5231eab` on 2026-12-05. This path stays for existing repository and sibling links.

- [Target approval and PAM outcomes](architecture/target-approval.md)
- [Challenge bytes and trust](architecture/challenge-and-trust.md)
- [Seat choices and socket discovery](architecture/seat-selection.md)
- [Seat key service](architecture/seat-key-service.md)
- [PIN channel](architecture/pin-channel.md)
- [Local, forwarded, and relayed SSH logins](architecture/ssh-logins.md)
- [Installation and external contracts](architecture/installation-and-integration.md)

The [picture index](diagrams/README.md) links editable PlantUML and SVGs.
The [open-work list](open-items.md) remains current work; the
[intent map](context/intent-map.md) preserves deferred work. The
[decision log](context/decisions.md) records the replaced design and source retirements.

## Evidence

Each topic page names its implementation and tests. This index supersedes the large architecture
narrative and its completed PR checklist. Git history at `5231eab` preserves that narrative.
