---
kind: process
status: active
last_verified: 2026-12-05
---

# Architecture pictures

These pictures explain the [architecture topic pages](../architecture/README.md).
Each source has a matching SVG and source/test comments. C4 views show boundaries;
sequences show handoffs; activity pictures show branches. `names.puml` is the shared label
registry, an include rather than a standalone picture.

## Choose a picture for the reader's question

| Architecture page | Picture choice and reason |
| --- | --- |
| [Overview](../architecture/README.md) | Context and container views separate external providers, target, and seat |
| [Target approval](../architecture/target-approval.md) | Activity flow separates approval, owner refusal, and fallback; sequence traces the SSH/PAM handoff |
| [Challenge and trust](../architecture/challenge-and-trust.md) | Existing approval sequence places verification after signing; field layout stays prose |
| [Seat selection](../architecture/seat-selection.md) | Reuse target activity branches; a duplicate selection picture adds no new answer |
| [Seat service](../architecture/seat-key-service.md) | Component view shows ownership; activity flow shows relay and local-sign branches |
| [PIN channel](../architecture/pin-channel.md) | Sequence shows peer checks, one-use input, retry, and precheck fallback |
| [SSH logins](../architecture/ssh-logins.md) | Existing login sequence distinguishes fronts; focused relay sequence shows remote handoff and withdrawal |
| [Installation and integration](../architecture/installation-and-integration.md) | Repository context and installer sequence explain external contracts and PAM-last ordering |

## Sources, renders, and evidence

| SVG | Editable source | Zoom, question, and code evidence |
| --- | --- | --- |
| [Context](context.svg) | [Source](context.puml) | C4 context; owner and external systems; `approve-pam/src/lib.rs`, `seat-agent-proxy/src/lib.rs` |
| [Containers](container.svg) | [Source](container.puml) | C4 containers; runnable target and seat pieces; installer and proxy assets; opens component view |
| [Seat components](component-seat_agent_proxy.svg) | [Source](component-seat_agent_proxy.puml) | C4 components; conn, queue, card, pin, keyops, relay; `seat-agent-proxy/src/`; links back to containers |
| [Approval](sequence-approval.svg) | [Source](sequence-approval.puml) | Signature, refusal, late Escape; `conn/card_wait.rs`, `approve-pam/src/lib.rs` |
| [PIN](sequence-pin.svg) | [Source](sequence-pin.puml) | PIN channel and precheck; `conn/pin_flow.rs`, `pin.rs`, `card-pin/src/lib.rs` |
| [Login paths](sequence-login.svg) | [Source](sequence-login.puml) | Forwarded and local login checks; `conn/request.rs`, `local.rs` |
| [Login relay](sequence-login-relay.svg) | [Source](sequence-login-relay.puml) | Remote handoff, bind replay and first usable reply; `relay.rs`, `tests/local.rs` |
| [Repositories](landscape-repos.svg) | [Source](landscape-repos.puml) | C4 context; external contracts consumed here; `queue.rs`, `card-client`, installer |
| [Historical machines](deployment-machines.svg) | [Source](deployment-machines.puml) | C4 deployment snapshot from facts through 2026-12-01; not current inventory or code-verified deployment |
| [Target decisions](activity-approve-pam.svg) | [Source](activity-approve-pam.puml) | Record, choice and race outcomes; `approve-pam`, `requester`, `seat-locator` |
| [Seat decisions](activity-sign-request.svg) | [Source](activity-sign-request.puml) | Allowed checks, relay, auth turn, card and sign; proxy `conn/` and `keyops.rs` |
| [Local fallback](sequence-local-pkexec.svg) | [Source](sequence-local-pkexec.puml) | Integration example; target step-aside and expected sibling fallback, not deployed-state proof |
| [Remote approval](sequence-remote-approval-e2e.svg) | [Source](sequence-remote-approval-e2e.puml) | Main/Legion role example; `approve-pam`, resolver, proxy, trust; not a live test |
| [SSH touch login](sequence-ssh-login-touch.svg) | [Source](sequence-ssh-login-touch.puml) | Local SSH and onward login; `classify`, `local.rs`, `conn/` |
| [Install and upgrade](sequence-install-upgrade.svg) | [Source](sequence-install-upgrade.puml) | Seat sockets before old-signer removal; target PAM last; installer `seat.rs`, `target.rs`, `pam.rs` |

## Render locally

From this directory, run `plantuml -failfast2 -tsvg` with the picture sources.
Use local includes and bundled PlantUML standard-library includes only. Render PNGs with
`-tpng` when updating the retained PNG copies. Do not add image maps. The docs migration
renders and inspects the SVGs through their matching PNG previews; no server renderer is used.
