# Pictures of the request path

A touch on the seat approves a root action on the target.

The target machine is where `pkexec` runs. The seat machine is where the key is plugged in. One computer can run both roles. Each picture names the machine.

These pictures follow the code in this repository.

Render a source with `plantuml -tsvg` or `plantuml -tpng` from this directory.

`names.puml` holds the labels and is not a picture.

Each picture is an embedded PNG. The image is a Markdown link to the next picture. A text link beside it opens that picture's SVG, which is the same drawing. Click the PNG to follow the path. Sequence sources have no `$link` to another picture.

## System zoom

polkit runs on the target machine. The card and the key are on the seat machine. OpenSSH runs on both.

[![System zoom. Click the picture to open the container zoom.](context.png)](container.png)

[SVG](context.svg)

Source: [context.puml](context.puml).

## Container zoom

Our programs sit in the machine that runs them. polkit, the card, the key, and OpenSSH stay outside those boxes and name their machine in the description.

[![Container zoom. Click the picture to open the seat key service.](container.png)](component-seat_agent_proxy.png)

[SVG](container.svg)

Source: [container.puml](container.puml).

## Seat key service

This service runs on the seat machine.

[![Seat key service. Click the picture to open one approval.](component-seat_agent_proxy.png)](sequence-approval.png)

[SVG](component-seat_agent_proxy.svg)

Source: [component-seat_agent_proxy.puml](component-seat_agent_proxy.puml).

## One approval

This is one approval, from pkexec through the signature check. polkit and approve-pam are on the target machine. The key service, the card, and the key are on the seat machine.

[![One approval, from pkexec through the signature check. Click the picture to open the PIN check.](sequence-approval.png)](sequence-pin.png)

[SVG](sequence-approval.svg)

Source: [sequence-approval.puml](sequence-approval.puml).

## PIN before the touch

This is the PIN check that runs before that touch when the key requires a PIN. Every program in this picture runs on the seat machine.

[![PIN check before the touch. Click the picture to return to one approval.](sequence-pin.png)](sequence-approval.png)

[SVG](sequence-pin.svg)

Source: [sequence-pin.puml](sequence-pin.puml).

## Login

This is an onward login on the forwarded socket, and a login from the seat's own ssh. The onward login is OpenSSH on the target machine. The seat's own ssh is OpenSSH on the seat machine. A host-bound login from the seat's own ssh can also be relayed to a remote seat machine, where the owner touches that seat's key.

[![Login on the forwarded socket and from the seat's own ssh. Click the picture to return to the seat key service.](sequence-login.png)](component-seat_agent_proxy.png)

[SVG](sequence-login.svg)

Source: [sequence-login.puml](sequence-login.puml).

## What the pictures leave in prose

The seat signs through `libfido2`, the library that talks to the security key.

The installer is not on the request-path pictures above. It has its own sequence below.

A touch is the approval. The proxy returns `SIGN_RESPONSE`, the agent message that carries the signature, only when the key signed and the card stopped for that signature.

A card reply of `APPROVE` is not that path.

Escape is a refusal. The proxy returns agent reply byte 28. `approve-pam` records that refusal and exits 1.

The first PAM line ignores the failure. The next line, `approve-pam --was-refused`, then stops the stack, so the target does not ask its own key.

A cancel in the last 1.5 seconds is treated as the card's deadline instead.

A lock, an expiry, a withdrawn asker, or that late cancel returns agent reply byte 5. No refusal is recorded, and later PAM lines can run.

A wrong PIN opens a new socket while tries remain.

The check does not ask for a touch.

An accepted PIN continues into the sign the approval picture shows.

An unverified caller on the seat's own socket cannot use a PIN key. That request returns FAILURE and shows no card.

## Integration with the other repositories

remote-approval depends on three other repositories and on Herdr. Each arrow names the contract: a command, a socket, a file, or an environment variable.

[![remote-approval and the repositories it depends on](landscape-repos.png)](landscape-repos.svg)

Source: [landscape-repos.puml](landscape-repos.puml).

## Machines and roles

Which machine is a seat, which is a target, and which seat each target trusts, as the shared facts recorded them through 2026-12-01. Commit ids are the installed builds those facts name. This picture is a record, not a check of the live machines.

[![Where each role runs](deployment-machines.png)](deployment-machines.svg)

Source: [deployment-machines.puml](deployment-machines.puml).

## Workflows

How `approve-pam` turns one `pkexec` into success, a hard refusal, or a step aside:

[![approve-pam outcomes](activity-approve-pam.png)](activity-approve-pam.svg)

Source: [activity-approve-pam.puml](activity-approve-pam.puml).

The checks a sign request passes in the seat key service, in order, and the agent reply each ending gives:

[![seat-agent-proxy checks](activity-sign-request.png)](activity-sign-request.svg)

Source: [activity-sign-request.puml](activity-sign-request.puml).

## End-to-end sequences

A `pkexec` on the machine the owner sits at. `approve-pam` steps aside and the local card from omarchy-auth-prompts asks for the touch, unless an explicit seat choice is live:

[![Local pkexec](sequence-local-pkexec.png)](sequence-local-pkexec.svg)

Source: [sequence-local-pkexec.puml](sequence-local-pkexec.puml).

A remote approval across two machines, from `ssh legion` on main to the command running as root on Legion:

[![Remote approval end to end](sequence-remote-approval-e2e.png)](sequence-remote-approval-e2e.svg)

Source: [sequence-remote-approval-e2e.puml](sequence-remote-approval-e2e.puml).

An SSH login from the seat through `local.sock`, with a touch key and with a PIN key:

[![SSH login with a touch key](sequence-ssh-login-touch.png)](sequence-ssh-login-touch.svg)

Source: [sequence-ssh-login-touch.puml](sequence-ssh-login-touch.puml).

Install and upgrade of a seat and a target. An upgrade is the same install from a newer build:

[![Install and upgrade](sequence-install-upgrade.png)](sequence-install-upgrade.svg)

Source: [sequence-install-upgrade.puml](sequence-install-upgrade.puml).

In PlantUML labels, write `~` as `&#126;`, a long option as `~--name`, and `[[host]]` as `~[[host]]`. Otherwise the renderer drops the tilde, strikes the text through, or makes a link.
