# Pictures of the request path

A touch on the seat approves a root action on the target. These pictures follow the code in this repository. Click a picture to open the next step.

`names.puml` holds the labels and is not a picture. Render a source from this directory with `plantuml -tpng` or `plantuml -tsvg`. The pages below show the PNG. The SVG is the same drawing.

## System

[context.puml](context.puml) is the system zoom. The picture opens the container zoom.

[![System zoom. The owner, polkit, OpenSSH, auth-cards, and the security key sit around remote-approval.](context.png)](container.png)

[SVG](context.svg)

## Containers

[container.puml](container.puml) is the container zoom. The picture opens the seat key service.

[![Container zoom. The target runs approval-record, approve-pam, session-agent, and approval-seat. The seat runs seat-agent-proxy and card-pin.](container.png)](component-seat_agent_proxy.png)

[SVG](container.svg). [Back to the system picture](context.png).

## Seat key service

[component-seat_agent_proxy.puml](component-seat_agent_proxy.puml) is the component zoom. The picture opens the approval flow.

[![Inside the seat key service: conn, queue, card, pin, and keyops.](component-seat_agent_proxy.png)](sequence-approval.png)

[SVG](component-seat_agent_proxy.svg). [Back to the container picture](container.png).

## Approval

[sequence-approval.puml](sequence-approval.puml) is one approval, from pkexec through the signature check. The picture opens the PIN check. That check runs first when the key requires a PIN.

[![Approval, from pkexec through the signature check.](sequence-approval.png)](sequence-pin.png)

[SVG](sequence-approval.svg)

## PIN

[sequence-pin.puml](sequence-pin.puml) is the PIN check before that touch. The picture returns to the approval flow. An accepted PIN continues into the sign that flow shows.

[![PIN check. The card fetches its text, the owner types a PIN, and the key checks it with no touch.](sequence-pin.png)](sequence-approval.png)

[SVG](sequence-pin.svg)

## Login

[sequence-login.puml](sequence-login.puml) is an onward login on the forwarded socket, and a login from the seat's own ssh. The picture returns to the seat key service.

[![Login. A forwarded login is host-bound. A local login takes the destination from the caller. An unverified caller with a PIN key gets FAILURE and no card.](sequence-login.png)](component-seat_agent_proxy.png)

[SVG](sequence-login.svg)

The seat signs through `libfido2`, the library that talks to the security key. The installer is not on these pictures.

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
