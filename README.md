---
kind: process
status: active
last_verified: 2026-12-05
---

# remote-approval

remote-approval lets you approve a root action on one machine by touching a security key on
another. A program on machine B asks for root through `pkexec`. A card appears on your own
machine, the seat, and you touch the key plugged in there. B checks the signature and lets the
action through.

## Pictures of the request path

[The architecture](docs/architecture/README.md) explains target approval, seat selection, the key
service, PIN entry, SSH logins, and installation. Each topic embeds SVG pictures beside the
behavior they explain and links its code and tests.

[The picture index](docs/diagrams/README.md) is the same set, one picture per section.

The [documentation workflow](AGENT-PRACTICE-DOCS.md) governs repository docs. Agent instructions
remain in [AGENTS.md](AGENTS.md), also available as [CLAUDE.md](CLAUDE.md).
The [current state](docs/context/current-state.md), [intent map](docs/context/intent-map.md), and
[decisions](docs/context/decisions.md) separate built behavior from unfinished work and history.

## Check the source

The supported compiler is Rust 1.99.1, matching the toolchain pin and workspace
`rust-version`. This is the release used for repository verification.
Run `mise install` for the exact tools in `mise.toml`, then `just ci` (also
available as `just check-all`) for Rust formatting, pedantic Clippy, rustdoc, workspace tests,
config and shell checks, strict docs checks, and non-updating sprawl checks.
Sprawl remains in observe mode: its findings are reported without blocking.
Run `just deny` separately for the network-dependent license, advisory, duplicate, and source
audit. It currently fails on dependency advisories; this branch does not upgrade dependencies.

An ignored `.env.just` can set `BUILD_SCRATCH_ROOT` to an existing writable scratch directory.
Use a short path such as `/mnt/scratch/ra5`: PIN tests create nested Unix sockets whose full
paths must fit the Linux 107-byte limit.
Cargo recipes then use checkout-specific compiler caches there and a private locked `TMPDIR`
for each run. Without that setting, Cargo and temporary-file defaults apply.
`just clean` removes only completed marked temporary runs for this project; it retains
compiler caches and existing `target/` directories. `just install-worktree-hook` registers
copying of the main checkout's ignored `.env.just` into future worktrees. It requires the
scratch-copy script and environment file to be present in that main checkout.

Card protocol tests
read `/mnt/work/projects/auth-cards/protocol/examples` by default; set `AUTH_CARDS_PROTOCOL`
for another checkout. The real auth-turn contract test is ignored by default and requires
`OMARCHY_AUTH_TURN` when explicitly selected. See
[integration limits](docs/architecture/installation-and-integration.md).

## Roles

A machine can play either role, or both.

**Seat.** The machine you sit at and where the security keys are plugged in. It shows the cards,
signs the challenges and forwards its agent socket to the target over SSH. Its config file is
`~/.config/remote-approval/seat.toml`. It lists the keys, what each may sign, and the SSH hosts.

**Target.** A machine whose root actions are approved from a seat. It runs `approve-pam` in its
`polkit-1` PAM file. Its config file is `/etc/remote-approval/target.toml`, owned by root, because
it decides who may approve root actions. It lists the trusted approval keys and the seat names.

## Install

Build the workspace, then run the installer from the build directory. Each step reads the role's
config file, so write that first.

1. Build: `cargo build --release --locked`.
2. On a seat, write `~/.config/remote-approval/seat.toml` from the example below.
3. Run `target/release/remote-approval-install install --role seat`. Pass
   `--cards-plugin DIR` with the `auth-cards` plugin directory to link it into the Omarchy shell.
4. On a target, write `/etc/remote-approval/target.toml` from the example below.
5. Run `target/release/remote-approval-install install --role target`. The root step runs
   through `pkexec-queued`, and its dialog is named `APPROVE-install-target`.
6. Run `remote-approval-install doctor --role seat` or `--role target`. It reports each piece as
   ok, FAIL, warn, or ?? when it cannot inspect a piece, and names generated files that no longer
   match their config. On a seat it
   also warns of a `logins` host that no entry in `~/.ssh/known_hosts` names; a hashed entry
   cannot be read, so a host named only by one is warned of too.

`--config FILE` reads a config from another path. The old flags `--host`, `--key`, `--trusted`
and `--seats` are gone; use the config file.

A seat install stops a running key service, starts its two sockets, and only then removes the
stock `ssh-agent` an older install ran. A step that fails stops the install with the command
named, and leaves the older agent in place.

## Roll back a seat

There is no second signer kept running alongside. To go back to the build before the key
service, commit `7abb6b8`:

1. Run this build's `remote-approval-install uninstall --role seat`. It stops and removes the
   key service and its two socket units, which the older build does not know about.
   `seat.toml` stays.
2. Check out `7abb6b8`, build it, and run its installer with the old flags:
   `install --role seat --host ALIAS --key HANDLE`, once per host and key, plus
   `--cards-plugin DIR`. That brings back its stock agent and its own proxy.

## What the installer generates

Everything below is rewritten on each install. Do not edit it by hand.

- Seat: the managed block in `~/.ssh/config`. The block sits between the `remote-approval`
  marker lines. Nothing outside it is touched. A host block offers the public file of each
  login key whose `logins` name that host's `host`, and never an approval-only key. The key
  service reads `seat.toml` itself; the key list an older install wrote,
  `~/.config/remote-approval/keys`, is removed.
- Target: `/etc/remote-approval/trusted` and `/etc/remote-approval/seats`.
- Each generated file starts with a comment that names the config it came from.

Uninstall removes the generated files and leaves both config files in place.

## Example: seat.toml

```toml
# Seat role: ~/.config/remote-approval/seat.toml

[card_wait]           # optional, reloaded on SIGHUP
touch_secs = 20      # default 20, valid from 1 through 29
pin_secs = 45        # default 45, positive whole seconds

[[security_key]]
name = "ntw-nano-a"                         # 1-32 letters, digits, - or _; the cards say it
maker = "Yubico"                            # optional
model = "YubiKey 5 Nano (USB-A)"            # optional
serial = 12345678                           # optional

[[key]]
file = "~/.ssh/id_ed25519_sk_approval_a"   # key handle file
purposes = ["approval"]                     # signs only approval challenges

[[key]]
file = "~/.ssh/id_ed25519_sk_login_a"
on = "ntw-nano-a"                           # the security_key it lives on; optional
purposes = ["login", "approval"]            # one key may do both
logins = ["root@server-a", "admin@server-b"] # user@host it may log in as

[[key]]
file = "~/.ssh/id_ed25519_sk_login_pin_a"   # a key that needs the PIN (verify-required)
found_by = "~/.ssh/id_ed25519_sk_approval_a" # touch key on the same security key; finds it
purposes = ["login"]
logins = ["root@server-b"]

[[host]]
alias = "server-a-root"   # ssh alias
host = "server-a"         # name used in logins: the name ssh records in known_hosts for
                          # this host (its HostName or HostKeyAlias); defaults to the alias
forward = true            # also forward the seat socket here, for remote approval

[[host]]
alias = "server-b"
```

Each `logins` entry is `user@host`. The host part is the name ssh records in
`~/.ssh/known_hosts` for that host: its `HostName`, or its `HostKeyAlias`. Write the same name as
the `host` of its `[[host]]`, which defaults to the alias. A login is allowed when any name the
destination's host key has in `known_hosts` matches. A key with `login` in `purposes` needs at
least one entry.

A `[[security_key]]` describes one physical key once. `name` is required and unique: 1 to 32
ASCII letters, digits, `-` or `_`. `maker` and `model` are optional free text of 1 to 64
printable characters, and `serial` is an optional whole number. A `[[key]]` whose `on` names a
security key gets one "Security key" row on its card, such as
`ntw-nano-a · Yubico YubiKey 5 Nano (USB-A) · serial 12345678`, in place of the Key row, and the
card names the key in its status line. A key without `on` keeps the Key row. An `on` that names
no `[[security_key]]` is refused.

A key that needs the PIN (`verify-required`) hides itself from the question the service asks
each plugged security key, so it must name `found_by`: the handle file of a touch key enrolled on
the same security key. The service finds the device through that touch key, then signs with the
PIN key there. A touch key needs no `found_by`; the service refuses to start on a PIN key
without one, or when `found_by` names a PIN key. `fido-probe` shows the result per key.

## Example: target.toml

```toml
# Target role: /etc/remote-approval/target.toml (root-owned)

# Keys whose touch approves root actions on this machine.
trusted = [
  "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAABHNzaDo= approval-a",
]
seats = ["desk", "laptop"]   # seat names, for the seat choice
```
