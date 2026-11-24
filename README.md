# remote-approval

remote-approval lets you approve a root action on one machine by touching a security key on
another. A program on machine B asks for root through `pkexec`. A card appears on your own
machine, the seat, and you touch the key plugged in there. B checks the signature and lets the
action through.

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

1. Build: `cargo build --release`.
2. On a seat, write `~/.config/remote-approval/seat.toml` from the example below.
3. Run `target/release/remote-approval-install install --role seat`. Pass
   `--cards-plugin DIR` with the `auth-cards` plugin directory to link it into the Omarchy shell.
4. On a target, write `/etc/remote-approval/target.toml` from the example below.
5. Run `target/release/remote-approval-install install --role target`. The root step runs
   through `pkexec-queued`, and its dialog is named `APPROVE-install-target`.
6. Run `remote-approval-install doctor --role seat` or `--role target`. It reports each piece as
   ok or FAIL, and names any generated file that no longer matches its config.

`--config FILE` reads a config from another path. The old flags `--host`, `--key`, `--trusted`
and `--seats` are gone; use the config file.

## What the installer generates

Everything below is rewritten on each install. Do not edit it by hand.

- Seat: the managed block in `~/.ssh/config` and `~/.config/remote-approval/keys`. The block sits
  between the `remote-approval` marker lines. Nothing outside it is touched. A host block offers
  the public file of each login key whose `logins` name that host's `host`, and never an
  approval-only key.
- Target: `/etc/remote-approval/trusted` and `/etc/remote-approval/seats`.
- Each generated file starts with a comment that names the config it came from.

Uninstall removes the generated files and leaves both config files in place.

## Example: seat.toml

```toml
# Seat role: ~/.config/remote-approval/seat.toml

[[key]]
file = "~/.ssh/id_ed25519_sk_approval_a"   # key handle file
purposes = ["approval"]                     # signs only approval challenges

[[key]]
file = "~/.ssh/id_ed25519_sk_login_a"
purposes = ["login", "approval"]            # one key may do both
logins = ["root@server-a", "admin@server-b"] # user@host it may log in as

[[host]]
alias = "server-a-root"   # ssh alias
host = "server-a"         # name used in logins; defaults to the alias
forward = true            # also forward the seat socket here, for remote approval

[[host]]
alias = "server-b"
```

Each `logins` entry is `user@host`, and the host part is the `host` of a `[[host]]`. That is the destination name, and it defaults to the alias.
A key with `login` in `purposes` needs at least one entry.

## Example: target.toml

```toml
# Target role: /etc/remote-approval/target.toml (root-owned)

# Keys whose touch approves root actions on this machine.
trusted = [
  "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAABHNzaDo= approval-a",
]
seats = ["desk", "laptop"]   # seat names, for the seat choice
```
