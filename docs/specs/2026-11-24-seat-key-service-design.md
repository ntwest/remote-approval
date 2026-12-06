# Seat key service: every security-key signature through one program, PINs straight to the key

Date: 2026-11-24. Status: built. Installed on all three seats (main, Legion, Asus) since 28 November
2026; marked built on 2026-12-05. Moved here from omarchy-auth-prompts on 2026-12-05.
Related: [the remote approval design](2026-11-22-remote-approval-design.md), which this changes in
its seat role.

## Why

The rule this design makes true: **a security key's PIN goes from the card to the key service and
on to the key, and the service gives it to nothing else.** No ssh, askpass or requester ever
receives it.

On 2026-11-24 an agent ran the installed askpass from a shell with a made-up PIN prompt. The real
PIN card opened, marked "UNVERIFIED SSH PROMPT", and the answer went into the agent's output, not
to any key. The askpass works this way by design: OpenSSH's askpass hook returns the typed answer
to whatever program ran it. For a server password or a key file passphrase that is correct, since
ssh needs those itself. For a security key's PIN it is wrong, because only the key needs the PIN.
Any program running as the owner can start the askpass and ask for one. Even a real `ssh` can be
told to hand the PIN to code of the caller's choosing (`-o SecurityKeyProvider=…`).

The owner also chose to move touch-only signing onto the same program, so one place decides who
may use a key.

This is part of the new system (remote approval and its seat role), built beside the frozen old
one. It neither extends nor depends on the old system's askpass, privilege signer or seat
delegation path. Those retire with the old system and are not changed here.

## Goals

- One program on the seat, the key service, does every security-key signature for SSH: the
  seat's own logins and forwarded requests such as remote approvals.
- A PIN travels card → key service → key, over the key's encrypted PIN exchange, CTAP2 ClientPIN,
  which libfido2 runs. The service never returns, stores or logs the PIN, and wipes its buffer
  after use.
- Every signature waits for its turn in the auth-turn queue and shows a card that names who asked.
- Escape or a withdrawn request stops the key waiting, with CTAPHID_CANCEL where the key honours
  it.
- Anyone can set it up from a documented config file per role, with nothing specific to the
  owner in the code. See "Configuration".

## Non-goals

- pkexec and sudo on the seat. They use `pam_u2f` as root, touch only, with no PIN, and stay as
  they are. If a PIN is ever turned on for them, it comes through approve-pam asking the key
  service. That is a later design.
- Passwords and key file passphrases. ssh needs those itself; they are not security-key PINs.
- New key enrollment. The service uses the credentials already enrolled.
- Signing other than SSH logins and approval challenges, such as git commit signing. The service
  refuses it, as the proxy does today.
- The old system: its askpass, the remote-privilege seat signer and the seat delegation path. They
  stay frozen as they are and retire with the old system. No interim change to the askpass.
- Fingerprint (bio) authentication. A key with fingerprints enrolled is used with its PIN.

## Anti-goals

These would make it a failure even if it worked:

- A PIN handed to any process other than the card, its `card-pin` helper and the key service, or
  written to a file, a log, an environment variable or a command line.
- A PIN cache. Each signature asks again.
- A key reachable without a card. The service has no silent path.
- The seat's ordinary SSH logins getting s## Where the PIN can still be

The PIN protects a lost or stolen key: someone holding only the key cannot use it. It does not
protect against software running as the owner, and nothing in this design tries to. Every other
place the owner types this PIN has the same limit: Brave's WebAuthn dialog, `ssh-keygen -K`,
`ykman`, `fido2-token` and ssh's own `ssh-sk-helper` pipe all take it in processes running as the
owner. Against such software the key's touch remains the limit: nothing signs without a finger on
the key.

The PIN sits in memory for a moment in three places, all running as the owner, because the key has
no keyboard:

- **The desktop shell**, where the card's text field lives. QML strings cannot be wiped. The card
  clears its field when it sends, which drops the reference but does not erase the memory.
- **The pipe into `card-pin`.** The shell writes the PIN to the helper's stdin. Any owner process
  can open that pipe through the shell's own `/proc/<pid>/fd` entry and read the PIN first; a test
  while building confirmed it. The helper makes itself non-dumpable and reads the pipe at once,
  which closes only its own end. Found while building and accepted: closing the shell's end would
  take the PIN prompt out of the owner's session, for no gain over the other PIN prompts above.
- **The key service** and libfido2 inside it. libfido2 copies the PIN while it computes the PIN
  hash. The service keeps its copy in an `mlock`ed buffer and wipes it after the call.

The service also sets `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`, and its unit uses
`NoNewPrivileges=yes` and `LockPersonality=yes`, so no core dump holds the PIN. Arch's default Yama
`ptrace_scope=1` stops another owner process from reading the shell's or the service's memory
unless it is their parent. `ProtectProc=invisible` was dropped while building: systemd does not
support it in user units, and it would hide nothing extra here.

 it would hide nothing extra here.

## How it works today

- **The seat's own SSH logins.** ssh signs with its built-in security-key code (`ssh-sk-helper`
  and libfido2). For a touch key, the askpass shows a touch notice. For a PIN key, ssh runs the
  askpass with "Enter PIN for …", the card returns the PIN to ssh as text, and ssh hands it to
  libfido2. The PIN keys are the root routes: `id_ed25519_sk_ntw_040x`, `id_ed25519_sk_yk1` and
  `id_ed25519_sk_yk2`. `Match … exec yk-has-cred` blocks in `~/.ssh/config` offer only the
  plugged key. `auth-turn ssh-gate`, run from a `Match exec` block, takes the turn and records
  the ssh, which is how the card names the destination.
  **Exception:** the managed `remote-approval` block at the top of `~/.ssh/config` already sets
  `IdentityAgent` and `ForwardAgent` to `seat.sock` for `Host laptop omarchy-legion-laptop`, so
  logins to the Legion already sign through `seat-agent-proxy`.
- **Forwarded requests.** `seat-agent-proxy` (remote-approval workspace) sits in front of a stock
  `ssh-agent` holding only the touch keys. The stock agent refuses `verify-required` keys
  outright, so PIN keys cannot go this way. It also cannot stop a key that is waiting for a touch,
  and answers nothing else while one waits. `signer.rs` works around both with the held-key rules.
- **The old system's remote-privilege seat signer** (frozen, retires with the old system).
  `privilege/native/seat_hardware_signer.cpp`, a root seat service, signs SSHSIG approval records
  with PIN keys. It passes the PIN through a pipe to `/usr/lib/ssh/ssh-sk-helper`. Its
  `privilege-connection` masters log in with key 0407.
- **The old system's seat delegation path** (frozen; the owner chose to retire it).
  It is `ssh-seat-session`, `ssh-seat-job` and `ssh-seat-remote`, with a patched OpenSSH agent per
  job: destinations pinned, a signature budget, a 600-second expiry, no root. Its PIN mode goes
  through `pin_exchange` (`lib/seat_context.py`) and the askpass. Its physical-key test matrix
  (`plans/ssh-seat-signing-live-validation.md`) is still pending.
- **A timed-out touch** makes ssh ask for a PIN even for a touch-only key. The old askpass has
  refused that prompt since b7bb579. With the key service, ssh never asks.

## Approaches

1. **Our own Rust service calling libfido2**, the C library OpenSSH uses. **Chosen.** The key
   code is proven on these YubiKeys. The cost is a small `unsafe` binding and building the SSH
   signature from the key's answer.
2. **The same service on a pure-Rust key library** (`authenticator`, `ctap-hid-fido2`). No C, but
   nobody has checked their PIN exchange against these keys.
3. **Dropped:** feeding the PIN to OpenSSH's own tools (`ssh-agent`, `ssh-sk-helper`,
   `ssh-keygen -Y`). Each would take the PIN through a pipe or the askpass. Also dropped: a
   `SecurityKeyProvider` library loaded into ssh, which puts our code and the PIN inside every ssh.

## Design

### The key service is seat-agent-proxy, grown

The key service is `seat-agent-proxy`, extended, not a second program. It already has the
pieces a signature needs: request classification (`classify`), connection binds, the lock check,
limits, the auth-turn queue, the card and withdrawn-request handling. What changes:

- **It talks to the keys itself.** The stock `ssh-agent` goes away. A new crate, `fido`, wraps
  libfido2 behind a small safe interface. All `unsafe` code lives there, each block with a
  `// SAFETY:` comment. The rest of the service sees a trait, with the working name
  `Authenticator`, so that its tests run against a fake key.
- **It has two front doors.** The forwarded socket stays as it is. A new local socket, 0600 in the
  owner's runtime directory, serves the seat's own ssh. Both speak the ssh-agent protocol, so ssh
  needs no change beyond config.
- **It holds key handles, not secrets.** It loads the security-key files named in the seat config
  (handle, application, flags, public key) and reloads them on `SIGHUP`. Each key says what it may
  sign. See "Configuration" and "Which keys each socket offers".
- **It is always there.** systemd starts it by socket activation for both sockets, with
  `Restart=on-failure`. If it dies mid-signature, the request gets a failure answer when the
  connection closes. ssh then reports "agent refused operation" and the login fails. The next try
  starts a fresh service, which reads the seat config again.

### Configuration

Each role has one config file. The installer generates everything else from it, and `doctor`
reports anything that has drifted. Generated files say so in a first-line comment and are
rewritten on each install; nobody edits them.

- **Seat role: `~/.config/remote-approval/seat.toml`,** owned by the person who sits at the seat.
  It lists the keys and the SSH hosts:

  ```toml
  [[key]]
  file = "~/.ssh/id_ed25519_sk_approval_a"   # key handle file
  purposes = ["approval"]                     # signs only approval challenges

  [[key]]
  file = "~/.ssh/id_ed25519_sk_root_a"
  purposes = ["login", "approval"]            # one key may do both
  logins = ["root@basement", "root@legion"]   # user@host it may log in as

  [[host]]
  alias = "basement-root"   # ssh alias; the installer writes its managed ssh block
  forward = true            # also forward the seat socket here, for remote approval
  ```

  From it the installer generates the managed `~/.ssh/config` block, the user units and the
  card plugin link. The service reads it directly. `logins` replaces the per-host key sets the
  owner's hand-written `yk-has-cred` blocks express today. A `user@host` there is matched against
  the login's user and the destination's name: the `known_hosts` name of a verified host key, or
  the reported host for a plain `publickey` login.
- **Target role: `/etc/remote-approval/target.toml`,** root-owned, because it decides who may
  approve root actions on that machine:

  ```toml
  trusted = ["sk-ssh-ed25519@openssh.com AAAA… approval-a"]   # keys whose touch approves
  seats = ["main", "legion"]                                  # seat names, for the seat choice
  ```

  It replaces the installer's `--trusted` and `--seats` flags. The installer generates
  `/etc/remote-approval/trusted` and `/etc/remote-approval/seats` from it.
- **Nothing owner-specific in the code.** The card plugin id `ntw.auth-cards` becomes
  `remote-approval.auth-cards`. The repo gains a README with an install guide and an example of
  each config file.
- **The installer writes only its managed block** in `~/.ssh/config`, never text outside it. Moving
  the owner's existing hand-written `yk-has-cred` blocks out of the way is a one-time step of the
  rollout, done by hand with a backup.

### Which keys each socket offers

The owner decided on 2026-11-24:

- **Both sockets offer every login key, touch and PIN,** limited to each key's `logins` in the
  seat config. These are the per-host sets the `yk-has-cred` blocks express today, for example
  0406, 0407 and 0408 for root on the basement. The forwarded socket also offers the
  `id_ed25519_sk_ntw_approval_touch_040x` approval keys.
- **Root logins through a hop are allowed.** Each still needs the card on the seat, the PIN and a
  touch. The card names the first hop and the destination, and says that the hop will control the
  resulting session.
- **Purpose:** each key signs only what its `purposes` list allows: `login`, `approval` or both.
  Both is safe because the two kinds of signed data cannot be mistaken for each other: an
  approval is over the target's own challenge, with `approval-msg`'s header and a fresh nonce,
  and a login is over SSH's userauth data. A key's touch and PIN settings belong to the credential,
  so a PIN key used for approvals asks for its PIN on every approval.

### One signature, step by step

1. A request arrives on either socket. The service checks that the key is allowed on this
   socket and for this purpose, then classifies the request:
   - **Forwarded socket:** a host-bound SSH login (`publickey-hostbound-v00@openssh.com`, as in
     slice 10) or an approval challenge. Everything else is refused.
   - **Local socket:** a host-bound login, whose destination comes from the verified session-bind,
     or a plain `publickey` login, whose destination comes from the caller's ssh command line and
     is shown as reported, not verified.
2. It identifies the requester.
   - **Local socket:** it reads the peer's pid and start time from `SO_PEERCRED`. It checks that
     `/proc/<pid>/exe` is `/usr/bin/ssh` and that the pid has not exited. A peer that is not ssh
     is shown as "unverified caller", and its PIN-key requests are refused outright. An ssh
     started with `SecurityKeyProvider`, `PKCS11Provider`, `ProxyCommand` or `-F` on its command
     line, or with any `LD_` variable in its environment, is treated as unverified. Accepted
     limits: an override set in `~/.ssh/config`, a process that connects and then starts ssh, and
     a debugger attached by the same user all pass this check.
   - **Destination for a plain `publickey` login:** the host as typed. If it is a `[[host]]`
     alias, it is matched against `logins` as that entry's `host`.
   - **Forwarded socket:** the requester is the first hop, as today.
3. It waits for a turn in the auth-turn queue and checks the seat is unlocked.
4. It checks the key is plugged in, before any card. For each plugged device it asks whether the
   device holds the credential, without a touch or a PIN: an assertion with user presence off and
   no PIN, limited to 2 s. If none does, it refuses and gives up the turn, so ssh moves on to the
   host's next key with no card. A device already signing for this service is not asked again; it
   counts as holding the key if its last check found it. The plan's first live test confirms the
   probe needs no PIN on these keys (see "Testing"). If a key demands one, the probe compares the
   key's stored credential id instead. Changed while building: the probe runs after the turn, not
   before, so it never reaches a key while a pkexec touch may be waiting (see "Contention").
5. It shows the card: who asked, the destination and user, and what is needed. For a touch key
   that is "touch the key". For a PIN key the card asks for the PIN first, then the touch.
6. For a PIN key, the card sends the PIN over the card channel, described below. The service calls
   libfido2 with it, first to check the PIN alone and then to sign. The check reads the key's
   credential-management metadata, which needs a valid PIN token and no touch. The card stays on
   "Checking the PIN" until the key accepts the PIN, and shows the touch state only after that, so
   a wrong PIN never flashes the key. A key without credential management answers "unsupported";
   the service then skips the check and signs, as before. In both calls libfido2 runs ClientPIN:
   it agrees a shared secret with the key and sends only the encrypted PIN hash. The service wipes
   its buffer as soon as the last call returns.
7. The owner touches the key. The service builds the SSH security-key signature (signature, flags,
   counter) and answers the request.
8. **Escape, a withdrawn request or the deadline:** the service calls `fido_dev_cancel`, which
   sends CTAPHID_CANCEL, and answers with a refusal. The device stays open and locked to this
   signature until the libfido2 call returns, so the next request never meets a stale wait. A
   key that keeps waiting after the cancel is tracked as held, as `signer.rs` does today. The next
   signature on that device waits until the key lets go, and its card says the key is held.

One signature runs per device at a time. Requests behind it show as queued, as today.

### PIN failures

| Key's answer | Card | Outcome |
|---|---|---|
| Wrong PIN, tries left | "Wrong PIN, N tries left" | Ask again within the same deadline |
| Wrong PIN, one try left | "Wrong PIN. One try left: a wrong PIN now blocks the key" | Ask again |
| Three wrong in a row (PIN_AUTH_BLOCKED) | "Unplug and replug the key to try again" | Refuse |
| No tries left (PIN_BLOCKED) | "This key's PIN is blocked. Only a FIDO reset, which erases its credentials, unblocks it." | Refuse, no retry |
| No PIN set on a PIN key | "This key has no PIN set" | Refuse |

The service never retries a PIN by itself. Tries left come from `fido_dev_get_retry_count`
before the card first asks.

### The card channel

The PIN goes from the card to the key service directly, never through the requester. Both ends
check each other:

- The service opens a private socket per card, 0600 in a 0700 directory in the runtime dir, and
  passes its path in the summon. The summon never names the program that talks to that socket:
  the card always runs the installed `card-pin` helper, from a path it works out itself.
- **The card checks the service.** Any owner process can summon a card, which is how the
  2026-11-24 leak happened. So before it shows a PIN field, the card connects to that socket and
  checks the peer with `SO_PEERCRED`. The peer must have the owner uid and be the main pid of the
  running key service unit, as systemd reports it. The service is not dumpable, so other
  processes cannot read its `/proc/<pid>/exe`; that check was dropped while building. The
  card's text (who asked, the destination) comes from the service over that checked socket, not
  from the summon. A summon whose socket fails the check shows no PIN field and logs the attempt.
- **The service checks the card.** It accepts the PIN only from a process of the owner's uid
  whose name (`comm` in `/proc/<pid>/stat`) is exactly `card-pin` and whose parent is the running
  desktop shell (the shell's pid and start time), and only while that card is open. One PIN per
  card. The helper is not checked by its program file: it makes itself non-dumpable, so the kernel
  hides its `/proc/<pid>/exe`, while its name stays readable. A process can set its own name, so
  the name and parent narrow who may connect; the PIN's protection is the owner-uid and shell
  checks, as before.
- The PIN is a fixed-size buffer, read once and wiped after the libfido2 call.

The `auth-cards` plugin gets a PIN mode for this card; the touch and approval modes stay.

### Who uses it

- **The seat's own SSH logins.** For hosts that use security keys, a managed block in
  `~/.ssh/config`, generated from the seat config's `[[host]]` entries, sets `IdentityAgent` to the
  local socket and `IdentityFile` to the public key files, with `IdentitiesOnly yes`. The
  remote-approval installer owns this block, as it already owns the `laptop` block. Its
  `laptop` block switches from `seat.sock` to the local socket for `IdentityAgent` and keeps
  `ForwardAgent seat.sock`. The installer never edits the shared
  `~/machine-configuration-common/ssh/basement-git.conf`. The service takes the auth-turn itself,
  so these hosts get `Tag no-auth-turn`, and the frozen watchdog must accept the service's turn,
  as it does the proxy's today.
- **Forwarded requests and remote approvals.** Unchanged from the requester's side.
- **Once a host uses the service, ssh never prompts for that host's key.** No askpass, PIN or touch
  notice from ssh is involved; the service's card is the only prompt.

### Contention

- libfido2 locks a device while it uses it, and `pam_u2f` uses libfido2 too, so the service and a
  local pkexec cannot talk to one key at once. The auth-turn queue keeps their cards in order.
- No libfido2 tool runs while a pkexec may be waiting. That rule still holds for agents and
  tests.

## Testing

- **First, live, read-only:** the no-PIN, no-touch credential probe against each enrolled key
  (touch keys, PIN keys, approval keys), with no pkexec waiting. Its result decides step 3.
- **Without a key:** the fake `Authenticator` covers turn order, the PIN failure table, cancel,
  a key that ignores cancel, withdrawn requests, two devices with one holding the credential, an
  unplugged key refused with no turn, and listing while busy. The SSH signature format is checked
  against a software key and verified by OpenSSH, using a test `sshd` on localhost, as the
  remote-approval tests already do.
- **Callers:** a non-ssh peer, an ssh with `SecurityKeyProvider` on its command line, and a key
  used on the wrong socket or for the wrong purpose are all refused.
- **The card channel:** a forged summon never gets a PIN; a wrong peer, a closed card, an
  oversized PIN and a second PIN on one card are refused. The PIN never appears in logs or the
  journal, and the service is not dumpable.
- **Live on main, then the Legion**, with no pkexec waiting: a touch login, a PIN login as root,
  a wrong PIN, Escape during the touch (the key stops waiting), two keys plugged, the service
  killed mid-login and restarted, a remote approval, and a host without host-bound userauth.

## Rollout

Seat machines only: main first, then the Legion. The owner's current setup is written into a
`seat.toml` and `target.toml` per machine first. Hosts are added to `seat.toml` one at a time, and
each host's hand-written `yk-has-cred` blocks are moved out of `~/.ssh/config` by hand, with a
backup, when it switches. The old path stays usable for the other hosts until each is checked
live. Rollback removes the host from `seat.toml`, puts its blocks back from the backup and, for the
last host, starts the stock agent again.

## Left to the builder

- The libfido2 binding: bindgen output or hand-written declarations for the handful of calls
  used.
- Crate and socket names, and the card channel's message fields.
- Whether the local socket shares the forwarded socket's connection code or gets its own module.
