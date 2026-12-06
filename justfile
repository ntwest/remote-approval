set shell := ["sh", "-eu", "-c"]
set positional-arguments
set dotenv-load
set dotenv-filename := ".env.just"

default:
    @just --list --unsorted

# Gate for one crate: formatting, pedantic Clippy, tests.
check crate:
    scripts/with-build-scratch mise exec -- cargo fmt --all -- --check
    scripts/with-build-scratch mise exec -- cargo clippy -p "$1" --all-targets --locked -- -D warnings
    RUST_TEST_THREADS=1 scripts/with-build-scratch mise exec -- cargo test -p "$1" --locked

# Full local gate; dependency auditing remains a separate network operation.
check-all: format-check-config lint-config format-check-sh lint-sh format-check-rs lint-rs doc test docs-check agent-practice-sprawl

ci: check-all

format-check-rs:
    scripts/with-build-scratch mise exec -- cargo fmt --all -- --check

lint-rs:
    scripts/with-build-scratch mise exec -- cargo clippy --workspace --all-targets --locked -- -D warnings

doc:
    RUSTDOCFLAGS="-D warnings" scripts/with-build-scratch mise exec -- cargo doc --workspace --no-deps --locked

test:
    RUST_TEST_THREADS=1 scripts/with-build-scratch mise exec -- cargo test --workspace --locked

docs-check:
    scripts/with-build-scratch agent-practice-docs check --strict

agent-practice-sprawl *args:
    scripts/with-build-scratch agent-practice-sprawl check --no-update "$@"

# Network audit: fails on advisories; never suppress findings to keep a gate green.
deny:
    scripts/with-build-scratch mise exec -- cargo deny --locked check

# Remove completed marked temporary runs; retain compiler caches and existing target/.
clean:
    scripts/clean-build-scratch remote-approval

# Register environment copying for future worktrees; no pre-commit hook is installed.
install-worktree-hook:
    #!/bin/sh
    set -eu
    cmd='m=$(git worktree list --porcelain | sed -n "1s/^worktree //p"); f="$m/scripts/copy-build-scratch-env"; test ! -f "$f" || sh "$f"'
    git config --local hook.build-scratch-env.command "$cmd"
    git config --local --replace-all hook.build-scratch-env.event post-checkout

format-check-config: format-check-just-config format-check-toml-config

lint-config: lint-md-config lint-yaml-config lint-toml-config

format-check-just-config:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    IFS='
    '
    set -- $(git -c core.quotepath=off ls-files -- '*justfile' '*Justfile' '*.just')
    [ "$#" -gt 0 ] || { echo "no justfiles; skipping"; exit 0; }
    for f in "$@"; do just --unstable --fmt --check --justfile "$f"; done

format-check-toml-config:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    IFS='
    '
    set -- $(git -c core.quotepath=off ls-files -- '*.toml')
    [ "$#" -gt 0 ] || { echo "no TOML files; skipping"; exit 0; }
    command -v taplo >/dev/null || { echo "install taplo" >&2; exit 1; }
    taplo fmt --check "$@"

lint-toml-config:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    IFS='
    '
    set -- $(git -c core.quotepath=off ls-files -- '*.toml')
    [ "$#" -gt 0 ] || { echo "no TOML files; skipping"; exit 0; }
    command -v taplo >/dev/null || { echo "install taplo" >&2; exit 1; }
    taplo lint "$@"

lint-md-config:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    IFS='
    '
    set -- $(git -c core.quotepath=off ls-files -- '*.md')
    [ "$#" -gt 0 ] || { echo "no Markdown files; skipping"; exit 0; }
    command -v markdownlint-cli2 >/dev/null || { echo "install markdownlint-cli2" >&2; exit 1; }
    markdownlint-cli2 "$@"

lint-yaml-config:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    IFS='
    '
    set -- $(git -c core.quotepath=off ls-files -- '*.yml' '*.yaml')
    [ "$#" -gt 0 ] || { echo "no YAML files; skipping"; exit 0; }
    command -v yamllint >/dev/null || { echo "install yamllint" >&2; exit 1; }
    yamllint --strict "$@"

lint-sh:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    for t in shfmt shellcheck; do
        command -v "$t" >/dev/null || { echo "install $t" >&2; exit 1; }
    done
    IFS='
    '
    set -- $(git ls-files -z | xargs -0 -r shfmt -f)
    [ "$#" -gt 0 ] || { echo "lint-sh: no tracked shell scripts" >&2; exit 1; }
    shellcheck "$@"

format-check-sh:
    #!/bin/sh
    set -euf
    mise_env=$(mise env --shell bash)
    eval "$mise_env"
    command -v shfmt >/dev/null || { echo "install shfmt" >&2; exit 1; }
    IFS='
    '
    set -- $(git ls-files -z | xargs -0 -r shfmt -f)
    [ "$#" -gt 0 ] || { echo "format-check-sh: no tracked shell scripts" >&2; exit 1; }
    shfmt -d "$@"
