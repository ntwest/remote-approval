# Gate for one crate: fmt, clippy pedantic, tests.
check crate:
    cargo fmt --check
    cargo clippy -p {{crate}} --all-targets -- -D warnings -W clippy::pedantic
    cargo test -p {{crate}}

# Gate for the whole workspace.
check-all:
    cargo fmt --check
    cargo clippy --workspace --all-targets -- -D warnings -W clippy::pedantic
    cargo test --workspace

# Growth check. Observe mode reports and does not fail the recipe.
sprawl *ARGS:
    /home/ntw/.claude/plugins/marketplaces/agent-plugins-local/plugins/sprawl/scripts/sprawl check {{ARGS}}
