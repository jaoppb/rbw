set shell := ["bash", "-euo", "pipefail", "-c"]

# Recipes run only inside the flake devShell (`nix develop`, or direnv with `.envrc`), so local runs
# and CI use the same toolchain, pinned by flake.lock and rust-toolchain.toml. `eager` makes just
# evaluate this guard before any recipe, new ones included; `just --list` still works anywhere.
# flake.nix sets RBW_DEVSHELL.
eager _devshell := if env("RBW_DEVSHELL", "") == "" { error("run just inside the flake devShell: 'nix develop --command just <recipe>', or enter it with 'nix develop' or 'direnv allow'") } else { "" }

# Show the available recipes.
default:
    @just --list

# Install the git hooks.
setup:
    lefthook install

# Build all targets in debug mode.
build:
    cargo build --all-targets

# Build all targets in release mode.
release:
    cargo build --release --all-targets

# Format Rust and Markdown in place.
fmt:
    cargo fmt --all
    rumdl fmt .

# Fail if Rust or Markdown is not formatted.
fmt-check:
    cargo fmt --all --check
    rumdl check .

# Lint the workspace with Clippy; warnings are errors.
lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Build workspace documentation; warnings are errors.
doc-check:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Run the test suite.
test:
    RUST_BACKTRACE=1 cargo nextest run --workspace --all-features --no-tests=pass

# Fail on a banned crate, a disallowed license, an unknown source, or a duplicate crate version.
deny:
    cargo deny check bans licenses sources

# Fail on a RustSec advisory against a locked dependency (needs network).
deny-advisories:
    cargo deny check advisories

# Lint GitHub Actions workflows.
workflows-check:
    actionlint

# Audit GitHub Actions workflows (alias for workflows-check).
actions-check: workflows-check

# Run every check that needs no network.
check-offline: fmt-check lint doc-check deny test

# Run every check, including network-dependent audits.
check: check-offline deny-advisories

# Build the static Nix release package and verify static linking and completions.
build-release:
    #!/usr/bin/env bash
    set -euo pipefail
    out=$(nix build .#rbw --no-link --print-build-logs --print-out-paths)
    for bin in rbw rbw-agent; do
        file -b -L "$out/bin/$bin" | grep -qE '(statically|static-pie) linked' || {
            echo "$bin is not statically linked" >&2
            exit 1
        }
    done
    for comp in \
        share/bash-completion/completions/rbw \
        share/zsh/site-functions/_rbw \
        share/fish/vendor_completions.d/rbw.fish; do
        [ -s "$out/$comp" ] || {
            echo "rbw package lacks $comp" >&2
            exit 1
        }
    done

# Generate shell completions from the release binary.
completion: release
    mkdir -p target/release/completion
    ./target/release/rbw gen-completions bash > target/release/completion/bash
    ./target/release/rbw gen-completions zsh > target/release/completion/zsh
    ./target/release/rbw gen-completions fish > target/release/completion/fish

# Remove build and log artifacts.
clean:
    rm -rf *.log pkg
    cargo clean

# Audit the live GitHub repository settings, labels, and milestones against tools.toml.
repo-check:
    tools repo check

# Apply tools.toml to the live repository.
repo-sync:
    tools repo sync

# Audit open issues against the workflow rules (needs gh auth).
issues-check:
    tools issues check

# Fail when changes since `base` require a CHANGELOG.md update.
changelog-check base labels="":
    #!/usr/bin/env bash
    export BASE={{ quote(base) }} LABELS={{ quote(labels) }}
    set -euo pipefail
    tools changelog check --base "$BASE" --labels "$LABELS" --skip-label skip-changelog --changelog CHANGELOG.md --watch src/ --watch .github/workflows/

# Print the workspace version, its release tag, and whether origin has the tag (needs network).
release-check:
    tools release check

# Open a pull request that bumps the workspace version.
release-bump target *args:
    tools release bump {{ target }} {{ args }}
