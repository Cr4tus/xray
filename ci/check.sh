#!/bin/sh
# The merge gate: formatting, lints, tests and the fuzz crate type check.
#
#   ci/check.sh           run on this machine, with the installed Rust toolchain
#   ci/check.sh --linux   run the same steps in a Linux container with Podman
#
# CI runs this script unchanged, so what passes here is what the gate checks.
# Set PODMAN to the podman binary if it is not on PATH.
set -eu

# Pinned Rust image. The Rust version is pinned on purpose: a new Clippy adds
# lints, and a gate that changes with the toolchain breaks unrelated work. The
# GitHub workflows use the same version (RUST_VERSION in .github/workflows/ci.yml).
# To update it, pull the new tag and read the digest of the multi-architecture
# index, not of one platform:
#   podman pull docker.io/library/rust:1.100.1-slim-bookworm
#   podman image inspect docker.io/library/rust:1.100.1-slim-bookworm --format '{{.RepoDigests}}'
#   podman manifest inspect docker.io/library/rust@sha256:<digest> | head -3
# Use the digest for which the last command prints an image index.
IMAGE=docker.io/library/rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")

fail() {
    echo "ci/check.sh: $*" >&2
    exit 1
}

step() {
    echo "==> $*"
}

run_native() {
    cd "$root"
    step "cargo fmt"
    cargo fmt --all -- --check
    step "cargo clippy"
    cargo clippy --all-targets --all-features --locked -- -D warnings
    step "cargo test"
    cargo test --locked
    step "cargo check (fuzz crate)"
    if [ -n "${XRAY_CI_NO_CXX:-}" ]; then
        # libfuzzer-sys compiles C++ in its build script, and the slim image
        # has no C++ compiler. The native run covers this step.
        echo "skipped: no C++ compiler in this environment"
    else
        cargo check --manifest-path fuzz/Cargo.toml --locked
    fi
    echo "ci/check.sh: all checks passed"
}

run_linux() {
    podman=${PODMAN:-podman}
    command -v "$podman" >/dev/null 2>&1 ||
        fail "podman not found. Install it or set PODMAN to its path."
    "$podman" info >/dev/null 2>&1 ||
        fail "podman is not running. On macOS or Windows run 'podman machine start' first."
    # The toolchain lives in the image, so its volume is keyed by the digest:
    # a new image gets a fresh volume instead of a stale one.
    key=$(printf '%s' "$IMAGE" | sed 's/.*sha256://' | cut -c1-12)
    name=xray-ci-check-$$
    step "linux container ($IMAGE)"
    # The source is mounted read-only; build output goes to a named volume.
    "$podman" run --rm --name "$name" \
        -e CARGO_BUILD_JOBS=2 -e XRAY_CI_NO_CXX=1 -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=never \
        -v xray-ci-cargo:/usr/local/cargo/registry \
        -v "xray-ci-rustup-$key:/usr/local/rustup" \
        -v xray-ci-target:/target \
        -v "$root:/src:ro" -w /src \
        "$IMAGE" \
        sh -c 'rustup component add clippy rustfmt && sh ci/check.sh'
}

case "${1:-}" in
"") run_native ;;
--linux) run_linux ;;
*) fail "usage: ci/check.sh [--linux]" ;;
esac
