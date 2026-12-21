#!/bin/sh
# Lints the shell scripts and the GitHub workflows in Podman containers, so
# nothing has to be installed. Usage: ci/lint.sh
# Set PODMAN to the podman binary if it is not on PATH.
#
# To update an image, pull the new tag and use the digest of the image index:
#   podman pull <image>:<tag>
#   podman image inspect <image>:<tag> --format '{{.RepoDigests}}'
#   podman manifest inspect <image>@sha256:<digest> | head -3   # must say image.index
SHELLCHECK=docker.io/koalaman/shellcheck@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149 # v0.12.0
ACTIONLINT=docker.io/rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 # v1.7.12
ZIZMOR=ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 # v1.33.1
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
podman=${PODMAN:-podman}
command -v "$podman" >/dev/null 2>&1 || {
    echo "ci/lint.sh: podman not found. Install it or set PODMAN to its path." >&2
    exit 1
}
"$podman" info >/dev/null 2>&1 || {
    echo "ci/lint.sh: podman is not running. On macOS or Windows run 'podman machine start' first." >&2
    exit 1
}

run() {
    image=$1
    shift
    "$podman" run --rm -v "$root:/repo:ro" -w /repo "$image" "$@"
}

echo "==> shellcheck"
run "$SHELLCHECK" ci/check.sh ci/lint.sh ci/fixtures-check.sh ci/install-hooks.sh ci/hooks/pre-push \
    tests/fixtures/build.sh
echo "==> actionlint"
# actionlint looks for a .git directory, which a worktree does not have, so
# the files are named.
run "$ACTIONLINT" .github/workflows/ci.yml .github/workflows/nightly.yml
echo "==> zizmor"
run "$ZIZMOR" --offline --pedantic .github
echo "ci/lint.sh: all lints passed"
