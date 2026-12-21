#!/bin/sh
# Rebuilds the test fixtures in a temporary copy and compares them with the
# committed binaries in tests/fixtures/bin. Usage: ci/fixtures-check.sh
# Set PODMAN to the podman binary if it is not on PATH.
#
# compile.sh deletes tests/fixtures/bin before it builds, so this script never
# builds in place.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
podman=${PODMAN:-podman}
command -v "$podman" >/dev/null 2>&1 || {
    echo "ci/fixtures-check.sh: podman not found. Install it or set PODMAN to its path." >&2
    exit 1
}
"$podman" info >/dev/null 2>&1 || {
    echo "ci/fixtures-check.sh: podman is not running. On macOS or Windows run 'podman machine start' first." >&2
    exit 1
}

work=$(mktemp -d "${TMPDIR:-/tmp}/xray-fixtures.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/fixtures"
cp -R "$root/tests/fixtures/src" "$root/tests/fixtures/build.sh" "$root/tests/fixtures/compile.sh" "$work/fixtures/"

echo "==> rebuilding the fixtures in a container"
PODMAN=$podman sh "$work/fixtures/build.sh"

echo "==> comparing with tests/fixtures/bin"
if diff -r "$root/tests/fixtures/bin" "$work/fixtures/bin"; then
    echo "ci/fixtures-check.sh: the committed fixtures match a fresh build"
    exit 0
fi

echo "ci/fixtures-check.sh: the committed fixtures differ from a fresh build" >&2
image=$(sed -n 's|.*\(docker\.io/library/alpine[^ ]*\).*|\1|p' "$root/tests/fixtures/build.sh" | head -n 1)
echo "image: $image" >&2
"$podman" run --rm "$image" sh -c 'apk add -q clang >/dev/null && clang --version | head -n 1' >&2 || true
exit 1
