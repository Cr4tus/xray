#!/bin/sh
# Builds the fixture pairs in a Linux container. Usage: tests/fixtures/build.sh
# Set PODMAN to the podman binary if it is not on PATH.
#
# The image is pinned by digest (the multi-architecture index of alpine:3.22).
# To update it: podman pull docker.io/library/alpine:3.22, read the digest with
# podman image inspect, and keep the one for which podman manifest inspect
# prints an image index. Then run ci/fixtures-check.sh. The clang and lld
# packages are not pinned; they come from the Alpine 3.22 repository.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
"${PODMAN:-podman}" run --rm -v "$here:/fixtures" docker.io/library/alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f \
    sh -c 'apk add -q clang lld && sh /fixtures/compile.sh'
