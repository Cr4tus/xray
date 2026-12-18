#!/bin/sh
# Builds the fixture pairs in a Linux container. Usage: tests/fixtures/build.sh
# Set PODMAN to the podman binary if it is not on PATH.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
"${PODMAN:-podman}" run --rm -v "$here:/fixtures" docker.io/library/alpine:3.22 \
    sh -c 'apk add -q clang lld && sh /fixtures/compile.sh'
