#!/bin/sh
# Runs xray and malcontent on the same library updates, in containers.
# Usage: proof/pairs.sh OUTPUT_DIR    (set PODMAN if podman is not on PATH)
# Expects the volume made by proof/fetch.sh.
set -eu
podman=${PODMAN:-podman}
out=$1
mkdir -p "$out"
rust=docker.io/library/rust:1-slim-bookworm
mal=cgr.dev/chainguard/malcontent:latest
libs=$($podman run --rm --network=none -v xray-work:/w:ro $rust ls /w/new)

for lib in $libs; do
    for mode in filtered raw; do
        flag=""
        [ $mode = raw ] && flag=--no-noise-filter
        $podman run --rm --network=none -v xray-work:/w:ro $rust \
            /w/bin/xray diff "/w/old/$lib" "/w/new/$lib" --format json $flag >"$out/$lib.$mode.json"
    done
    # One at a time: two scans together can run the VM out of memory.
    $podman run --rm --network=none -v xray-work:/w:ro $mal \
        --format json diff "/w/old/$lib" "/w/new/$lib" >"$out/$lib.mal.json" 2>/dev/null ||
        echo "malcontent failed on $lib" >&2
    $podman run --rm --network=none -v xray-work:/w:ro $mal \
        --min-risk any --min-file-risk any --format json \
        diff "/w/old/$lib" "/w/new/$lib" >"$out/$lib.mal-all.json" 2>/dev/null ||
        echo "malcontent (all levels) failed on $lib" >&2
done
