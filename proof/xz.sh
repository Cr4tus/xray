#!/bin/sh
# The xz case: liblzma 5.4 against the backdoored 5.6.1, with a clean 5.6 as a
# control. DOWNLOADS A BACKDOORED LIBRARY into the volume xray-work. It is only
# read: nothing loads or runs it, and every step that opens it has no network.
# Remove it afterwards with `podman volume rm xray-work`.
# Usage: proof/xz.sh OUTPUT_DIR    (after proof/fetch.sh)
set -eu
podman=${PODMAN:-podman}
out=$1
mkdir -p "$out"
alpine=docker.io/library/alpine:3.22
rust=docker.io/library/rust:1-slim-bookworm
mal=cgr.dev/chainguard/malcontent:latest
# name=Debian version of liblzma5, amd64
versions="5.4.5=5.4.5-0.3 5.6.1=5.6.1-1 control=5.6.2-2"

$podman run --rm -v xray-work:/w $alpine sh -c '
    set -e
    apk add -q jq curl binutils
    for pair in '"$versions"'; do
        name=${pair%%=*} version=${pair#*=}
        hash=$(curl -sSf "https://snapshot.debian.org/mr/binary/liblzma5/$version/binfiles?fileinfo=1" |
            jq -r ".result[] | select(.architecture==\"amd64\") | .hash")
        dir=/tmp/$name && mkdir -p $dir /w/xz/$name && cd $dir
        curl -sSf -o p.deb "https://snapshot.debian.org/file/$hash"
        ar x p.deb && tar -xf data.tar.* 
        cp "$(find . -type f -name "liblzma.so.5*" | head -1)" /w/xz/$name/liblzma.so.5
        echo "$name $version $(sha256sum /w/xz/$name/liblzma.so.5 | cut -c1-64)"
        # The byte pattern the public detection script looks for.
        if od -An -v -tx1 /w/xz/$name/liblzma.so.5 | tr -d " \n" |
            grep -q f30f1efa554889f54c89ce5389fb81e7000000804883ec28488954241848894c2410; then
            echo "$name: backdoor pattern PRESENT"
        else
            echo "$name: backdoor pattern absent"
        fi
    done' | tee "$out/files.txt"

for new in 5.6.1 control; do
    for format in text json; do
        $podman run --rm --network=none -v xray-work:/w:ro $rust /w/bin/xray diff \
            /w/xz/5.4.5/liblzma.so.5 /w/xz/$new/liblzma.so.5 --verbose --format $format \
            >"$out/$new.xray.$format"
    done
    $podman run --rm --network=none -v xray-work:/w:ro $mal \
        --min-risk any --min-file-risk any --format json \
        diff /w/xz/5.4.5/liblzma.so.5 /w/xz/$new/liblzma.so.5 >"$out/$new.mal.json" 2>/dev/null ||
        echo "malcontent failed on $new" >&2
done
