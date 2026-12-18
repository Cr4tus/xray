#!/bin/sh
# Puts the library pairs and a Linux build of xray into the volume xray-work.
# The pairs are the newest packages of Alpine 3.20 (old) and 3.22 (new), so
# running this later can fetch different versions. Run from the project root.
set -eu
podman=${PODMAN:-podman}
for release in 3.20:old 3.22:new; do
    $podman run --rm -v xray-work:/w docker.io/library/alpine:${release%:*} sh -c '
        side='"${release#*:}"'
        mkdir -p /w/$side /w/out /tmp/p && cd /tmp/p && apk update -q
        apk fetch -q libcurl sqlite-libs libcrypto3 libssl3 zstd-libs zlib libexpat libxml2 \
            pcre2 libpng libarchive nghttp2-libs
        ls *.apk >/w/out/versions-$side.txt
        for f in *.apk; do tar -xzf "$f" 2>/dev/null; done
        for n in libcurl.so.4 libsqlite3.so.0 libcrypto.so.3 libssl.so.3 libzstd.so.1 libz.so.1 \
            libexpat.so.1 libxml2.so.2 libpcre2-8.so.0 libpng16.so.16 libarchive.so.13 \
            libnghttp2.so.14; do
            cp -L "$(find . -name "$n" | head -1)" /w/$side/
        done'
done
$podman run --rm -v "$PWD:/src:ro" -v xray-work:/w docker.io/library/rust:1-slim-bookworm sh -c '
    mkdir /build && cp -r /src/Cargo.toml /src/Cargo.lock /src/src /src/data /src/benches /build/
    cd /build && cargo build --quiet --release && mkdir -p /w/bin && cp target/release/xray /w/bin/'
