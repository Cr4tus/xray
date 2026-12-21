#!/bin/sh
# Runs inside the container. Each case is a pair: `new` adds one thing to `old`.
set -eu
src=/fixtures/src
rm -rf /fixtures/bin

# build ARCH CASE SIDE SOURCE [extra clang or linker flags]
build() {
    arch=$1 dir=/fixtures/bin/$1/$2 side=$3 source=$4
    shift 4
    mkdir -p "$dir"
    clang --target="$arch-linux-gnu" -fuse-ld=lld -nostdlib -fPIC -O1 -fno-builtin \
        -fno-stack-protector -shared -Wl,--build-id=sha1 -Wl,-z,now -Wl,-z,noexecstack \
        -o "$dir/$side" "$src/$source" "$@"
}

build_arch() {
    arch=$1
    for case in url ip path env command network process filesystem privileges \
        dlopen mprotect initarray ifunc rebuild sinks; do
        build $arch $case old $case.c
        build $arch $case new $case.c -DNEW
    done

    # An existing export newly reaches imports the old file already had.
    build $arch newreach old newreach.c
    build $arch newreach new newreach.c -DNEW
    build $arch newreach-stripped old newreach.c -Wl,-s
    build $arch newreach-stripped new newreach.c -DNEW -Wl,-s
    # Most exports newly reach `write`, as when an error path is added.
    build $arch widereach old widereach.c
    build $arch widereach new widereach.c -DNEW
    # Only compiler flags differ, so no export reaches anything new.
    build $arch flagsonly old newreach.c -DNEW
    build $arch flagsonly new newreach.c -DNEW -O2 -fstack-protector-all

    # The addition of `initarray`, at different addresses.
    build $arch moved old initarray.c
    build $arch moved new initarray.c -DNEW -DPADDING

    build $arch syscall old syscall.c
    build $arch syscall new syscall.c -DNEW
    build $arch writable old writable.c
    build $arch writable new writable.c -DNEW

    # 8 KiB of repeatable pseudo-random bytes, standing in for packed data.
    awk 'BEGIN { x = 1; for (i = 0; i < 8192; i++) { x = (x * 75 + 74) % 65537; printf "%d,\n", int(x / 256) % 256 } }' >/tmp/$arch.blob
    mkdir -p /tmp/$arch && mv /tmp/$arch.blob /tmp/$arch/blob.inc
    build $arch packed old packed.c -I/tmp/$arch
    build $arch packed new packed.c -I/tmp/$arch -DNEW

    build $arch noheaders old url.c
    build $arch noheaders new url.c -DNEW -Wl,-z,nosectionheader

    mkdir -p /fixtures/bin/$arch/static
    clang --target="$arch-linux-gnu" -fuse-ld=lld -nostdlib -fPIE -pie -O1 \
        -Wl,--dynamic-linker=/lib/ld.so -Wl,-z,now -Wl,-z,noexecstack \
        -o /fixtures/bin/$arch/static/old "$src/static.c"
    clang --target="$arch-linux-gnu" -fuse-ld=lld -nostdlib -static -O1 \
        -Wl,-z,now -Wl,-z,noexecstack -o /fixtures/bin/$arch/static/new "$src/static.c"

    build $arch reach old reach.c
    build $arch reach new reach.c -DNEW
    build $arch reach-stripped old reach.c -Wl,-s
    build $arch reach-stripped new reach.c -DNEW -Wl,-s
    # Calls through the global table, without linkage stubs.
    build $arch reach-noplt old reach.c -fno-plt
    build $arch reach-noplt new reach.c -DNEW -fno-plt

    build $arch initarray-stripped old initarray.c -Wl,-s
    build $arch initarray-stripped new initarray.c -DNEW -Wl,-s

    # Same source, code moved: nothing may be reported.
    build $arch nochange old base.c
    build $arch nochange new base.c -DPADDING

    stub=/tmp/$arch/libextra.so
    mkdir -p /tmp/$arch
    clang --target="$arch-linux-gnu" -fuse-ld=lld -nostdlib -fPIC -shared \
        -Wl,-soname,libextra.so.1 -o "$stub" "$src/stub.c"
    build $arch needed old base.c
    build $arch needed new base.c -Wl,--no-as-needed "$stub"

    build $arch runpath old base.c
    build $arch runpath new base.c -Wl,--enable-new-dtags -Wl,-rpath,/opt/extra/lib

    build $arch relro old base.c
    build $arch relro new base.c -Wl,-z,norelro

    build $arch bindnow old base.c
    build $arch bindnow new base.c -Wl,-z,lazy

    build $arch execstack old base.c
    build $arch execstack new base.c -Wl,-z,execstack

    build $arch stackprotector old base.c -fstack-protector-all
    build $arch stackprotector new base.c

    mkdir -p /fixtures/bin/$arch/fixed
    for side in old new; do
        if [ $side = new ]; then flag=-DNEW; else flag=-DOLD; fi
        clang --target="$arch-linux-gnu" -fuse-ld=lld -nostdlib -fno-PIE -no-pie -O1 $flag \
            -Wl,--dynamic-linker=/lib/ld.so -Wl,-z,now -Wl,-z,noexecstack \
            -o /fixtures/bin/$arch/fixed/$side "$src/fixed.c" "$stub"
    done

    for side in old new; do
        if [ $side = old ]; then pie="-fPIE -pie"; else pie="-fno-PIE -no-pie"; fi
        mkdir -p /fixtures/bin/$arch/pie
        clang --target="$arch-linux-gnu" -fuse-ld=lld -nostdlib $pie -O1 \
            -Wl,--dynamic-linker=/lib/ld.so -Wl,-z,now -Wl,-z,noexecstack \
            -o /fixtures/bin/$arch/pie/$side "$src/main.c" "$stub"
    done
}

# The architectures are independent, so build them side by side.
build_arch x86_64 & first=$!
build_arch aarch64 & second=$!
wait $first
wait $second
