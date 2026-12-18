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
        dlopen mprotect initarray ifunc rebuild; do
        build $arch $case old $case.c
        build $arch $case new $case.c -DNEW
    done

    # The addition of `initarray`, at different addresses.
    build $arch moved old initarray.c
    build $arch moved new initarray.c -DNEW -DPADDING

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
