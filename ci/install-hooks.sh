#!/bin/sh
# Installs the pre-push hook by copying it into this repository's hooks
# directory. Run it again after the hook changes. Usage: ci/install-hooks.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
hooks=$(git -C "$root" rev-parse --git-path hooks)
case $hooks in
/*) ;;
*) hooks=$root/$hooks ;;
esac

target=$hooks/pre-push
if [ -e "$target" ] && ! cmp -s "$root/ci/hooks/pre-push" "$target"; then
    echo "ci/install-hooks.sh: $target already exists and differs. Move it away first." >&2
    exit 1
fi
mkdir -p "$hooks"
cp "$root/ci/hooks/pre-push" "$target"
chmod +x "$target"
echo "installed $target"
