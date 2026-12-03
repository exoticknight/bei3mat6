#!/bin/sh
# Mount the pinned official reference in the caller's temporary directory.
set -eu

root=$1
case "$(uname -m)" in
    arm64)
        name=KeePassXC-2.8.0-1-arm64.dmg
        expected=85f0e75e258ef513f0fc7f5bf470cad0943b7d7e8191b2171f9898ad32e62b9c
        ;;
    *)
        echo 'The pinned KeePassXC reference currently covers Apple Silicon.' >&2
        exit 2
        ;;
esac

mkdir -p "$root/mount"
if [ ! -f "$root/$name" ]; then
    curl --fail --silent --show-error --location --retry 3 --max-time 180 \
        "https://github.com/keepassxreboot/keepassxc/releases/download/2.8.0/$name" -o "$root/$name.download"
    mv "$root/$name.download" "$root/$name"
fi
printf '%s  %s\n' "$expected" "$root/$name" | shasum -a 256 --check >&2

hdiutil attach -readonly -nobrowse -mountpoint "$root/mount" "$root/$name" >&2
trap 'hdiutil detach "$root/mount" >&2 || true' EXIT
app="$root/mount/KeePassXC.app"
codesign --verify --deep --strict "$app"
codesign -dv --verbose=4 "$app" 2>&1 | grep -qx 'TeamIdentifier=G2S7P7J672'
cli="$app/Contents/MacOS/keepassxc-cli"
test "$("$cli" --version)" = "KeePassXC 2.8.0"
trap - EXIT
printf '%s\n' "$cli"
