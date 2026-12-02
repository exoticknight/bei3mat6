#!/bin/sh
set -eu

cd -- "$(dirname -- "$0")"
if [ "$(uname -s)" != Darwin ]; then
    echo 'This script requires a native macOS toolchain.' >&2
    exit 1
fi

if ! command -v pkg-config >/dev/null || ! pkg-config --exists libsodium; then
    echo 'pkg-config and the libsodium development files are required.' >&2
    exit 1
fi

sodium_include=$(pkg-config --variable=includedir libsodium)
sodium_archive=$(pkg-config --variable=libdir libsodium)/libsodium.a
if [ ! -f "$sodium_include/sodium.h" ] || [ ! -f "$sodium_archive" ]; then
    echo 'libsodium headers and a native static archive are required.' >&2
    exit 1
fi

mode=${1:-app}
case "$mode" in
    app) output=${B3_MACOS_BUILD_DIR:-"$PWD/build/macos"} ;;
    --business-tests) output=${B3_MACOS_BUILD_DIR:-"$PWD/build/macos-business-tests"} ;;
    *) echo 'Usage: build-macos.sh [--business-tests]' >&2; exit 2 ;;
esac
app="$output/bei3mat6.app"
mkdir -p "$output"
stage=$(mktemp -d "$output/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

bundle="$stage/bei3mat6.app"
binary="$bundle/Contents/MacOS/bei3mat6"
runtime="$bundle/Contents/MacOS/bei3mat6-runtime"
worker="$bundle/Contents/MacOS/bei3mat6-key-worker"
service="$bundle/Contents/XPCServices/Parser.xpc"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources" "$service/Contents/MacOS"
cp packaging/macos/Info.plist "$bundle/Contents/Info.plist"
cp packaging/macos/Parser-Info.plist "$service/Contents/Info.plist"
deployment_target=$(sw_vers -productVersion)
/usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion $deployment_target" "$bundle/Contents/Info.plist"
/usr/bin/plutil -lint "$bundle/Contents/Info.plist"

export CGO_ENABLED=1
export CGO_CFLAGS="${CGO_CFLAGS:+$CGO_CFLAGS }-I \"$sodium_include\""
export MACOSX_DEPLOYMENT_TARGET="$deployment_target"
export GOOS=darwin
export GOARCH="$(go env GOHOSTARCH)"
link_flags="-linkmode=external -extldflags '$sodium_archive'"
public_key=$(go run packaging/macos/sign-parser.go key "$stage/identity.key")
identity_flags="$link_flags -X bei3mat6.mygo/internal/processhost.parserIdentityKey=$public_key"
if [ "$mode" = --business-tests ]; then
    go test -c -cover -trimpath -tags b3_static_sodium,b3_business_test -ldflags "$identity_flags" -o "$runtime" .
else
    go build -trimpath -tags b3_static_sodium -ldflags "$identity_flags" -o "$runtime" .
fi
go build -trimpath -tags b3_static_sodium -ldflags "$identity_flags" -o "$worker" ./cmd/bei3mat6-worker
go build -trimpath -tags b3_static_sodium -ldflags "$link_flags" -o "$service/Contents/MacOS/parser-job" ./cmd/bei3mat6-parser
dependencies=$(/usr/bin/otool -L "$runtime")
if printf '%s\n' "$dependencies" | /usr/bin/sed '1d' | /usr/bin/grep -qi 'libsodium'; then
    echo 'The bundle unexpectedly links a shared libsodium library.' >&2
    exit 1
fi
cp "$runtime" "$binary"
if [ "$mode" = app ]; then
    "$runtime" --licenses > "$bundle/Contents/Resources/libsodium-LICENSE.txt"
    printf '%s\n' imports exports entries workspace followup qr-clipboard vault-switch url-rules export-lock summary-repair draft-conflict catalog-audit fields-history attachments credentials backup-scope qr-adoption keyboard navigation pending-edit archive-trash entry-generator clipboard-ownership master-forms tray native-host-prototype > "$bundle/Contents/Resources/acceptance-journeys"
fi
/usr/bin/codesign --force --sign - --options runtime --identifier io.github.exoticknight.bei3mat6.runtime "$runtime"
/usr/bin/codesign --force --sign - --options runtime --identifier io.github.exoticknight.bei3mat6.keyworker "$worker"
hash=$(/usr/bin/codesign -dvvv "$runtime" 2>&1 | /usr/bin/sed -n 's/^CDHash=//p')
worker_hash=$(/usr/bin/codesign -dvvv "$worker" 2>&1 | /usr/bin/sed -n 's/^CDHash=//p')
case "$hash" in
    ''|*[!0-9a-f]*) echo 'Unable to obtain the runtime code signature hash.' >&2; exit 1 ;;
esac
[ "${#hash}" -eq 40 ]
[ "${#worker_hash}" -eq 40 ]
/usr/bin/codesign --force --sign - --options runtime --entitlements packaging/macos/Parser-Job.entitlements "$service/Contents/MacOS/parser-job"
job_hash=$(/usr/bin/codesign -dvvv "$service/Contents/MacOS/parser-job" 2>&1 | /usr/bin/sed -n 's/^CDHash=//p')
[ "${#job_hash}" -eq 40 ]
xcrun clang -I internal/processhost -Wall -Wextra -Werror -fblocks -framework Security -framework CoreFoundation \
    "-DB3_RUNTIME_CDHASH=\"$hash\"" "-DB3_WORKER_CDHASH=\"$worker_hash\"" "-DB3_JOB_CDHASH=\"$job_hash\"" \
    packaging/macos/parser-service.c -o "$service/Contents/MacOS/parser-service"
/usr/bin/codesign --force --sign - --options runtime --entitlements packaging/macos/Parser-Service.entitlements "$service"
service_hash=$(/usr/bin/codesign -dvvv "$service" 2>&1 | /usr/bin/sed -n 's/^CDHash=//p')
go run packaging/macos/sign-parser.go sign "$stage/identity.key" "$service_hash" "$worker_hash" "$bundle/Contents/Resources/parser.identity"
rm -f -- "$stage/identity.key"
/usr/bin/codesign --force --sign - --options runtime "$bundle"
/usr/bin/codesign --verify --deep --strict "$bundle"

rm -rf -- "$app"
mv -- "$bundle" "$app"
printf 'Built %s\n' "$app"
