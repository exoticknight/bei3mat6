#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf 'usage: %s <fixture-directory>\n' "$0" >&2
    exit 2
fi

mkdir -p -- "$1"
directory=$(cd -- "$1" && pwd -P)
repository=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cp -- "$repository/evolve/evidence/E-14-windows-desktop/source-exports/firefox-155.csv" "$directory/firefox.csv"
curl -fLsS --retry 2 --max-time 30 \
    'https://raw.githubusercontent.com/ProtonMail/WebClients/22f0d68344164995b5e52367bb6359d84770f719/packages/pass/lib/import/providers/protonpass/mocks/protonpass_1.17.zip' \
    -o "$directory/proton.zip"
curl -fLsS --retry 2 --max-time 30 \
    'https://raw.githubusercontent.com/bitwarden/sdk-internal/b865d1db0025d9d12bea871a3a131c05aaeed205/crates/bitwarden-exporters/resources/json_export.json' \
    -o "$directory/bitwarden.json"
