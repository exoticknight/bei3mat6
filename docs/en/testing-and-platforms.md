<!-- mode: how-to -->

# Testing and multi-platform CI

`bei3mat6` is developed across Windows, macOS, and Linux in parallel through GitHub. Tests are split into three layers so shared logic runs once everywhere and platform code stays isolated.

## Three-layer test model

1. **Shared core contract tests (`internal/*_test.go`)**: Verify cryptography, vault v1 format, crash recovery, transfer codecs (KDBX, 1PUX, Bitwarden, Proton Pass, CSV, JSON), URL matching, TOTP, password generation, audit rules, and secure memory. Run on all three platforms.
2. **Shared cross-platform E2E tests (`e2e_*_test.go`)**: Drive real user journeys through MyGo headless `ui.Tester` and the real key worker:
   - `e2e_vault_lifecycle_test.go`: Create, unlock, lock/rebuild worker, wrong password, recovery code reset, master password rotation.
   - `e2e_entry_workflows_test.go`: Five entry kinds CRUD, on-demand reveal/copy, custom fields, tags, URL rules, links, archive/trash/empty trash, history rollback, encrypted drafts.
   - `e2e_attachments_totp_test.go`: Encrypted attachment add/preview/export/remove, live TOTP and QR encode/decode.
   - `e2e_transfer_backup_test.go`: Full encrypted backup, read-only restore to new vault, KDBX/1PUX/Bitwarden/Proton/CSV/JSON/text transfer round-trips.
   - `e2e_security_tools_test.go`: Security health audit, password/passphrase/username generator.
3. **Thin platform-native tests (`platform_<os>_test.go` and `--check-runtime`)**: Cover only OS-specific boundaries (Windows LPAC, Win32 clipboard, MOTW; macOS `.app` signature, XPC sandbox, `NSPasteboard`, quarantine, system lock; Linux sandbox gate).

## Run tests and reports locally

Run all Go tests on your machine:

```sh
CGO_ENABLED=1 go test ./... -count=1
```

Run tests and generate the self-contained offline HTML report at `build/report/index.html` using Python stdlib only:

```sh
python3 scripts/ci-report.py
```

Useful flags:

- `--ext`: Also run browser extension tests (`node --test browser-extension/*.test.cjs`).
- `--native`: On macOS, run the packaged `.app` `--check-runtime` verification if `build/macos/bei3mat6.app` exists.
- `--output <path>`: Write the HTML report to a custom path.

## Continuous integration

`.github/workflows/ci.yml` runs parallel lanes for `shared` (`CGO_ENABLED=0` + doc lint + cross-compile + extension tests), `windows`, `macos`, and `linux`. Each lane uploads its `go test -json` output. The final `report` job runs `python3 scripts/ci-report.py --merge` to publish a Platform × Suite Markdown matrix to `$GITHUB_STEP_SUMMARY` and upload the combined offline HTML artifact.
