<!-- mode: how-to -->

# bei3mat6

English | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

`bei3mat6` is a local-first, cross-platform desktop password manager written in Go with the MyGo UI toolkit. It stores credentials, TOTP authenticators, secure notes, payment cards, phone numbers, and encrypted attachments inside a single authenticated v1 `.b3vault` file.

> Use synthetic data while evaluating development builds. Do not enter real secrets into unverified builds.

## Specifications

- [Architecture and process isolation](docs/en/architecture.md)
- [Vault format v1](docs/en/vault-format.md)
- [Import and export formats](docs/en/transfer-formats.md)
- [Steel Vault UI specification](docs/en/ui-spec.md)
- [Testing and multi-platform CI](docs/en/testing-and-platforms.md)

## Build and run

### macOS

Install the Go version in `go.mod`, Apple Command Line Tools, `pkg-config`, and native `libsodium`.

```sh
CGO_ENABLED=1 go test ./... -count=1
./build-macos.sh
```

Launch `build/macos/bei3mat6.app`, or run `./build/macos/bei3mat6.app/Contents/MacOS/bei3mat6 --synthetic` to seed synthetic sample entries when creating a new vault.

### Windows

Install Go, MSYS2 UCRT64 GCC, and `mingw-w64-ucrt-x86_64-libsodium`.

```powershell
.\build.ps1
.\build\windows\bei3mat6.exe
```

`build.ps1` produces a single executable containing the GUI, key worker (`--internal-key-worker`), and LPAC parser (`--internal-lpac-parser`).

### Linux

Linux builds compile and run shared Go tests. OS-level process isolation is not yet enabled; launching the GUI exits safely until the Linux runtime gate is implemented.

## Verify docs and tests

Run the documentation linter:

```sh
python3 scripts/check-docs.py
```

Run tests and generate the local offline HTML report at `build/report/index.html`:

```sh
python3 scripts/ci-report.py
```

Pass `--ext` to include browser extension tests (`browser-extension/*.test.cjs`), or `--native` on macOS to include packaged runtime verification.
