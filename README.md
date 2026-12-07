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

All platforms share the same `make` workflow (`make dev`, `make run`, `make build`, `make test`, `make report`, `make docs`). `make dev` rebuilds and launches with `--synthetic`, which seeds synthetic sample entries when you create a new vault.

### macOS

Install the Go version in `go.mod`, Apple Command Line Tools (includes `make`), `pkg-config`, and native `libsodium`.

```sh
make test
make build
```

Run `make run` to launch `build/macos/bei3mat6.app`, or `make dev` to launch with `--synthetic`.

### Windows

Install Go, MSYS2 UCRT64 GCC, `mingw-w64-ucrt-x86_64-libsodium`, and GNU `make` (for example, `winget install -e --id ezwinports.make`).

```powershell
make build
make run
```

`make build` runs `build.ps1` and produces a single executable at `build/windows/bei3mat6.exe` containing the GUI, key worker (`--internal-key-worker`), and LPAC parser (`--internal-lpac-parser`). Run `make dev` to launch with `--synthetic`.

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
