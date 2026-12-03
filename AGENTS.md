<!-- mode: reference -->

# Engineering rules for bei3mat6

This repository uses multi-platform parallel development across Windows, macOS, and Linux, synchronized through GitHub. Follow these rules on every change.

## Documentation rules

- Write tracked specifications in `docs/en/`, `docs/zh-CN/`, and `docs/ja/`, plus root `README.md`, `README.zh-CN.md`, and `README.ja.md`.
- Keep `AGENTS.md` in English only.
- Treat `docs/en/` as the canonical source. Follow `github@cursor/pstack/technical-writing`:
  - Assign one Diátaxis mode per document (`<!-- mode: reference -->`, `<!-- mode: how-to -->`, or `<!-- mode: explanation -->`).
  - Use active voice, present tense, direct "you", and plain engineering English.
  - Use exact symbol, file, flag, and command names.
  - Describe the current end-state only. Do not append dated journals, PR changelogs, or history logs to `docs/`.
- Keep `docs/en/`, `docs/zh-CN/`, and `docs/ja/` in 1:1 file and heading-tree parity. When you change behavior in code, update all three language versions in the same PR.
- Add a new `<slug>.md` across all three language directories when a new subsystem ships, and register it in the three root README files. Keep unfinished research and work-in-progress notes in local gitignored `research/` and `evolve/` via the `red` CLI (`red.toml`).
- Run `python3 scripts/check-docs.py` before committing.

## Multi-platform test rules

Keep tests lean, behavior-focused, and aligned with the three-layer boundary:

1. **Shared core contract tests (`internal/*_test.go`)**: Test cryptography, vault v1 container invariants, crash recovery, transfer codecs, URL matching, TOTP, password generation, audit rules, and secure memory. Run on all three platforms.
2. **Shared cross-platform E2E tests (`e2e_*_test.go`)**: Exercise user workflows through the MyGo headless `ui.Tester` and real worker process. Assert observable outcomes, not private UI struct fields or internal widget implementation details. Do not duplicate shared business logic in `*_windows_test.go` or `*_darwin_test.go`.
3. **Thin platform-native tests (`platform_<os>_test.go` and `--check-runtime`)**: Test only OS-specific boundaries (Windows LPAC, Win32 clipboard, MOTW; macOS `.app` signature, XPC sandbox, NSPasteboard, quarantine, system lock; Linux sandbox gate).

Do not add tautological assertions, implementation-coupled micro-tests, or redundant acceptance binaries. Run `python3 scripts/ci-report.py` locally to verify tests and generate `build/report/index.html`.

## Security and dependency boundaries

- Never commit real credentials, vaults, or plaintext exports. Use synthetic test data only.
- Do not open vault attachments in external programs.
- Do not bypass process isolation, memory protection, or authentication checks.
- Do not upgrade dependencies or add third-party modules without explicit authorization.
