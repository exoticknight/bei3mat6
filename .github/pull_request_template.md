## Summary

Describe the end-state change in one or two sentences.

## Platforms tested

- [ ] Shared (`CGO_ENABLED=0` tests + cross-compile)
- [ ] macOS (`CGO_ENABLED=1`)
- [ ] Windows (`CGO_ENABLED=1`)
- [ ] Linux (`CGO_ENABLED=1`)

## Checklist

- [ ] Updated `docs/en/`, `docs/zh-CN/`, and `docs/ja/` in place if behavior changed (no changelog prose)
- [ ] `python3 scripts/check-docs.py` passes
- [ ] `python3 scripts/ci-report.py` passes and tests stay within the 3-layer boundary
