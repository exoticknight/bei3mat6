# Local adapter patches

Upstream: github.com/tobischo/gokeepasslib/v3 v3.7.1 (MIT, LICENSE.md retained).

Only these required compatibility/resource-boundary changes are carried:

1. header.go / credentials.go: recognize the standard KDBX Argon2id UUID and dispatch to golang.org/x/crypto/argon2.IDKey. Retain the existing Argon2d implementation. The application preflight rejects unknown KDFs, unsupported version/secret/associated-data, non-32-byte salts and excessive parameters before Decode.
2. decoder.go: cap gzip expansion at 64 MiB plus one sentinel byte; fail on excess. Upstream Decoder has no configurable expansion limit or KDF extension hook.

All container crypto, HMAC, inner stream, XML and encoding implementation remains upstream. Sources were copied from the immutable installed v3.7.1 module, excluding upstream tests/examples; do not edit the module cache. On upgrading, re-evaluate these patches and run the application's native KDBX fixtures, bounds and LPAC roundtrips. No publication or upstream submission is implied.
