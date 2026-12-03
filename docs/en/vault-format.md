<!-- mode: reference -->

# Vault format v1

`bei3mat6` stores a vault in a single `.b3vault` file using vault format v1 (`internal/vaultformat`, `internal/vaultstore`). Older formats are not supported and have no automatic migration path.

## File layout

- **Dual commit heads**: Two alternating 128 KiB head regions (head A at offset `0`, head B at offset `131072`) store authenticated root metadata and KDF parameters. Commits write new frames to the body first, fsync, then publish the inactive head atomically.
- **Append-only body (`BodyStart = 262144`)**: Encrypted frames aligned to `65536` bytes for head updates and authenticated by parent `Ref` records (`RefSize = 96` bytes).
- **Copy-on-write catalog**: An authenticated B+ tree (`catalogFanout = 64`, `catalogMaxLevel = 16`) indexes entries, settings, drafts, and blob metadata without rewriting the whole vault on each edit.

## Cryptography and authentication

- **Key derivation**: Argon2id derives the key-encryption key from the master password (non-empty UTF-8, up to 4096 bytes; 12+ characters recommended in UI) using Unicode normalization (`internal/vaultformat/keys.go`).
- **Frame encryption**: XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`) encrypts every frame with a per-purpose subkey derived via HKDF-SHA256 from the vault root key (`RootKey`, 32 bytes) and vault identity (`Vault`, `Epoch`, `Salt`).
- **Dual-authenticated entries**: Each entry stores an independently authenticated summary (`EntrySummary`, up to `160 KiB`) and body (`Record`, up to `1 MiB`). The GUI reads summaries for search and decrypts bodies only on demand.
- **Attachments**: Large binary blobs split into authenticated chunks (`BlobMeta`, `ChunkMap`, `BlobChunk`), up to `64 GiB` per attachment and up to `1,024` attachments per entry.

## Operational semantics

- **Encrypted drafts**: Idle edits auto-save after 2 seconds as `DraftRecord` frames (64 MiB total draft budget). Saving an entry cleans its corresponding draft in the same transaction.
- **Key rotation and recovery codes**: Changing the master password or enabling, regenerating, or disabling a recovery code re-encrypts the vault under a new root and revokes previous recovery codes. Recovery codes are disabled by default and shown once.
- **Full encrypted backups**: Backups copy all reachable saved entries, settings, and attachments while excluding `DraftRecord` frames and unreachable history tails. Restoring from a backup creates an independent new vault with a new master password and recovery disabled.
- **Crash recovery**: Head corruption triggers an explicit repair confirmation flow; the application never silently falls back to an older password or unverified state.
