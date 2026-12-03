<!-- mode: reference -->

# Import and export formats

`bei3mat6` parses untrusted import files inside an isolated parser process (`internal/parserworker`, `internal/transfercodec`). Every import displays a preview before committing; canceling the preview writes nothing and leaves the source file untouched.

## Supported import formats

| Source | Input format | Preserved fields | Known limits |
|---|---|---|---|
| **1Password** | `.1pux` (version 3) | Logins, notes, cards, matching attachments, protected custom fields; standalone documents map to text entries with attachments | Password history and vault folders are not imported; specialized categories downgrade to base types |
| **KeePass / KeePassXC** | Password-locked `.kdbx` 3.1, 4.0, 4.1 | Base entries, up to 10 history snapshots per entry with versioned attachments, protected custom fields | Auto-type configuration is ignored; unknown fields and groups append to notes |
| **Bitwarden** | Unencrypted JSON or ZIP containing `data.json` | Logins, secure notes, cards, convertible TOTP, custom fields, URL match rules; folders map to tags | No password history; exports declaring attachments are rejected; encrypted exports are unsupported |
| **Proton Pass** | Plaintext JSON or ZIP containing `data.json` | Logins, notes, cards, convertible TOTP, custom fields | Attachments, history, and alias metadata are omitted |
| **Chrome / Edge / Firefox** | Password CSV | URL, username, password, optional title and note columns | File-based import only; no attachments or history |
| **Generic CSV / MyGo JSON** | `.csv` / `.json` | Five base entry types and documented columns/fields | No attachment binary payloads; use full `.b3vault` backup for full vault migration |

## Supported export formats

| Format | Scope | Security and limits |
|---|---|---|
| **Full encrypted backup (`.b3vault`)** | Saved entries, reachable history, attachments, settings, current credentials | Excludes drafts and unreachable history tails; restore creates a new vault with a new master password |
| **KeePass KDBX 4.1 (`.kdbx`)** | Base fields, links, history, current and historical attachments | Encrypted with a dedicated file password (non-empty, max 4096 bytes; 12+ chars recommended); excludes tags, custom fields, and extra URL rules |
| **Bitwarden JSON (`.json`)** | Logins, URL rules, cards, notes, custom fields, linked TOTP | Plaintext; excludes attachments, history, and multi-tag lists |
| **MyGo JSON (`.json`)** | Structured entries, links, tags, custom fields, URL rules, history | Plaintext; excludes attachment binaries, settings, and drafts |
| **Generic CSV (`.csv`)** | Five base entry types in fixed columns | Plaintext; neutralizes spreadsheet formula prefixes; excludes attachments, history, tags, custom fields, and URL rules |
| **Raw text (`.txt`) / Encrypted text (`.txt.age`)** | Single saved text entry body (up to 512 KiB) | `.txt` is plaintext; `.txt.age` uses age v1 passphrase mode (non-empty, distinct from master password; 12+ chars recommended) decryptable via `age -d -o out.txt in.txt.age` |
| **Single attachment** | Raw bytes of one stored attachment | Plaintext; requires explicit confirmation; never overwrites an existing file or opens in an external program |

## Transfer budgets and path rules

- Single import or vault-wide export budget: **65,536 entries** and **64 MiB** payload. Use full encrypted backup for larger vaults.
- All export targets must be non-existing local absolute paths. UNC paths, device paths, and existing target files are rejected.
- Vault-wide exports require master password re-authentication and explicit confirmation of plaintext or scope limits.
