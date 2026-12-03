<!-- mode: explanation -->

# Architecture and process isolation

`bei3mat6` separates UI rendering, vault key custody, and untrusted file parsing into distinct OS processes. This design limits the blast radius of parser vulnerabilities and prevents plaintext secrets from accumulating in the GUI process.

## Process roles

A single packaged executable serves three roles controlled by internal flags (`internal_role.go`):

- **GUI host (default)**: Renders the MyGo desktop interface, holds only entry summaries and the currently viewed entry, and requests secrets on demand. It never holds the vault root key.
- **Key worker (`--internal-key-worker`)**: Unlocks the `.b3vault` file, holds the long-lived root key in `libsodium`-protected memory (`internal/securemem`), performs all cryptographic operations and atomic commits, and projects redacted entry views or individual secrets to the GUI over anonymous pipes (`internal/vaultworker`).
- **Untrusted parser (`--internal-lpac-parser` on Windows, App Sandbox XPC service on macOS)**: Parses untrusted third-party import files (`.kdbx`, `.1pux`, JSON, CSV), decodes images and QR codes, and returns normalized payloads (`internal/parserworker`). It never receives vault keys or access to the vault file.

## On-demand decryption and session lifecycle

When you unlock a vault, the GUI loads encrypted entry summaries in pages so search works without decrypting entry bodies. Opening an entry fetches its redacted body view. Secret fields (passwords, card numbers, CVVs, phone numbers, TOTP secrets, and protected custom fields) stay in the key worker until you explicitly reveal or copy them.

Revealed secrets clear from GUI memory after 15 seconds. TOTP codes are computed inside the key worker; the TOTP seed never enters the regular reading view.

Locking the vault (manually, on idle timeout, or on OS screen lock/sleep) terminates the key worker process, clears GUI state and clipboard ownership if still owned by the session, and starts a fresh worker process on the next unlock.

## Platform isolation boundaries

| Platform | Packaging | Key worker channel | Untrusted parser sandbox | Clipboard and file marking |
|---|---|---|---|---|
| **Windows** | Single EXE (`build/windows/bei3mat6.exe`) | Anonymous pipe (`internal/sessionhost`) | Windows LPAC (`internal/processhost`) | Win32 clipboard ownership + Mark of the Web (`motw_windows.go`) |
| **macOS** | Signed `.app` bundle (`build/macos/bei3mat6.app`) | Anonymous pipe (`internal/sessionhost`) | App Sandbox XPC service with mutual identity verification (`internal/processhost`) | `NSPasteboard` ownership + Quarantine attribute (`internal/quarantine`) |
| **Linux** | Go build only | Not yet enabled | Planned bubblewrap + seccomp gate | Planned |

## Security invariants

- The application never opens vault attachments in external programs. Image attachments render inside the app after sandboxed decoding.
- Clipboard writes auto-clear after the configured timeout (default 30 seconds) only if the application still owns the clipboard content.
- Plaintext exports (JSON, CSV, raw text, single attachment) require explicit user confirmation, re-authentication for vault-wide exports, and non-overwriting local target paths.
