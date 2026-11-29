# Local adapter patches

Upstream: github.com/egoist/mygo v0.8.3 (LICENSE retained).

This repository carries these local adaptations:

1. internal/windows/system.go: guard `registerClipboardFormat` with `procRegisterClipboardFormatW.Find()` so that when the single executable runs inside a zero-capability Windows LPAC (which intentionally has no WindowStation/Desktop access and cannot load `user32.dll`), package initialization does not panic before `main()` dispatches `--internal-lpac-parser`. Normal GUI and desktop sessions load `user32.dll` and register clipboard formats identically to upstream.
2. ui/editor.go, ui/editor_navigation.go, ui/textinput.go, ui/api_gen.go: add `OnCopy(func(string) bool)` mirroring `OnPaste` so revealed secret text inputs route Ctrl+C / Ctrl+X through the application's protected clipboard writer (exclusion markers, ownership nonce, auto-clear timer) instead of raw host clipboard writes.

3. screenshot_linux.go, internal/linux/screenshot.go, internal/linux/portal.go: expose cancellable region selection on desktops whose Screenshot portal v3 advertises the Area target, using the existing GIO session connection.

Sources were copied from the immutable installed v0.8.3 module (only packages imported by this repository, excluding upstream tests/docs/examples); do not edit the module cache. On upgrading, re-evaluate this patch and run the single-EXE read-only LPAC verification. No publication or upstream submission is implied.
