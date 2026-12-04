//go:build darwin && cgo

package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bei3mat6.mygo/internal/nativemsg"
)

func TestMacOSNativeClipboardConcealedSelectiveClearAndImage(t *testing.T) {
	board := newIsolatedMacPasteboard()
	if board == nil {
		t.Fatal("failed to create isolated NSPasteboard")
	}
	defer board.close()

	const secret = "Synthetic-macOS-Clipboard-Secret-2026!"
	var token1 [16]byte
	if _, err := rand.Read(token1[:]); err != nil {
		t.Fatal(err)
	}
	if !board.writeSecret(secret, token1) {
		t.Fatal("writeSecret failed")
	}
	if !board.matchesText(secret) {
		t.Fatal("isolated pasteboard content mismatch after write")
	}
	if !board.hasConcealedAndOwner() {
		t.Fatal("expected org.nspasteboard.ConcealedType and owner token on pasteboard")
	}

	// External app copies the exact same string without our ownership token:
	// selective clear must NOT clear the user's clipboard.
	if !board.replacePlain(secret) {
		t.Fatal("replacePlain failed")
	}
	if res := board.clearIfOwned(token1); res != 0 {
		t.Fatalf("cleared unowned pasteboard with same text: res=%d", res)
	}
	if !board.matchesText(secret) {
		t.Fatal("external pasteboard content was disturbed")
	}

	// Re-write with a fresh ownership token and verify selective clear succeeds.
	var token2 [16]byte
	if _, err := rand.Read(token2[:]); err != nil {
		t.Fatal(err)
	}
	if !board.writeSecret(secret, token2) {
		t.Fatal("second writeSecret failed")
	}
	if res := board.clearIfOwned(token2); res != 1 {
		t.Fatalf("failed to clear owned pasteboard: res=%d", res)
	}
	if !board.isEmpty() {
		t.Fatal("expected empty pasteboard after owned clear")
	}

	// Verify clipboard image reading (PNG bytes round-trip and empty board rejection).
	pngSample := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	if !board.setPNG(pngSample) {
		t.Fatal("setPNG failed")
	}
	gotImg, err := board.readImage()
	if err != nil {
		t.Fatalf("readImage: %v", err)
	}
	if !bytes.Equal(gotImg, pngSample) {
		t.Fatalf("clipboard image mismatch: got %x want %x", gotImg, pngSample)
	}
	if !board.setPNG(nil) {
		t.Fatal("clear png failed")
	}
	if _, err := board.readImage(); err == nil {
		t.Fatal("expected error reading image from empty pasteboard")
	}
}

func TestMacOSNativeMessagingHostRegistration(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "config")
	exe := filepath.Join(home, "bei3mat6.app", "Contents", "MacOS", "bei3mat6")
	if err := installNativeMessagingHostInHome(home, exe, cfg, nil, nil); err != nil {
		t.Fatalf("installNativeMessagingHostInHome: %v", err)
	}

	launcher := filepath.Join(cfg, "bei3mat6-native-host.sh")
	info, err := os.Stat(launcher)
	if err != nil {
		t.Fatalf("stat launcher: %v", err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("launcher not executable: mode=%v", info.Mode())
	}
	body, err := os.ReadFile(launcher)
	if err != nil || !strings.Contains(string(body), "--native-messaging") {
		t.Fatalf("unexpected launcher body: %q err=%v", string(body), err)
	}

	appSupport := filepath.Join(home, "Library", "Application Support")
	for _, tc := range []struct {
		rel      string
		wantKey  string
		wantText string
	}{
		{filepath.Join("Google", "Chrome", "NativeMessagingHosts", nativemsg.HostName+".json"), `"allowed_origins"`, defaultChromiumExtensionOrigin},
		{filepath.Join("Microsoft Edge", "NativeMessagingHosts", nativemsg.HostName+".json"), `"allowed_origins"`, defaultChromiumExtensionOrigin},
		{filepath.Join("Chromium", "NativeMessagingHosts", nativemsg.HostName+".json"), `"allowed_origins"`, defaultChromiumExtensionOrigin},
		{filepath.Join("Mozilla", "NativeMessagingHosts", nativemsg.HostName+".json"), `"allowed_extensions"`, defaultFirefoxExtensionID},
	} {
		data, err := os.ReadFile(filepath.Join(appSupport, tc.rel))
		if err != nil {
			t.Fatalf("missing manifest %s: %v", tc.rel, err)
		}
		text := string(data)
		if !strings.Contains(text, tc.wantKey) || !strings.Contains(text, tc.wantText) || !strings.Contains(text, launcher) {
			t.Fatalf("invalid manifest %s: %s", tc.rel, text)
		}
	}
}
