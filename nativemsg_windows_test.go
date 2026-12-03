//go:build windows

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	json "encoding/json/v2"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bei3mat6.mygo/internal/nativemsg"
)

func TestC01NativeMessagingBundledRoleAndManifests(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "bei3mat6.exe")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build bundled exe: %v\n%s", err, out)
	}

	// 1. Spawn bundled exe with --native-messaging and send framed ping + pair_begin.
	var stdinBuf bytes.Buffer
	pingBytes, _ := json.Marshal(nativemsg.Envelope{Version: nativemsg.ProtocolVersion, Op: "ping"})
	if err := nativemsg.WriteFrame(&stdinBuf, pingBytes); err != nil {
		t.Fatal(err)
	}
	extPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pairBytes, _ := json.Marshal(nativemsg.Envelope{
		Version:     nativemsg.ProtocolVersion,
		Op:          "pair_begin",
		ExtPub:      base64.StdEncoding.EncodeToString(extPriv.PublicKey().Bytes()),
		ExtensionID: defaultChromiumExtensionOrigin,
		Browser:     "chrome",
	})
	if err := nativemsg.WriteFrame(&stdinBuf, pairBytes); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(exe, "--native-messaging", defaultChromiumExtensionOrigin)
	cmd.Stdin = &stdinBuf
	var stdoutBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("--native-messaging process failed: %v", err)
	}

	r := bytes.NewReader(stdoutBuf.Bytes())
	frame1, err := nativemsg.ReadFrame(r)
	if err != nil {
		t.Fatalf("read ping response frame: %v", err)
	}
	var resp1 nativemsg.Response
	if err := json.Unmarshal(frame1, &resp1); err != nil || !resp1.OK || resp1.Unlocked {
		t.Fatalf("unexpected ping response: %+v err=%v", resp1, err)
	}
	frame2, err := nativemsg.ReadFrame(r)
	if err != nil {
		t.Fatalf("read pair_begin response frame: %v", err)
	}
	var resp2 nativemsg.Response
	if err := json.Unmarshal(frame2, &resp2); err != nil || !resp2.OK || len(resp2.SASCode) != 6 || resp2.HostPub == "" {
		t.Fatalf("unexpected pair_begin response: %+v err=%v", resp2, err)
	}

	// 2. Verify Chromium and Firefox manifest builders.
	cr, err := nativemsg.BuildChromiumManifest(exe, []string{defaultChromiumExtensionOrigin})
	if err != nil || !strings.Contains(string(cr), `"allowed_origins"`) || !strings.Contains(string(cr), nativemsg.HostName) {
		t.Fatalf("invalid chromium manifest: %q err=%v", string(cr), err)
	}
	ff, err := nativemsg.BuildFirefoxManifest(exe, []string{defaultFirefoxExtensionID})
	if err != nil || !strings.Contains(string(ff), `"allowed_extensions"`) || !strings.Contains(string(ff), nativemsg.HostName) {
		t.Fatalf("invalid firefox manifest: %q err=%v", string(ff), err)
	}
}
