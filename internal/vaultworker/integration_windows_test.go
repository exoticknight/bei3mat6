//go:build windows

package vaultworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	"golang.org/x/sys/windows"
)

func testID(n byte) f.ID { var id f.ID; id[0], id[15] = n, n; return id }
func buildWorkers(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"bei3mat6-parser", "bei3mat6-worker"} {
		cmd := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", filepath.Join(dir, name+".exe"), "./cmd/"+name)
		cmd.Dir = root
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	if err = processhost.PrepareParser(filepath.Join(dir, "bei3mat6-parser.exe")); err != nil {
		t.Fatal(err)
	}
	deps := exec.Command("go", "list", "-deps", "./cmd/bei3mat6-worker")
	deps.Dir = root
	deps.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := deps.CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"/recordcodec", "/parserworker", "/transfercodec", "/otpservice", "gokeepasslib", "encoding/json", "encoding/xml", "encoding/csv", "image/png", "image/jpeg", "image/gif"} {
		if strings.Contains(string(out), forbidden) {
			t.Fatal("business parser linked into key worker:", forbidden)
		}
	}
	return filepath.Join(dir, "bei3mat6-worker.exe")
}
func startTestClient(t *testing.T, ctx context.Context, exe string) *Client {
	t.Helper()
	c, err := Start(ctx, exe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestWorkerLifecycleIsolationAndStreaming(t *testing.T) {
	exe := buildWorkers(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c := startTestClient(t, ctx, exe)
	if c.PID() == uint32(os.Getpid()) {
		t.Fatal("not an independent process")
	}
	path := filepath.Join(t.TempDir(), "synthetic.b3vault")
	password := []byte("Fixture-only-worker-password-2026")
	newPassword := []byte("Independent-worker-new-password-2026")
	state, err := c.Create(ctx, path, password, 1)
	if err != nil {
		t.Fatal("create", err)
	}
	systems := state.Systems
	entries := []recordcodec.Entry{
		{Kind: "login", Login: &recordcodec.Login{Username: "fixture", Password: "fixture secret", URL: "https://example.com"}},
		{Kind: "text", Text: &recordcodec.Text{Body: "合成正文\n第二行"}},
		{Kind: "totp", TOTP: &recordcodec.TOTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}},
		{Kind: "card", Card: &recordcodec.Card{Holder: "Fixture Holder", Number: "0000"}},
		{Kind: "phone", Phone: &recordcodec.Phone{Country: "CN", DialCode: "86", Number: "000000"}},
	}
	for j := range entries {
		id := testID(byte(j + 1))
		entries[j].ID = hex.EncodeToString(id[:])
		entries[j].Title = "合成条目"
		b, err := recordcodec.Encode(entries[j])
		if err != nil {
			t.Fatal(err)
		}
		state, err = c.PutRecord(ctx, id, f.EntryRecord, b, state.Revision, testID(byte(100+j)))
		if err != nil {
			t.Fatalf("put %d: %v", j, err)
		}
	}
	revision := state.Revision
	if _, err = c.PutRecord(ctx, testID(9), f.EntryRecord, []byte(`{"ID":"x","ID":"x"}`), revision, testID(109)); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed record", err)
	}
	state, err = c.State(ctx)
	if err != nil || state.Revision != revision {
		t.Fatal("malformed record published or session lost", err)
	}
	settings, _ := json.Marshal(recordcodec.Settings{Theme: "system", Locale: "zh-CN", AutoLockSeconds: 300})
	state, err = c.PutRecord(ctx, systems.Settings, f.SettingsRecord, settings, state.Revision, testID(110))
	if err != nil {
		t.Fatal("settings", err)
	}
	draftID := testID(40)
	draft := recordcodec.Draft{Entry: recordcodec.Entry{ID: hex.EncodeToString(draftID[:]), Kind: "totp", TOTP: &recordcodec.TOTP{Secret: "partially entered !"}}}
	draftJSON, _ := json.Marshal(draft)
	state, err = c.PutRecord(ctx, systems.Drafts, f.DraftRecord, draftJSON, state.Revision, testID(111))
	if err != nil {
		t.Fatal("incomplete draft", err)
	}
	if state.Counts.Entries != 5 || state.Counts.Settings != 1 || state.Counts.Drafts != 1 {
		t.Fatal("wrong counts", state.Counts)
	}
	data := bytes.Repeat([]byte("synthetic original bytes"), 100000)
	blob := testID(30)
	state, err = c.PutBlob(ctx, blob, io.NopCloser(bytes.NewReader(data)), uint64(len(data)), state.Revision, testID(113))
	if err != nil {
		t.Fatal("blob streaming", err)
	}
	if state.Counts.Blobs != 1 || state.Counts.BlobBytes != uint64(len(data)) || state.Counts.BlobChunks != 3 {
		t.Fatal(state.Counts)
	}
	dst := make([]byte, 48)
	off := uint64(f.MaxPayload - 19)
	if n, err := c.ReadBlobAt(ctx, blob, dst, off); err != nil || n != 48 || !bytes.Equal(dst, data[off:off+48]) {
		t.Fatal("range", n, err)
	}
	if _, err = c.PreviewFirstFrame(ctx, blob); !errors.Is(err, ErrInvalid) {
		t.Fatal("non-image preview", err)
	}
	img := image.NewNRGBA(image.Rect(0, 0, 2, 2))
	img.SetNRGBA(0, 0, color.NRGBA{R: 255, A: 128})
	var pngBytes bytes.Buffer
	if err = png.Encode(&pngBytes, img); err != nil {
		t.Fatal(err)
	}
	state, err = c.PutBlob(ctx, testID(32), io.NopCloser(bytes.NewReader(pngBytes.Bytes())), uint64(pngBytes.Len()), state.Revision, testID(116))
	if err != nil {
		t.Fatal(err)
	}
	pixels, err := c.PreviewFirstFrame(ctx, testID(32))
	if err != nil || pixels.Width != 2 || pixels.Height != 2 || pixels.Stride != 8 || len(pixels.Data) != 16 || !bytes.Equal(pixels.Data[:4], []byte{255, 0, 0, 128}) {
		t.Fatal("sandbox RGBA decode", pixels.Width, pixels.Height, err)
	}
	clear(pixels.Data)
	oversized := bytes.Clone(pngBytes.Bytes())
	binary.BigEndian.PutUint32(oversized[16:20], 20000)
	binary.BigEndian.PutUint32(oversized[20:24], 20000)
	binary.BigEndian.PutUint32(oversized[29:33], crc32.ChecksumIEEE(oversized[12:29]))
	state, err = c.PutBlob(ctx, testID(33), io.NopCloser(bytes.NewReader(oversized)), uint64(len(oversized)), state.Revision, testID(117))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.PreviewFirstFrame(ctx, testID(33)); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized image decoder accepted", err)
	}
	if err = c.Verify(ctx); err != nil {
		t.Fatal("business full verify", err)
	}
	state, err = c.Rotate(ctx, password, newPassword, 1, testID(114))
	if err != nil {
		t.Fatal("rotate", err)
	}
	if state.Systems != systems || state.Counts.Entries != 5 {
		t.Fatal("system identities changed")
	}
	if err = c.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = c.State(ctx); !errors.Is(err, ErrSession) {
		t.Fatal("locked worker still responds", err)
	}
	c = startTestClient(t, ctx, exe)
	health, err := c.Open(ctx, path, true)
	if err != nil || health.NeedsRecovery {
		t.Fatal("open", health, err)
	}
	if _, err = c.Unlock(ctx, password); !errors.Is(err, f.ErrAuth) {
		t.Fatal("old credentials accepted", err)
	}
	state, err = c.Unlock(ctx, newPassword)
	if err != nil {
		t.Fatal("new credentials", err)
	}
	got, err := c.ReadRecord(ctx, testID(2), f.EntryRecord)
	if err != nil || !bytes.Contains(got, []byte("合成正文")) {
		t.Fatal("record after rekey", err)
	}
	clear(got)
	items, err := c.List(ctx, f.ID{}, 256)
	if err != nil || len(items) != 10 {
		t.Fatal("catalog", len(items), err)
	}
	if err = c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	c.Close() // abrupt session teardown must release the native file/lock
	l, err := s.Open(path, true)
	if err != nil {
		t.Fatal("worker left a file lock", err)
	}
	l.Close()
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 1 {
		t.Fatal("sidecars", files, err)
	}
	// A source failure kills the worker; it never publishes a partial blob.
	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	if state, err = c.Unlock(ctx, newPassword); err != nil {
		t.Fatal(err)
	}
	if _, err = c.PutBlob(ctx, testID(31), io.NopCloser(bytes.NewReader([]byte{1})), 3, state.Revision, testID(115)); !errors.Is(err, s.ErrOutcomeUnknown) {
		t.Fatal("source failure", err)
	}
	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	if state, err = c.Unlock(ctx, newPassword); err != nil {
		t.Fatal(err)
	}
	if state.Counts.Blobs != 3 {
		t.Fatal("partial blob became live")
	}
	// Lock/Close must interrupt a blocked caller-owned upload without queueing
	// behind its RPC mutex, and must join the complete helper Job tree.
	source := &blockedSource{started: make(chan struct{}), closed: make(chan struct{})}
	finished := make(chan error, 1)
	go func() {
		_, e := c.PutBlob(context.Background(), testID(34), source, 1, state.Revision, testID(118))
		finished <- e
	}()
	select {
	case <-source.started:
	case <-time.After(5 * time.Second):
		t.Fatal("upload never reached source")
	}
	if err = c.Close(); err != nil {
		t.Fatal("job termination", err)
	}
	select {
	case err = <-finished:
		if !errors.Is(err, s.ErrOutcomeUnknown) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lock left blocked upload/reader")
	}
	l, err = s.Open(path, true)
	if err != nil {
		t.Fatal("cancelled worker kept vault lock", err)
	}
	l.Close()
	// Unexpected exit must revoke the session before a subsequent RPC.
	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Unlock(ctx, newPassword); err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, c.PID())
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.TerminateProcess(h, 99); err != nil {
		windows.CloseHandle(h)
		t.Fatal(err)
	}
	windows.CloseHandle(h)
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("worker exit did not revoke session")
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
}

type blockedSource struct {
	started, closed      chan struct{}
	startOnce, closeOnce sync.Once
}

func (b *blockedSource) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	<-b.closed
	return 0, os.ErrClosed
}
func (b *blockedSource) Close() error { b.closeOnce.Do(func() { close(b.closed) }); return nil }
