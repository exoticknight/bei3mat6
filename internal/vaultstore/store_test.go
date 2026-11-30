package vaultstore

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

var password = []byte("Fixture-only-passphrase-2026")
var newPassword = []byte("Independent-new-passphrase-2026")

func id(a, b, c byte) f.ID { var v f.ID; v[0], v[1], v[15] = a, b, c; return v }
func mustCreate(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic.b3vault")
	s, err := Create(path, password, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}
func unlock(t *testing.T, path string, p []byte, writable bool) *Store {
	t.Helper()
	l, err := Open(path, writable)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s, err := l.Unlock(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSingleFileLifecycleAndRekey(t *testing.T) {
	s, path := mustCreate(t)
	if other, err := Open(path, true); err == nil {
		other.Close()
		t.Fatal("second writer acquired file")
	}
	a, b, c := id(10, 20, 1), id(10, 20, 2), id(11, 20, 3)
	for j, v := range []f.ID{a, b, c} {
		if err := s.PutEntry(v, []byte("fixture summary"), []byte{byte(41 + j)}, s.Revision(), id(200, 1, byte(j+1))); err != nil {
			t.Fatal(err)
		}
	}
	data := bytes.Repeat([]byte("synthetic original bytes\x00"), 100000)
	blob := id(12, 20, 4)
	if err := s.PutBlob(blob, bytes.NewReader(data), uint64(len(data)), s.Revision(), id(200, 2, 1)); err != nil {
		t.Fatal(err)
	}
	rangeBytes := make([]byte, 48)
	offset := uint64(f.MaxPayload - 19)
	if n, err := s.ReadBlobAt(blob, rangeBytes, offset); err != nil || n != len(rangeBytes) || !bytes.Equal(rangeBytes, data[offset:offset+48]) {
		t.Fatalf("range %d %v", n, err)
	}
	if err := s.PutEntry(a, []byte("fixture summary"), []byte("updated payload"), s.Revision(), id(200, 3, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutEntry(a, []byte("fixture summary"), []byte("stale"), 1, id(200, 3, 2)); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := s.Delete(b, s.Revision(), id(200, 4, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadRecord(b); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
	before := s.h
	oldKey := snapshotTestKey(t, s)
	defer clear(oldKey[:])
	if err := s.Rotate(password, newPassword, 1, id(200, 5, 1)); err != nil {
		t.Fatal(err)
	}
	if s.h.identity.Epoch == before.identity.Epoch || snapshotTestKey(t, s) == oldKey || s.h.identity.Vault != before.identity.Vault || s.h.instance != before.instance || s.h.seq != before.seq+2 || s.h.revision != before.revision+1 {
		t.Fatal("incorrect rekey identity/counters")
	}
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadRecord(a)
	if err != nil || string(got) != "updated payload" {
		t.Fatalf("record %q %v", got, err)
	}
	if _, err := s.ReadBlobAt(blob, rangeBytes, offset); err != nil || !bytes.Equal(rangeBytes, data[offset:offset+48]) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.Unlock(password); err == nil {
		t.Fatal("old credentials accepted")
	}
	l.Close()
	s = unlock(t, path, newPassword, true)
	if err = s.Verify(); err != nil {
		t.Fatal(err)
	}
	s.Close() // Whole-file inspection uses a new handle, after releasing the lock.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for j, off := range []int{0, headB} {
		h, err := decodeHead(raw[off:off+f.HeadSize], uint16(j))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = h.slot.Unwrap(password, h.identity); err == nil {
			t.Fatal("old password survived in a head")
		}
	}
	if bytes.Contains(raw, []byte("updated payload")) || bytes.Contains(raw, []byte("synthetic original bytes")) {
		t.Fatal("plaintext in file")
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 1 {
		t.Fatalf("working files: %v %v", files, err)
	}
	s.Close()
	ro := unlock(t, path, newPassword, false)
	if err = ro.PutEntry(a, []byte("fixture summary"), []byte("no"), ro.Revision(), id(200, 6, 1)); !errors.Is(err, ErrReadOnly) {
		t.Fatal(err)
	}
}

func TestLazyReadAndSourceFailure(t *testing.T) {
	s, path := mustCreate(t)
	blob := id(1, 2, 3)
	data := bytes.Repeat([]byte{71}, 2*f.MaxPayload+33)
	if err := s.PutBlob(blob, bytes.NewReader(data), uint64(len(data)), s.Revision(), id(200, 1, 1)); err != nil {
		t.Fatal(err)
	}
	n, err := s.blob(blob)
	if err != nil {
		t.Fatal(err)
	}
	m, err := loadChunkMap(s.d, s.c, s.h, n, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := m.refs[2]
	var original [1]byte
	if _, err = s.d.ReadAt(original[:], int64(r.Offset)); err != nil {
		t.Fatal(err)
	}
	if err = writeFullAt(s.d, []byte{original[0] ^ 1}, int64(r.Offset)); err != nil {
		t.Fatal(err)
	}
	counting := &readCounter{disk: s.d}
	s.d = counting
	buf := make([]byte, 32)
	if n, err := s.ReadBlobAt(blob, buf, 0); err != nil || n != 32 || !bytes.Equal(buf, data[:32]) {
		t.Fatal("unread damaged tail affected first range", err)
	}
	if counting.readBytes > 2*f.MaxPayload {
		t.Fatalf("eager blob scan: %d bytes", counting.readBytes)
	}
	untouched := bytes.Repeat([]byte{99}, 48)
	dst := bytes.Clone(untouched)
	if n, err := s.ReadBlobAt(blob, dst, 2*f.MaxPayload-20); err == nil || n != 0 || !bytes.Equal(dst, untouched) {
		t.Fatal("failed range exposed partial plaintext")
	}
	if err := s.Verify(); err == nil {
		t.Fatal("full verify missed damaged tail")
	}
	if !s.Health().NeedsRecovery {
		t.Fatal("failed full verify did not freeze writes")
	}
	if err = writeFullAt(s.d, original[:], int64(r.Offset)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = unlock(t, path, password, true)
	rev := s.Revision()
	if err = s.PutBlob(id(3, 4, 5), bytes.NewReader([]byte{1}), 3, rev, id(200, 1, 2)); err == nil || s.Revision() != rev {
		t.Fatal("short source published")
	}
	if err = s.PutBlob(id(3, 4, 5), bytes.NewReader([]byte{1, 2}), 1, rev, id(200, 1, 3)); err == nil || s.Revision() != rev {
		t.Fatal("extra source published")
	}
	if err = s.PutBlob(id(3, 4, 5), bytes.NewReader(nil), 0, rev, id(200, 1, 4)); err != nil {
		t.Fatal(err)
	}
	if length, err := s.BlobSize(id(3, 4, 5)); err != nil || length != 0 {
		t.Fatal(length, err)
	}
	if err := s.Verify(); err != nil {
		t.Fatal("orphan source-failure tail damaged active graph", err)
	}
}

type readCounter struct {
	disk
	readBytes int
}

func (d *readCounter) ReadAt(b []byte, off int64) (int, error) {
	n, e := d.disk.ReadAt(b, off)
	d.readBytes += n
	return n, e
}

func TestHeadTamperNoFallbackAndRepair(t *testing.T) {
	s, path := mustCreate(t)
	entry := id(5, 6, 7)
	if err := s.PutEntry(entry, []byte("fixture summary"), []byte("first"), s.Revision(), id(200, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutEntry(entry, []byte("fixture summary"), []byte("latest"), s.Revision(), id(200, 1, 2)); err != nil {
		t.Fatal(err)
	}
	active := int(s.h.physical)
	s.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(raw)
	off := 0
	if active == 1 {
		off = headB
	}
	corrupt[off+104] ^= 1
	// Valid public digest, invalid authenticated head: cannot choose older head.
	digest := sha256.Sum256(corrupt[off : off+f.HeadSize-32])
	copy(corrupt[off+f.HeadSize-32:off+f.HeadSize], digest[:])
	if err = os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.Unlock(password); !errors.Is(err, f.ErrAuth) {
		t.Fatal("MAC failure fell back", err)
	}
	l.Close()
	// A torn newest head is visible before password entry, then read-only.
	corrupt = bytes.Clone(raw)
	corrupt[off+10] ^= 1
	if err = os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	l, err = Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Health().Degraded {
		t.Fatal("no pre-password warning")
	}
	s, err = l.Unlock(password)
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.ReadRecord(entry)
	if err != nil || string(got) != "first" {
		t.Fatal("wrong surviving snapshot", string(got), err)
	}
	if err = s.PutEntry(entry, []byte("fixture summary"), []byte("silent"), s.Revision(), id(200, 2, 1)); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal(err)
	}
	eventID := id(210, 1, 1)
	if err = s.RepairHead(s.SystemIDs().Settings); !errors.Is(err, ErrConflict) {
		t.Fatal("repair overwrote a reserved system identity", err)
	}
	if err = s.RepairHead(eventID); err != nil {
		t.Fatal(err)
	}
	if s.Health().NeedsRecovery {
		t.Fatal("repair incomplete")
	}
	r, err := s.lookup(eventID)
	if err != nil || r.Kind != f.RecoveryEvent {
		t.Fatal("missing authenticated recovery event", err)
	}
	p, err := readFrame(s.d, s.c, s.h, r)
	if err != nil || string(p[:8]) != "B3RECV01" || get16(p, 42) != 1 {
		t.Fatal("bad recovery event", err)
	}
	if err = s.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestHeadInstanceMismatchAndReferenceLowerBound(t *testing.T) {
	s, path := mustCreate(t)
	key := snapshotTestKey(t, s)
	defer clear(key[:])
	s.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(raw)
	raw[headB+24] ^= 1
	digest := sha256.Sum256(raw[headB : headB+f.HeadSize-32])
	copy(raw[headB+f.HeadSize-32:headB+f.HeadSize], digest[:])
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(path, true); err == nil {
		l.Close()
		t.Fatal("mixed instances accepted")
	}
	// A producer bug can create an authentically signed bad locator. It must
	// fail the range check, not unlock the older head instead.
	h, err := decodeHead(original[headB:headB+f.HeadSize], 1)
	if err != nil {
		t.Fatal(err)
	}
	h.root.Offset = f.BodyStart - 1
	h.revision++ // do not let the equal-revision/root invariant mask the range check
	sealed, err := h.encode(key)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Clone(original)
	copy(raw[headB:headB+f.HeadSize], sealed)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err = l.Unlock(password); !errors.Is(err, f.ErrFormat) {
		t.Fatal("invalid authenticated root fell back", err)
	}
	l.Close()
	// Unknown digest-valid formats must not be treated as torn older slots.
	raw = bytes.Clone(original)
	put16(raw, headB+8, currentFormat+1)
	digest = sha256.Sum256(raw[headB : headB+f.HeadSize-32])
	copy(raw[headB+f.HeadSize-32:headB+f.HeadSize], digest[:])
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if l, err = Open(path, true); !errors.Is(err, ErrUnsupported) {
		if l != nil {
			l.Close()
		}
		t.Fatal("unknown format downgraded", err)
	}
}

var _ io.ReaderAt = (*readCounter)(nil)
