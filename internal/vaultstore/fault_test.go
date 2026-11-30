package vaultstore

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"
)

var injected = errors.New("injected storage failure")

type diskEvent struct {
	sync   bool
	offset int64
	length int
}

// Two images distinguish acknowledged writes from flushed bytes. A torn write
// may persist its prefix even when WriteAt fails; Sync can fail before or after
// persistence. This models the protocol, not hardware/filesystem power loss.
type memoryDisk struct {
	live, durable    []byte
	closed           bool
	trace            []diskEvent
	fault            int
	partialOrPersist bool
}

func memoryFile(b []byte) *memoryDisk {
	return &memoryDisk{live: bytes.Clone(b), durable: bytes.Clone(b), fault: -1}
}
func (m *memoryDisk) ReadAt(b []byte, off int64) (int, error) {
	if m.closed {
		return 0, os.ErrClosed
	}
	if off < 0 {
		return 0, ErrCorrupt
	}
	if off >= int64(len(m.live)) {
		return 0, io.EOF
	}
	n := copy(b, m.live[off:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}
func writeImage(image *[]byte, b []byte, off int64) {
	end := int(off) + len(b)
	if end > len(*image) {
		*image = append(*image, make([]byte, end-len(*image))...)
	}
	copy((*image)[int(off):], b)
}
func (m *memoryDisk) WriteAt(b []byte, off int64) (int, error) {
	if m.closed {
		return 0, os.ErrClosed
	}
	m.trace = append(m.trace, diskEvent{offset: off, length: len(b)})
	if len(m.trace)-1 == m.fault {
		if m.partialOrPersist {
			n := max(1, len(b)/2)
			writeImage(&m.live, b[:n], off)
			writeImage(&m.durable, b[:n], off)
			return n, injected
		}
		return 0, injected
	}
	writeImage(&m.live, b, off)
	return len(b), nil
}
func (m *memoryDisk) Sync() error {
	if m.closed {
		return os.ErrClosed
	}
	m.trace = append(m.trace, diskEvent{sync: true})
	if len(m.trace)-1 == m.fault {
		if m.partialOrPersist {
			m.durable = bytes.Clone(m.live)
		}
		return injected
	}
	m.durable = bytes.Clone(m.live)
	return nil
}
func (m *memoryDisk) Close() error { m.closed = true; return nil }
func (m *memoryDisk) Stat() (os.FileInfo, error) {
	if m.closed {
		return nil, os.ErrClosed
	}
	return memoryInfo(len(m.live)), nil
}

type memoryInfo int

func (i memoryInfo) Name() string       { return "synthetic" }
func (i memoryInfo) Size() int64        { return int64(i) }
func (i memoryInfo) Mode() os.FileMode  { return 0600 }
func (i memoryInfo) ModTime() time.Time { return time.Time{} }
func (i memoryInfo) IsDir() bool        { return false }
func (i memoryInfo) Sys() any           { return nil }
func unlockMemory(t *testing.T, m *memoryDisk, p []byte) *Store {
	t.Helper()
	sel, err := inspect(m)
	if err != nil {
		t.Fatal(err)
	}
	l := &LockedFile{d: m, selected: sel, writable: true}
	s, err := l.Unlock(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestCommitAndRekeyFailureBoundaries(t *testing.T) {
	s, path := mustCreate(t)
	object := id(4, 5, 6)
	if err := s.PutEntry(object, []byte("fixture summary"), []byte("old payload"), s.Revision(), id(230, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutEntry(object, []byte("fixture summary"), []byte("old payload"), s.Revision(), id(230, 1, 2)); err != nil {
		t.Fatal(err)
	}
	oldEpoch := s.h.identity.Epoch
	s.Close()
	baseline, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"commit", "rekey", "repair"} {
		input := bytes.Clone(baseline)
		if name == "repair" {
			probe := memoryFile(input)
			sel, err := inspect(probe)
			if err != nil {
				t.Fatal(err)
			}
			off := 0
			if sel.selected == 1 {
				off = headB
			}
			input[off+10] ^= 1 // torn latest head; survivor contains the same payload
		}
		operation := func(st *Store) error {
			if name == "rekey" {
				return st.Rotate(password, newPassword, 1, id(230, 2, 1))
			}
			if name == "repair" {
				return st.RepairHead(id(230, 2, 1))
			}
			return st.PutEntry(object, []byte("fixture summary"), []byte("new payload"), st.Revision(), id(230, 2, 1))
		}
		probe := memoryFile(input)
		ps := unlockMemory(t, probe, password)
		if err := operation(ps); err != nil {
			t.Fatal(err)
		}
		trace := append([]diskEvent(nil), probe.trace...)
		ps.Close()
		for cut, event := range trace {
			for _, partial := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%02d/sync=%v/persist=%v", name, cut, event.sync, partial), func(t *testing.T) {
					m := memoryFile(input)
					st := unlockMemory(t, m, password)
					m.fault, m.partialOrPersist = cut, partial
					if err := operation(st); !errors.Is(err, ErrOutcomeUnknown) {
						t.Fatalf("write failure not reported as uncertain: %v", err)
					}
					if st.d != nil {
						t.Fatal("failed handle/session remained writable")
					}
					crashed := memoryFile(m.durable)
					sel, err := inspect(crashed)
					if err != nil {
						t.Fatalf("lost both heads: %v", err)
					}
					selectedNewEpoch := sel.heads[sel.selected].identity.Epoch != oldEpoch
					p, wrong := password, newPassword
					if selectedNewEpoch {
						p, wrong = newPassword, password
					}
					l := &LockedFile{d: crashed, selected: sel, writable: true}
					if _, err := l.Unlock(wrong); err == nil {
						t.Fatal("wrong/old password selected an older head")
					}
					reopened, err := l.Unlock(p)
					if err != nil {
						t.Fatal(err)
					}
					defer reopened.Close()
					got, err := reopened.ReadRecord(object)
					if err != nil {
						t.Fatal(err)
					}
					if name != "commit" {
						if string(got) != "old payload" {
							t.Fatal("rekey altered payload")
						}
					} else if string(got) != "old payload" && string(got) != "new payload" {
						t.Fatal("mixed commit payload", string(got))
					}
					if err = reopened.Verify(); err != nil {
						t.Fatal("published incomplete graph", err)
					}
					if reopened.Health().Degraded {
						if err = reopened.RepairHead(id(240, 1, 1)); err != nil {
							t.Fatal("explicit torn-head repair", err)
						}
					} else if reopened.Health().NeedsRecovery {
						if err = reopened.FinishMirror(); err != nil {
							t.Fatal("resume published epoch mirror", err)
						}
					}
					if reopened.Health().NeedsRecovery {
						t.Fatal("recovery remained pending")
					}
				})
			}
		}
	}
}
