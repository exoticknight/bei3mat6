package vaultstore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	f "bei3mat6.mygo/internal/vaultformat"
)

func putDualFixture(s *Store, id f.ID, summary, body []byte, op f.ID) error {
	b, err := s.BeginEntries(s.Revision(), op)
	if err != nil {
		return err
	}
	defer b.Abort()
	if err = b.PutEntry(id, summary, body); err != nil {
		return err
	}
	return b.Commit()
}

func samePrefix(n int) f.ID {
	id := f.ID{0xa1, 0xb2}
	binary.BigEndian.PutUint64(id[8:], uint64(n))
	return id
}

type watchedDisk struct {
	disk
	bodies    map[int64]uint32
	bodyReads int
}

func (d *watchedDisk) ReadAt(b []byte, off int64) (int, error) {
	// ReadAt in the store uses the authenticated section's exact offset.
	if _, ok := d.bodies[off]; ok {
		d.bodyReads++
	}
	return d.disk.ReadAt(b, off)
}

func TestV5SamePrefixSplitAndTenThousandSummarySearch(t *testing.T) {
	const count = 10000
	s, path := mustCreate(t)
	for start := 0; start < count; start += 500 {
		b, err := s.BeginEntries(s.Revision(), samePrefix(count+start+1))
		if err != nil {
			t.Fatal(err)
		}
		for i := start; i < min(start+500, count); i++ {
			if err = b.PutEntry(samePrefix(i+1), fmt.Appendf(nil, "title-%05d", i), []byte("body-only-sentinel")); err != nil {
				t.Fatal(err)
			}
		}
		if err = b.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if s.root.ordinal < 2 {
		t.Fatalf("root height %d, expected internal split and root growth", s.root.ordinal)
	}
	s.Close()
	s = unlock(t, path, password, true)
	scan := func(label, query string) {
		t.Helper()
		watcher := &watchedDisk{disk: s.d, bodies: map[int64]uint32{}}
		if err := s.walk(func(r f.Ref) (bool, error) { watcher.bodies[int64(r.Offset)] = r.CipherLen; return true, nil }); err != nil {
			t.Fatal(err)
		}
		s.d = watcher
		defer func() { s.d = watcher.disk }()
		started := time.Now()
		var after f.ID
		var first time.Duration
		total, found := 0, 0
		for {
			n := 0
			if err := s.VisitEntrySummariesAfter(after, 256, func(id f.ID, b []byte) error {
				if compareID(id, after) <= 0 {
					return errors.New("unordered or duplicate key")
				}
				after = id
				if strings.Contains(string(b), "body-only-sentinel") {
					return errors.New("body in search")
				}
				if strings.Contains(string(b), query) {
					found++
				}
				n++
				total++
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if first == 0 {
				first = time.Since(started)
			}
			if n < 256 {
				break
			}
		}
		if total != count || found != 1 || watcher.bodyReads != 0 {
			t.Fatalf("summaries=%d hits=%d body reads=%d", total, found, watcher.bodyReads)
		}
		t.Logf("%s: first summary batch %v; complete %v; entries %d; body reads %d", label, first, time.Since(started), total, watcher.bodyReads)
	}
	scan("reopened", "title-09999")
	if err := putDualFixture(s, samePrefix(1), []byte("edited-canary"), []byte("body-only-sentinel"), samePrefix(50000)); err != nil {
		t.Fatal(err)
	}
	data, err := s.ReadRecord(samePrefix(1))
	if err != nil || string(data) != "body-only-sentinel" {
		t.Fatal("point lookup", err)
	}
	scan("edited", "edited-canary")
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestV5SwappedSummaryFailsWithoutLosingBody(t *testing.T) {
	s, path := mustCreate(t)
	for i := 1; i <= 2; i++ {
		if err := putDualFixture(s, samePrefix(i), []byte("title"), []byte("body"), samePrefix(i+10)); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := s.lookup(samePrefix(1))
	b, _ := s.lookup(samePrefix(2))
	s.Close()
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	ra, rb := a.SummaryRef(), b.SummaryRef()
	raw := make([]byte, rb.CipherLen)
	if _, err = file.ReadAt(raw, int64(rb.Offset)); err == nil {
		_, err = file.WriteAt(raw, int64(ra.Offset))
	}
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	s = unlock(t, path, password, true)
	if _, err = readFrame(s.d, s.c, s.h, ra); !errors.Is(err, f.ErrAuth) {
		t.Fatal("wrong summary accepted", err)
	}
	body, err := s.ReadRecord(a.Object)
	if err != nil || !bytes.Equal(body, []byte("body")) {
		t.Fatal("body was not separately readable", err)
	}
}
