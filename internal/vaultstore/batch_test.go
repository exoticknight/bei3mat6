package vaultstore

import (
	"bytes"
	"errors"
	"os"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestEntryBatchAtomicFailureAndTwoEntryRegions(t *testing.T) {
	s, path := mustCreate(t)
	a, b, c := id(10, 20, 1), id(10, 20, 2), id(11, 20, 3)
	if err := putDualFixture(s, a, []byte("old summary"), []byte("old"), id(230, 1, 1)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	baseline, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	operation := func(st *Store) error {
		batch, err := st.BeginEntries(st.Revision(), id(230, 2, 1))
		if err != nil {
			return err
		}
		defer batch.Abort()
		for _, v := range []f.ID{a, b, c} {
			if err = batch.PutEntry(v, []byte("new summary"), []byte("new")); err != nil {
				return err
			}
		}
		// Still the old committed graph before Commit, including when another
		// shard or a record in the same leaf has already been appended.
		old, err := st.ReadRecord(a)
		if err != nil || string(old) != "old" {
			t.Fatal("staging changed active root")
		}
		return batch.Commit()
	}
	probe := memoryFile(baseline)
	st := unlockMemory(t, probe, password)
	revision := st.Revision()
	if err = operation(st); err != nil {
		t.Fatal(err)
	}
	if st.Revision() != revision+1 || st.Counts().Entries != 3 {
		t.Fatal("batch was not one publication")
	}
	if err = st.Verify(); err != nil {
		t.Fatal(err)
	}
	trace := append([]diskEvent(nil), probe.trace...)
	st.Close()
	for cut := range trace {
		for _, partial := range []bool{false, true} {
			m := memoryFile(baseline)
			v := unlockMemory(t, m, password)
			m.fault, m.partialOrPersist = cut, partial
			if err = operation(v); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("cut %d: %v", cut, err)
			}
			crash := memoryFile(m.durable)
			reopened := unlockMemory(t, crash, password)
			first, err := reopened.ReadRecord(a)
			if err != nil {
				t.Fatal(err)
			}
			wantNew := bytes.Equal(first, []byte("new"))
			r, err := reopened.lookup(a)
			if err != nil {
				t.Fatal(err)
			}
			summary, err := readFrame(reopened.d, reopened.c, reopened.h, r.SummaryRef())
			if err != nil || (wantNew && string(summary) != "new summary") || (!wantNew && string(summary) != "old summary") {
				t.Fatal("mismatched committed pair", err)
			}
			for _, object := range []f.ID{b, c} {
				data, err := reopened.ReadRecord(object)
				if wantNew {
					if err != nil || string(data) != "new" {
						t.Fatal("partial new graph")
					}
				} else if !errors.Is(err, ErrNotFound) {
					t.Fatal("partial old graph")
				}
			}
			if err = reopened.Verify(); err != nil {
				t.Fatal(err)
			}
			reopened.Close()
		}
	}
}

func TestEntryBatchAbortDeleteAndConflict(t *testing.T) {
	s, _ := mustCreate(t)
	a, b := id(10, 20, 1), id(10, 20, 2)
	if err := s.PutEntry(a, []byte("fixture summary"), []byte("old"), s.Revision(), id(230, 1, 1)); err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	batch, err := s.BeginEntries(before, id(230, 2, 1))
	if err != nil {
		t.Fatal(err)
	}
	if err = batch.Delete(a); err != nil {
		t.Fatal(err)
	}
	if err = batch.PutEntry(b, []byte("fixture summary"), []byte("new")); err != nil {
		t.Fatal(err)
	}
	batch.Abort()
	if s.Revision() != before {
		t.Fatal("abort published")
	}
	if data, err := s.ReadRecord(a); err != nil || string(data) != "old" {
		t.Fatal("abort deleted data")
	}
	batch, err = s.BeginEntries(before, id(230, 2, 2))
	if err != nil {
		t.Fatal(err)
	}
	if err = batch.Delete(a); err != nil {
		t.Fatal(err)
	}
	if err = batch.PutEntry(b, []byte("fixture summary"), []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err = batch.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ReadRecord(a); !errors.Is(err, ErrNotFound) {
		t.Fatal("delete not committed")
	}
	if s.Counts().Entries != 1 {
		t.Fatal("counts after delete/add")
	}
	if _, err = s.BeginEntries(before, id(230, 2, 3)); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision accepted")
	}
}
