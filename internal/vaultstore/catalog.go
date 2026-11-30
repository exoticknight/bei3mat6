package vaultstore

import (
	f "bei3mat6.mygo/internal/vaultformat"
	"errors"
)

type ObjectInfo struct {
	Version f.ID
	ID      f.ID
	Kind    f.Kind
}

func (s *Store) Object(id f.ID) (ObjectInfo, error) {
	r, err := s.lookup(id)
	return ObjectInfo{ID: r.Object, Kind: r.Kind, Version: r.Version}, err
}

func (s *Store) walk(fn func(f.Ref) (bool, error)) error { return s.walkAfter(f.ID{}, fn) }
func (s *Store) walkAfter(after f.ID, fn func(f.Ref) (bool, error)) error {
	if err := s.check(false); err != nil {
		return err
	}
	if len(s.root.refs) == 0 || after == catalogEnd {
		return nil
	}
	var visit func(f.Ref, uint32, f.ID) (bool, error)
	visit = func(ref f.Ref, level uint32, lower f.ID) (bool, error) {
		n, err := readCatalog(s.d, s.c, s.h, ref, level, lower)
		if err != nil {
			return false, err
		}
		for _, r := range n.refs {
			if compareID(r.Object, after) > 0 {
				var more bool
				if level == 0 {
					more, err = fn(r)
				} else {
					more, err = visit(r, level-1, lower)
				}
				if err != nil || !more {
					return more, err
				}
			}
			lower = r.Object
		}
		return true, nil
	}
	_, err := visit(s.root.refs[0], s.root.ordinal, f.ID{})
	return err
}
func (s *Store) List(after f.ID, limit int) ([]ObjectInfo, error) {
	if limit < 1 || limit > 256 {
		return nil, ErrUnsupported
	}
	var result []ObjectInfo
	err := s.walkAfter(after, func(r f.Ref) (bool, error) {
		result = append(result, ObjectInfo{ID: r.Object, Kind: r.Kind})
		return len(result) < limit, nil
	})
	return result, err
}
func compareID(a, b f.ID) int {
	for j := range a {
		if a[j] < b[j] {
			return -1
		}
		if a[j] > b[j] {
			return 1
		}
	}
	return 0
}

// VisitRecords is the worker's full business-Verify seam. Each plaintext is
// cleared after the trusted callback returns; attachments remain undecoded.
func (s *Store) VisitRecords(fn func(f.ID, f.Kind, []byte) error) error {
	return s.visitRecords(false, fn)
}

// VisitEntryRecords filters before decryption, so unrelated settings/drafts
// do not participate in third-party entry export.
func (s *Store) VisitEntryRecords(fn func(f.ID, f.Kind, []byte) error) error {
	return s.visitRecords(true, fn)
}

func (s *Store) visitRecords(entriesOnly bool, fn func(f.ID, f.Kind, []byte) error) error {
	return s.walk(func(r f.Ref) (bool, error) {
		if r.Kind == f.BlobMeta || r.Kind == f.RecoveryEvent || (entriesOnly && r.Kind != f.EntryRecord) {
			return true, nil
		}
		b, err := s.ReadRecord(r.Object)
		if err != nil {
			return false, err
		}
		defer clear(b)
		if err = fn(r.Object, r.Kind, b); err != nil {
			return false, err
		}
		return true, nil
	})
}

// VisitEntrySummariesAfter walks a bounded batch against the current committed
// tree. It decrypts only the summary prefix and does not fetch the body.
func (s *Store) VisitEntrySummariesAfter(after f.ID, limit int, fn func(f.ID, []byte) error) error {
	if limit < 1 || limit > 256 {
		return ErrUnsupported
	}
	read := 0
	return s.walkAfter(after, func(r f.Ref) (bool, error) {
		if r.Kind != f.EntryRecord {
			return true, nil
		}
		b, err := readFrame(s.d, s.c, s.h, r.SummaryRef())
		if err != nil && !errors.Is(err, f.ErrAuth) {
			return false, err
		}
		defer clear(b)
		if err = fn(r.Object, b); err != nil {
			return false, err
		}
		read++
		return read < limit, nil
	})
}

// ReadEntrySummary reads exactly one authenticated prefix, independently of the body.
func (s *Store) ReadEntrySummary(id f.ID) ([]byte, error) {
	r, err := s.lookup(id)
	if err != nil {
		return nil, err
	}
	if r.Kind != f.EntryRecord {
		return nil, ErrNotFound
	}
	b, err := readFrame(s.d, s.c, s.h, r.SummaryRef())
	if errors.Is(err, f.ErrAuth) {
		return nil, ErrSummaryDamaged
	}
	return b, err
}

// DraftSnapshot returns a reference reached through the active authenticated
// catalog. The worker can retain it for its current unlock lifetime.
func (s *Store) DraftSnapshot(id f.ID) (f.Ref, error) {
	ref, err := s.lookup(id)
	if err != nil {
		return f.Ref{}, err
	}
	if ref.Kind != f.DraftRecord || ref.Purpose != f.Draft {
		return f.Ref{}, ErrNotFound
	}
	return ref, nil
}

// ReadDraftSnapshot is called only with a previously authenticated reference
// retained by the worker, never with offsets supplied by the GUI.
func (s *Store) ReadDraftSnapshot(ref f.Ref) ([]byte, error) {
	if err := s.check(false); err != nil {
		return nil, err
	}
	if ref.Kind != f.DraftRecord || ref.Purpose != f.Draft {
		return nil, ErrCorrupt
	}
	wrapped, err := readFrame(s.d, s.c, s.h, ref)
	if err != nil {
		return nil, err
	}
	defer clear(wrapped)
	value, err := f.UnwrapRecord(wrapped)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), value...), nil
}
