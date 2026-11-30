package vaultstore

import (
	"errors"
	"io"
	"sort"

	f "bei3mat6.mygo/internal/vaultformat"
)

// EntryBatch streams validated business records to an unreachable encrypted tail. Only
// Commit publishes a root/head. The Store must have one owner until Abort or
// Commit; unrelated mutations must not be interleaved with this transaction.
// Metadata is bounded to 65536 changed records; plaintext is never retained.
type EntryBatch struct {
	s         *Store
	w         *appendWriter
	revision  uint64
	operation f.ID
	changes   map[f.ID]*f.Ref
	blobs     map[f.ID]Counts
	ended     bool
}

func (s *Store) BeginEntries(revision uint64, operation f.ID) (*EntryBatch, error) {
	if err := s.mutation(revision, operation); err != nil {
		return nil, err
	}
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		return nil, err
	}
	return &EntryBatch{s: s, w: w, revision: revision, operation: operation, changes: map[f.ID]*f.Ref{}}, nil
}
func (b *EntryBatch) Abort() { b.ended = true; clear(b.changes); clear(b.blobs) }

func (b *EntryBatch) CheckNewBlob(id f.ID, size uint64) error {
	if err := b.check(id, f.BlobMeta, false); err != nil {
		return err
	}
	if size > maxBlob {
		return ErrUnsupported
	}
	if _, err := b.s.lookup(id); !errors.Is(err, ErrNotFound) {
		if err == nil {
			return ErrConflict
		}
		return err
	}
	return nil
}

func (b *EntryBatch) PutNewBlob(id f.ID, src io.Reader, size uint64) error {
	if err := b.CheckNewBlob(id, size); err != nil {
		return err
	}
	r, counts, err := writeBlob(b.w, id, src, size)
	if err != nil {
		return err
	}
	if b.blobs == nil {
		b.blobs = map[f.ID]Counts{}
	}
	b.blobs[id], b.changes[id] = counts, &r
	return nil
}
func (b *EntryBatch) check(id f.ID, kind f.Kind, deleting bool) error {
	if b.ended {
		return f.ErrClosed
	}
	if err := b.s.mutation(b.revision, b.operation); err != nil {
		return err
	}
	if id == (f.ID{}) || (!deleting && !b.s.root.systems.accepts(id, kind)) || len(b.changes) >= 131073 {
		return ErrConflict
	}
	if _, ok := b.changes[id]; ok {
		return ErrConflict
	}
	r, err := b.s.lookup(id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if deleting && errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil && ((!deleting && r.Kind != kind) || (deleting && r.Kind != f.EntryRecord && r.Kind != f.SettingsRecord && r.Kind != f.DraftRecord)) {
		return ErrConflict
	}
	return nil
}

func (b *EntryBatch) PutRecord(id f.ID, kind f.Kind, payload []byte) error {
	return b.putRecord(id, kind, nil, payload)
}

func (b *EntryBatch) PutEntry(id f.ID, summary, payload []byte) error {
	if len(summary) == 0 {
		return f.ErrFormat
	}
	return b.putRecord(id, f.EntryRecord, summary, payload)
}

func (b *EntryBatch) putRecord(id f.ID, kind f.Kind, summary, payload []byte) error {
	purpose, err := recordPurpose(kind)
	if err != nil {
		return err
	}
	if err := b.check(id, kind, false); err != nil {
		return err
	}
	wrapped, err := f.WrapRecord(payload)
	if err != nil {
		return err
	}
	defer clear(wrapped)
	var r f.Ref
	if kind == f.EntryRecord {
		if len(summary) == 0 {
			return f.ErrFormat
		}
		r, err = b.w.entry(id, summary, wrapped)
	} else {
		r, err = b.w.frame(id, purpose, kind, f.NoChunk, wrapped)
	}
	if err == nil {
		b.changes[id] = &r
	}
	return err
}
func (b *EntryBatch) Delete(id f.ID) error {
	if err := b.check(id, 0, true); err != nil {
		return err
	}
	b.changes[id] = nil
	return nil
}
func (b *EntryBatch) Commit() error {
	if b.ended {
		return f.ErrClosed
	}
	defer b.Abort()
	s := b.s
	if err := s.mutation(b.revision, b.operation); err != nil {
		return err
	}
	if len(b.changes) == 0 {
		return ErrConflict
	}
	edits := make([]catalogChange, 0, len(b.changes))
	counts := s.root.counts
	for id, value := range b.changes {
		var previous, next Counts
		old, err := s.lookup(id)
		if err == nil {
			previous = countRef(old)
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		if value != nil {
			if value.Kind == f.BlobMeta {
				next = b.blobs[id]
			} else {
				next = countRef(*value)
			}
		}
		counts, err = s.replaceCounts(counts, previous, next)
		if err != nil {
			return err
		}
		edits = append(edits, catalogChange{id, value})
	}
	sort.Slice(edits, func(i, j int) bool { return compareID(edits[i].id, edits[j].id) < 0 })
	return s.publishCatalog(b.w, edits, counts, b.operation, ready)
}

// VisitStagedEntrySummaries lets the worker validate relations for entries
// already staged in a mixed edit/delete transaction before publication.
func (b *EntryBatch) VisitStagedEntrySummaries(fn func(f.ID, []byte) error) error {
	if b.ended {
		return f.ErrClosed
	}
	h := b.s.h
	h.end = b.w.at
	for id, r := range b.changes {
		if r == nil || r.Kind != f.EntryRecord {
			continue
		}
		raw, err := readFrame(b.s.d, b.s.c, h, r.SummaryRef())
		if err != nil {
			return err
		}
		err = fn(id, raw)
		clear(raw)
		if err != nil {
			return err
		}
	}
	return nil
}
