package vaultstore

import (
	"math"

	f "bei3mat6.mygo/internal/vaultformat"
)

type Counts struct{ Entries, Settings, Drafts, Indexes, Blobs, BlobBytes, BlobChunks, RecoveryEvents uint64 }
type SystemIDs struct{ Settings, Drafts, Index f.ID }

func (c Counts) fields() [8]uint64 {
	return [8]uint64{c.Entries, c.Settings, c.Drafts, c.Indexes, c.Blobs, c.BlobBytes, c.BlobChunks, c.RecoveryEvents}
}
func countsFrom(v [8]uint64) Counts { return Counts{v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]} }
func (c Counts) replace(old, new Counts) (Counts, error) {
	a, b, d := c.fields(), old.fields(), new.fields()
	for j := range a {
		if b[j] > a[j] || d[j] > math.MaxUint64-(a[j]-b[j]) {
			return Counts{}, ErrCorrupt
		}
		a[j] = a[j] - b[j] + d[j]
	}
	return countsFrom(a), nil
}
func countRef(r f.Ref) Counts {
	switch r.Kind {
	case f.EntryRecord:
		return Counts{Entries: 1}
	case f.SettingsRecord:
		return Counts{Settings: 1}
	case f.DraftRecord:
		return Counts{Drafts: 1}
	case f.RecoveryEvent:
		return Counts{RecoveryEvents: 1}
	}
	return Counts{}
}
func (s *Store) Counts() Counts       { return s.root.counts }
func (s *Store) SystemIDs() SystemIDs { return s.root.systems }
func (s SystemIDs) valid(root f.ID) bool {
	return s.Settings != (f.ID{}) && s.Drafts != (f.ID{}) && s.Index == (f.ID{}) && s.Settings != s.Drafts && s.Settings != root && s.Drafts != root
}
func (s SystemIDs) accepts(id f.ID, k f.Kind) bool {
	if id == s.Settings {
		return k == f.SettingsRecord
	}
	if id == s.Drafts {
		return k == f.DraftRecord
	}
	return k != f.SettingsRecord
}
func (s *Store) summary(r f.Ref) (Counts, error) {
	if r.Kind != f.BlobMeta {
		return countRef(r), nil
	}
	n, err := s.readLocator(r)
	if err != nil {
		return Counts{}, err
	}
	return Counts{Blobs: 1, BlobBytes: n.total, BlobChunks: uint64(n.chunks)}, nil
}
func (s *Store) replaceCounts(current, old, next Counts) (Counts, error) {
	value, err := current.replace(old, next)
	if err != nil {
		s.health.NeedsRecovery = true
	}
	return value, err
}
