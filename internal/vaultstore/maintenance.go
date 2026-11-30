package vaultstore

import (
	"bei3mat6.mygo/internal/securemem"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"math"

	f "bei3mat6.mygo/internal/vaultformat"
)

// Verify authenticates every reachable frame and fixed locator invariant. It
// deliberately does not decode images or replace business-schema validation.
func (s *Store) Verify() error {
	if err := s.check(false); err != nil {
		return err
	}
	err := verifyGraph(s.d, s.c, s.h, s.h.root)
	if err != nil && !errors.Is(err, ErrSummaryDamaged) {
		s.health.NeedsRecovery = true
	}
	return err
}
func verifyGraph(d disk, c *f.Cipher, h head, r f.Ref) error {
	var damaged bool
	_, err := verifyCounts(d, c, h, r, SystemIDs{}, 0, f.ID{}, &damaged)
	if err == nil && damaged {
		return ErrSummaryDamaged
	}
	return err
}
func verifyCounts(d disk, c *f.Cipher, h head, r f.Ref, systems SystemIDs, level uint32, lower f.ID, damaged *bool) (Counts, error) {
	if r.Purpose != f.Meta {
		if !systems.accepts(r.Object, r.Kind) {
			return Counts{}, ErrCorrupt
		}
		b, err := readFrame(d, c, h, r)
		if err != nil {
			return Counts{}, err
		}
		defer clear(b)
		if r.Kind == f.RecoveryEvent {
			if len(b) != 128 || string(b[:8]) != "B3RECV01" || !hmac.Equal(b[8:24], r.Object[:]) || get64(b, 24) == 0 || get64(b, 32) == 0 || get16(b, 40) > 1 || get16(b, 42) != 1 || !zero(b[44:]) {
				return Counts{}, ErrCorrupt
			}
		} else if _, err = f.UnwrapRecord(b); err != nil {
			return Counts{}, err
		}
		if r.Kind == f.EntryRecord {
			summary, e := readFrame(d, c, h, r.SummaryRef())
			clear(summary)
			if errors.Is(e, f.ErrAuth) {
				*damaged = true
			} else if e != nil {
				return Counts{}, e
			}
		}
		return countRef(r), nil
	}
	var n node
	var err error
	if r.Kind == f.CatalogGroup || r.Kind == f.CatalogLeaf {
		n, err = readCatalog(d, c, h, r, level, lower)
	} else {
		n, err = readNode(d, c, h, r)
	}
	if err != nil {
		return Counts{}, err
	}
	if n.kind == f.RootMeta {
		systems = n.systems
	}
	if n.kind == f.BlobMeta {
		if !systems.accepts(r.Object, r.Kind) {
			return Counts{}, ErrCorrupt
		}
		for j := range n.refs {
			m, err := loadChunkMap(d, c, h, n, uint32(j))
			if err != nil {
				return Counts{}, err
			}
			for _, chunk := range m.refs {
				b, err := readFrame(d, c, h, chunk)
				clear(b)
				if err != nil {
					return Counts{}, err
				}
			}
		}
		return Counts{Blobs: 1, BlobBytes: n.total, BlobChunks: uint64(n.chunks)}, nil
	}
	var sum Counts
	childLevel := uint32(0)
	if n.kind == f.RootMeta {
		childLevel = n.ordinal
	}
	if n.kind == f.CatalogGroup {
		childLevel = n.ordinal - 1
	}
	for _, child := range n.refs {
		v, err := verifyCounts(d, c, h, child, systems, childLevel, lower, damaged)
		lower = child.Object
		if err != nil {
			return Counts{}, err
		}
		sum, err = sum.replace(Counts{}, v)
		if err != nil {
			return Counts{}, err
		}
	}
	if n.kind == f.RootMeta && sum != n.counts {
		return Counts{}, ErrCorrupt
	}
	return sum, nil
}

// Rotate reauthenticates the current password and fully reencrypts the live
// graph under an independent random root/epoch. No old-to-new key bridge is
// written. Only the password slot exists in this implementation; recovery is off.
func (s *Store) Rotate(oldPassword, newPassword []byte, kdf uint16, operation f.ID) error {
	if err := s.mutation(s.h.revision, operation); err != nil {
		return err
	}
	if s.h.seq > math.MaxUint64-2 {
		return ErrCorrupt
	}
	if err := newPasswordValid(newPassword); err != nil {
		return err
	}
	old, err := s.h.slot.Unwrap(oldPassword, s.h.identity)
	if err != nil {
		return err
	}
	match, e := s.matchesKey(&old)
	clear(old[:])
	if e != nil {
		return e
	}
	if !match {
		return f.ErrAuth
	}
	return s.resetPassword(newPassword, kdf, operation)
}

// resetPassword is called only after current-password or recovery authentication.
func (s *Store) resetPassword(newPassword []byte, kdf uint16, operation f.ID) error {
	if err := s.mutation(s.h.revision, operation); err != nil {
		return err
	}
	if s.h.seq > math.MaxUint64-2 {
		return ErrCorrupt
	}
	if err := newPasswordValid(newPassword); err != nil {
		return err
	}
	var err error
	var key f.RootKey
	if _, err = rand.Read(key[:]); err != nil {
		return err
	}
	defer clear(key[:])
	h := s.h
	h.recovery = f.RecoverySlot{}
	h.identity.Epoch, err = newID()
	if err != nil {
		return err
	}
	h.slot, err = f.WrapPassword(newPassword, key, h.identity, kdf)
	if err != nil {
		return err
	}
	h.physical = 1 - h.physical
	h.state = rekeyNeedsMirror
	h.seq++
	h.revision++
	h.operation = operation
	k, err := securemem.New(key[:])
	if err != nil {
		return err
	}
	c := f.NewCipherWithKey(k, h.identity)
	owned := false
	defer func() {
		if !owned {
			c.Close()
			k.Close()
		}
	}()
	w, err := s.writer(c, h.identity.Epoch)
	if err != nil {
		return err
	}
	h.root, err = s.reencrypt(w, s.h.root, h.revision)
	if err != nil {
		s.health.NeedsRecovery = true
		return err
	}
	h.end, err = w.finish()
	if err != nil {
		return err
	}
	if err = verifyGraph(s.d, c, h, h.root); err != nil {
		s.health.NeedsRecovery = true
		return err
	}
	// Until this point the old file still has the only published credentials.
	s.c.Close()
	if s.ownsKey {
		s.key.Close()
	}
	s.key, s.c, s.ownsKey = k, c, true
	owned = true
	if err = s.writeHead(h); err != nil {
		return err
	}
	if err = s.reload(newPassword); err != nil {
		return s.fail(err)
	}
	return s.FinishMirror()
}

func (s *Store) reencrypt(w *appendWriter, r f.Ref, newRevision uint64) (f.Ref, error) {
	return s.reencryptGraph(w, r, newRevision, false)
}

// Export omits draft records; rotation uses the complete live graph.
func (s *Store) reencryptGraph(w *appendWriter, r f.Ref, newRevision uint64, omitDrafts bool) (f.Ref, error) {
	if r.Purpose != f.Meta {
		p, err := readFrame(s.d, s.c, s.h, r)
		if err != nil {
			return f.Ref{}, err
		}
		defer clear(p)
		if r.Kind == f.EntryRecord {
			summary, e := readFrame(s.d, s.c, s.h, r.SummaryRef())
			if e != nil {
				return f.Ref{}, e
			}
			defer clear(summary)
			return w.entry(r.Object, summary, p)
		}
		return w.frame(r.Object, r.Purpose, r.Kind, r.Index, p)
	}
	n, err := readNode(s.d, s.c, s.h, r)
	if err != nil {
		return f.Ref{}, err
	}
	if n.kind == f.RootMeta {
		n.revision = newRevision
	}
	if omitDrafts && (n.kind == f.RootMeta || n.kind == f.CatalogGroup || n.kind == f.CatalogLeaf) {
		n.counts.Drafts = 0
		if n.kind == f.CatalogLeaf {
			kept := n.refs[:0]
			for _, child := range n.refs {
				if child.Kind != f.DraftRecord {
					kept = append(kept, child)
				}
			}
			n.refs = kept
		}
	}
	if n.kind == f.BlobMeta {
		for j := range n.refs {
			m, err := loadChunkMap(s.d, s.c, s.h, n, uint32(j))
			if err != nil {
				return f.Ref{}, err
			}
			for k, chunk := range m.refs {
				m.refs[k], err = s.reencrypt(w, chunk, newRevision)
				if err != nil {
					return f.Ref{}, err
				}
			}
			n.refs[j], err = w.node(m)
			if err != nil {
				return f.Ref{}, err
			}
		}
	} else {
		for j, child := range n.refs {
			n.refs[j], err = s.reencryptGraph(w, child, newRevision, omitDrafts)
			if err != nil {
				return f.Ref{}, err
			}
		}
	}
	return w.node(n)
}

// FinishMirror is an explicit recovery operation after inspection/confirmation,
// and is also the final stage of Rotate/RepairHead. It never falls back to an
// older password. Degraded files use RepairHead to leave an authenticated event.
func (s *Store) FinishMirror() error {
	if err := s.check(false); err != nil {
		return err
	}
	if !s.writable {
		return ErrReadOnly
	}
	if s.health.Degraded || (s.h.state != rekeyNeedsMirror && s.h.state != repairNeedsMirror && s.h.state != credentialsNeedMirror) {
		return ErrRecoveryRequired
	}
	if s.h.seq == math.MaxUint64 {
		return ErrCorrupt
	}
	if err := s.Verify(); err != nil {
		return err
	}
	h := s.h
	h.physical = 1 - h.physical
	h.seq++
	h.state = ready
	if err := s.writeHead(h); err != nil {
		return err
	}
	// Read both actual heads back, including both new keyslot copies.
	sel, err := inspect(s.d)
	if err != nil {
		return s.fail(err)
	}
	for j, other := range sel.heads {
		if !sel.valid[j] || other.instance != h.instance || other.identity != h.identity || other.root != h.root || other.revision != h.revision || other.end != h.end || !sameSlot(other.slot, h.slot) || other.recovery != h.recovery {
			return s.fail(ErrCorrupt)
		}
		if err = s.withKey(func(key *f.RootKey) error { return f.VerifyHead(*key, other.identity, sel.raw[j]) }); err != nil {
			return s.fail(err)
		}
	}
	if selected := sel.heads[sel.selected]; selected.seq != h.seq || selected.physical != h.physical || selected.state != ready {
		return s.fail(ErrCorrupt)
	}
	s.h = h
	s.health = Health{Sequence: h.seq, Revision: h.revision, RecoveryEnabled: h.recovery.ID != (f.ID{})}
	return nil
}

// RepairHead requires a separate user decision accepting possible lost saves.
// The operation ID doubles as the recovery event's logical object ID. Device
// anchors are not implemented/enabled, so this cannot assert historical freshness.
func (s *Store) RepairHead(operation f.ID) error {
	if err := s.check(false); err != nil {
		return err
	}
	if !s.writable {
		return ErrReadOnly
	}
	if !s.root.systems.accepts(operation, f.RecoveryEvent) {
		return ErrConflict
	}
	if !s.health.Degraded || operation == (f.ID{}) || s.h.seq > math.MaxUint64-2 || s.h.revision == math.MaxUint64 {
		return ErrRecoveryRequired
	}
	if err := s.Verify(); err != nil {
		return err
	}
	if _, err := s.lookup(operation); !errors.Is(err, ErrNotFound) {
		if err != nil {
			return err
		}
		return ErrConflict
	}
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		return err
	}
	event := make([]byte, 128)
	copy(event, "B3RECV01")
	copy(event[8:24], operation[:])
	put64(event, 24, s.h.seq)
	put64(event, 32, s.h.revision)
	put16(event, 40, 1-s.h.physical)
	put16(event, 42, 1) // incomplete slot, acknowledged
	r, err := w.frame(operation, f.Record, f.RecoveryEvent, f.NoChunk, event)
	clear(event)
	if err != nil {
		return err
	}
	if err = s.publishObject(w, operation, &r, operation, repairNeedsMirror, Counts{RecoveryEvents: 1}); err != nil {
		return err
	}
	return s.FinishMirror()
}
