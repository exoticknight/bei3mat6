package vaultstore

import (
	"crypto/rand"
	"fmt"

	f "bei3mat6.mygo/internal/vaultformat"
)

// ExportNew writes only the authenticated live graph to an exclusively created
// output, excluding working drafts. No valid ready head exists until the graph is flushed and
// independently verified. Backup retains credentials; RestoreNew uses a new
// identity/root/password and disables recovery by default.
func (s *Store) ExportNew(path string, current, newPassword []byte, kdf uint16, independent bool) error {
	if err := s.check(false); err != nil {
		return err
	}
	key, err := s.h.slot.Unwrap(current, s.h.identity)
	if err != nil {
		return err
	}
	match, e := s.matchesKey(&key)
	clear(key[:])
	if e != nil {
		return e
	}
	if !match {
		return f.ErrAuth
	}
	h := s.h
	h.instance, err = newID()
	if err != nil {
		return err
	}
	defer clear(key[:])
	if independent {
		if err = newPasswordValid(newPassword); err != nil {
			return err
		}
		for _, id := range []*f.ID{&h.identity.Vault, &h.identity.Salt, &h.identity.Epoch} {
			*id, err = newID()
			if err != nil {
				return err
			}
		}
		if _, err = rand.Read(key[:]); err != nil {
			return err
		}
		h.slot, err = f.WrapPassword(newPassword, key, h.identity, kdf)
		if err != nil {
			return err
		}
		h.recovery = f.RecoverySlot{}
	}
	d, err := openOwned(path, true, true)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrExportDestination, err)
	}
	target := &Store{d: d, h: h, writable: true}
	if independent {
		if err = target.installKey(key); err != nil {
			d.Close()
			return err
		}
	} else {
		target.key = s.key
		target.c = f.NewCipherWithKey(s.key, h.identity)
	}
	defer target.Close()
	w := &appendWriter{s: target, c: target.c, epoch: h.identity.Epoch, at: f.BodyStart}
	h.seq, h.revision, h.physical, h.state = 1, 1, 0, initializing
	h.operation, err = newID()
	if err != nil {
		return err
	}
	h.root, err = s.reencryptGraph(w, s.h.root, 1, true)
	if err != nil {
		return err
	}
	h.end, err = w.finish()
	if err != nil {
		return err
	}
	if err = verifyGraph(d, target.c, h, h.root); err != nil {
		return err
	}
	if err = target.writeHead(h); err != nil {
		return err
	}
	h.seq, h.physical, h.state = 2, 1, ready
	if err = target.writeHead(h); err != nil {
		return err
	}
	if err = syncParent(path); err != nil {
		return target.fail(err)
	}
	return nil
}
