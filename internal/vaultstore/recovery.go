package vaultstore

import (
	f "bei3mat6.mygo/internal/vaultformat"
	"math"
)

func (l *LockedFile) UnlockRecovery(code string) (*Store, error) {
	if l.d == nil {
		return nil, f.ErrClosed
	}
	h := l.selected.heads[l.selected.selected]
	if h.recovery.ID == (f.ID{}) {
		return nil, f.ErrAuth
	}
	key, err := h.recovery.Unwrap(code, h.identity)
	if err != nil {
		return nil, err
	}
	key, err = l.selected.verifyKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	s := &Store{h: h, writable: l.writable, health: l.selected.health}
	if err = s.installKey(key); err != nil {
		return nil, err
	}
	root, err := readNode(l.d, s.c, h, h.root)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.d, s.root = l.d, root
	l.d = nil
	return s, nil
}

// RecoverPassword must only be reachable immediately after recovery unlock.
func (s *Store) RecoverPassword(password []byte, kdf uint16, operation f.ID) error {
	return s.resetPassword(password, kdf, operation)
}

// SetRecovery always rotates the root first, so disabling/regenerating a code
// revokes that code for future commits, not merely the visible head slot.
func (s *Store) SetRecovery(password []byte, enable bool, kdf uint16, operation f.ID) (string, error) {
	if err := s.Rotate(password, password, kdf, operation); err != nil {
		return "", err
	}
	if !enable {
		return "", nil
	}
	var slot f.RecoverySlot
	var code string
	err := s.withKey(func(key *f.RootKey) error { var e error; slot, code, e = f.WrapRecovery(*key, s.h.identity); return e })
	if err != nil {
		return "", err
	}
	if s.h.seq > math.MaxUint64-2 || s.h.revision == math.MaxUint64 {
		return "", ErrCorrupt
	}
	root := s.root
	root.revision++
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		return "", err
	}
	ref, err := w.node(root)
	if err != nil {
		return "", err
	}
	h := s.h
	h.recovery = slot
	h.physical = 1 - h.physical
	h.seq++
	h.revision++
	h.root = ref
	h.state = credentialsNeedMirror
	h.operation = operation
	h.end, err = w.finish()
	if err != nil {
		return "", err
	}
	if err = s.writeHead(h); err != nil {
		return "", err
	}
	s.h, s.root = h, root
	s.health.NeedsRecovery = true
	if err = s.FinishMirror(); err != nil {
		return "", err
	}
	return code, nil
}

func (s *Store) Reauthenticate(password []byte) error {
	if err := s.check(false); err != nil {
		return err
	}
	key, err := s.h.slot.Unwrap(password, s.h.identity)
	if err != nil {
		return err
	}
	defer clear(key[:])
	match, e := s.matchesKey(&key)
	if e != nil {
		return e
	}
	if !match {
		return f.ErrAuth
	}
	return nil
}
