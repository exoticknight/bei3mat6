// Package vaultstore implements the E-5 append-only file engine. It is intended
// for a single-owner vault worker, not concurrent UI calls. It does not provide
// the worker's OS sandbox, business codec, or production durability assurance.
package vaultstore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"

	f "bei3mat6.mygo/internal/vaultformat"
)

const headB = 131072
const alignment = 65536
const currentFormat = 5

type maintenance uint16

const (
	initializing          maintenance = 1
	ready                 maintenance = 2
	rekeyNeedsMirror      maintenance = 3
	repairNeedsMirror     maintenance = 4
	credentialsNeedMirror maintenance = 5
)

var (
	ErrSummaryDamaged   = errors.New("条目摘要损坏，请在条目详情重建摘要")
	ErrCorrupt          = errors.New("invalid vault file")
	ErrUnsupported      = errors.New("unsupported vault format/profile")
	ErrLocked           = errors.New("vault is already open for writing by another instance")
	ErrRecoveryRequired = errors.New("vault requires explicit recovery")
	ErrReadOnly         = errors.New("vault is read only")
	ErrConflict         = errors.New("vault revision conflict")
	ErrNotFound         = errors.New("vault object not found")
	ErrOutcomeUnknown   = errors.New("vault write failed; close and reopen to determine committed outcome")
)

type head struct {
	physical           uint16
	state              maintenance
	instance           f.ID
	identity           f.Identity
	seq, revision, end uint64
	operation          f.ID
	root               f.Ref
	slot               f.PasswordSlot
	recovery           f.RecoverySlot
}

func (h head) encode(key f.RootKey) ([]byte, error) {
	b := make([]byte, f.HeadFieldsSize)
	copy(b, "B3VAULT1")
	// v5 has a new catalog and entry layout.
	put16(b, 8, currentFormat)
	put16(b, 10, currentFormat)
	put16(b, 12, h.physical)
	put16(b, 14, 1)
	put16(b, 16, 2)
	put16(b, 18, uint16(h.state))
	put16(b, 20, 1)
	copy(b[24:40], h.instance[:])
	copy(b[40:56], h.identity.Vault[:])
	copy(b[56:72], h.identity.Salt[:])
	copy(b[72:88], h.identity.Epoch[:])
	put64(b, 88, h.seq)
	put64(b, 96, h.revision)
	copy(b[104:120], h.operation[:])
	put64(b, 120, h.end)
	r, err := h.root.MarshalBinary()
	if err != nil {
		return nil, err
	}
	copy(b[128:224], r)
	put16(b, 256, 1)
	put16(b, 258, 1)
	put16(b, 260, h.slot.KDF)
	copy(b[264:280], h.slot.ID[:])
	copy(b[280:296], h.slot.Salt[:])
	copy(b[296:356], h.slot.Wrapped[:])
	if h.recovery.ID != (f.ID{}) {
		put16(b, 512, 1)
		copy(b[520:536], h.recovery.ID[:])
		copy(b[536:596], h.recovery.Wrapped[:])
	}
	return f.SealHead(key, h.identity, b)
}

func decodeHead(b []byte, physical uint16) (head, error) {
	var h head
	if len(b) != f.HeadSize || !f.HeadDigestValid(b) {
		return h, ErrCorrupt
	}
	if string(b[:8]) != "B3VAULT1" || get16(b, 8) != currentFormat || get16(b, 10) != currentFormat || get16(b, 14) != 1 || get16(b, 16) != 2 || get16(b, 20) != 1 {
		return h, ErrUnsupported
	}
	if get16(b, 256) != 1 || get16(b, 258) != 1 || (get16(b, 260) != 1 && get16(b, 260) != 2) {
		return h, ErrUnsupported
	}
	if get16(b, 12) != physical || !zero(b[22:24]) || !zero(b[224:256]) || !zero(b[262:264]) || !zero(b[356:512]) || !zero(b[514:520]) || !zero(b[596:f.HeadFieldsSize]) {
		return h, ErrCorrupt
	}
	h.physical = physical
	h.state = maintenance(get16(b, 18))
	if h.state < initializing || h.state > credentialsNeedMirror {
		return h, ErrUnsupported
	}
	copy(h.instance[:], b[24:40])
	copy(h.identity.Vault[:], b[40:56])
	copy(h.identity.Salt[:], b[56:72])
	copy(h.identity.Epoch[:], b[72:88])
	h.seq = get64(b, 88)
	h.revision = get64(b, 96)
	copy(h.operation[:], b[104:120])
	h.end = get64(b, 120)
	var err error
	h.root, err = f.ParseRef(b[128:224])
	if err != nil {
		return h, ErrCorrupt
	}
	h.slot.KDF = get16(b, 260)
	copy(h.slot.ID[:], b[264:280])
	copy(h.slot.Salt[:], b[280:296])
	copy(h.slot.Wrapped[:], b[296:356])
	if get16(b, 512) > 1 {
		return h, ErrUnsupported
	}
	if get16(b, 512) == 1 {
		copy(h.recovery.ID[:], b[520:536])
		copy(h.recovery.Wrapped[:], b[536:596])
		if h.recovery.ID == (f.ID{}) {
			return h, ErrCorrupt
		}
	} else if !zero(b[520:596]) {
		return h, ErrCorrupt
	}
	if h.seq == 0 || h.revision == 0 || h.end < f.BodyStart || h.end > math.MaxInt64 || h.end%alignment != 0 || h.root.Purpose != f.Meta || h.root.Kind != f.RootMeta || h.instance == (f.ID{}) || h.identity.Vault == (f.ID{}) || h.identity.Epoch == (f.ID{}) || h.identity.Salt == (f.ID{}) || h.operation == (f.ID{}) || h.slot.ID == (f.ID{}) || h.slot.Salt == (f.ID{}) {
		return h, ErrCorrupt
	}
	return h, nil
}

// Health is available before requesting a password. It is not authenticated
// until Unlock succeeds, and never asserts that a snapshot is the latest one.
type Health struct {
	Degraded           bool
	NeedsRecovery      bool
	RecoveryEnabled    bool
	Sequence, Revision uint64
}

type selection struct {
	raw      [2][]byte
	heads    [2]head
	valid    [2]bool
	selected int
	health   Health
}

func inspect(d disk) (selection, error) {
	var s selection
	for j, off := range []int64{0, headB} {
		b := make([]byte, f.HeadSize)
		n, err := d.ReadAt(b, off)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return s, err
		}
		if n != len(b) || !f.HeadDigestValid(b) {
			s.health.Degraded = true
			continue
		}
		h, err := decodeHead(b, uint16(j))
		if err != nil {
			return s, err
		} // never discard a digest-valid newer format
		s.raw[j], s.heads[j], s.valid[j] = b, h, true
	}
	if !s.valid[0] && !s.valid[1] {
		return s, ErrCorrupt
	}
	if s.valid[0] && s.valid[1] {
		a, b := s.heads[0], s.heads[1]
		if a.instance != b.instance || a.identity.Vault != b.identity.Vault || a.identity.Salt != b.identity.Salt || a.seq == b.seq {
			return s, ErrCorrupt
		}
		if b.seq > a.seq {
			s.selected = 1
		}
	} else if s.valid[1] {
		s.selected = 1
	}
	h := s.heads[s.selected]
	s.health.Sequence, s.health.Revision = h.seq, h.revision
	s.health.NeedsRecovery = s.health.Degraded || h.state != ready
	s.health.RecoveryEnabled = h.recovery.ID != (f.ID{})
	if h.state == initializing {
		return s, ErrRecoveryRequired
	}
	return s, nil
}

func (s selection) authenticate(password []byte) (f.RootKey, error) {
	h := s.heads[s.selected]
	key, err := h.slot.Unwrap(password, h.identity)
	if err != nil {
		return f.RootKey{}, err
	}
	return s.verifyKey(key)
}
func (s selection) verifyKey(key f.RootKey) (f.RootKey, error) {
	h := s.heads[s.selected]
	var err error
	fail := func(e error) (f.RootKey, error) { clear(key[:]); return f.RootKey{}, e }
	if err = f.VerifyHead(key, h.identity, s.raw[s.selected]); err != nil {
		return fail(err)
	}
	other := 1 - s.selected
	if s.valid[other] {
		old := s.heads[other]
		if old.identity.Epoch == h.identity.Epoch {
			if err = f.VerifyHead(key, h.identity, s.raw[other]); err != nil {
				return fail(err)
			}
			if old.revision > h.revision || (old.revision == h.revision && old.root != h.root) {
				return fail(ErrCorrupt)
			}
		} else if h.state != rekeyNeedsMirror || h.seq != old.seq+1 || old.seq == math.MaxUint64 || h.revision != old.revision+1 || old.revision == math.MaxUint64 {
			return fail(ErrCorrupt)
		}
	}
	return key, nil
}

func sameSlot(a, b f.PasswordSlot) bool {
	return a.ID == b.ID && a.Salt == b.Salt && a.KDF == b.KDF && bytes.Equal(a.Wrapped[:], b.Wrapped[:])
}
func zero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
func put16(b []byte, o int, v uint16) { binary.LittleEndian.PutUint16(b[o:], v) }
func put32(b []byte, o int, v uint32) { binary.LittleEndian.PutUint32(b[o:], v) }
func put64(b []byte, o int, v uint64) { binary.LittleEndian.PutUint64(b[o:], v) }
func get16(b []byte, o int) uint16    { return binary.LittleEndian.Uint16(b[o:]) }
func get32(b []byte, o int) uint32    { return binary.LittleEndian.Uint32(b[o:]) }
func get64(b []byte, o int) uint64    { return binary.LittleEndian.Uint64(b[o:]) }
