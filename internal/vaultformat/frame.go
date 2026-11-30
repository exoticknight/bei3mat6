// Package vaultformat implements the E-5 authenticated byte primitives.
// It is not a file/session API or a process isolation boundary. Its caller must
// be the single-owner vault worker; business codecs never receive its keys.
// The format remains under review until the commit/rekey engine is verified.
package vaultformat

import (
	"bei3mat6.mygo/internal/securemem"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	BodyStart         = 262144
	MaxPayload        = 1 << 20
	MaxEntryView      = MaxPayload + 8192 // IPC headroom for field identities and redaction markers
	MaxSummaryPayload = 160 << 10         // includes up to 1,024 worker-only link IDs; maximal TOTP summary is 152,900 bytes
	RefSize           = 96
	NoChunk           = math.MaxUint32
)

type ID [16]byte
type RootKey [32]byte

type Purpose uint16

const (
	Meta         Purpose = 2
	Record       Purpose = 3
	Chunk        Purpose = 4
	Thumbnail    Purpose = 5
	Draft        Purpose = 6
	EntrySummary Purpose = 7
)

type Kind uint16

const (
	RootMeta Kind = 1 + iota
	CatalogGroup
	CatalogLeaf
	BlobMeta
	ChunkMap
	BlobChunk
	EntryRecord
	SettingsRecord
	ThumbnailPixels
	DraftRecord
	RecoveryEvent
	_ // retired index record kind
)

type Identity struct{ Vault, Epoch, Salt ID }

// Ref is obtained only from an authenticated parent, not from a frame header.
// Offset is assigned once by the append writer and is intentionally not in AAD.
type Ref struct {
	Object, Version, Frame         ID
	Offset                         uint64
	CipherLen, ValidLen, PaddedLen uint32
	Purpose                        Purpose
	Kind                           Kind
	Index                          uint32
	Padding                        uint16
	SummaryLen                     uint32 // authenticated parent only; entry body reference
}

var (
	ErrFormat = errors.New("invalid vault frame format")
	ErrAuth   = errors.New("vault authentication failed")
	ErrClosed = errors.New("vault cipher closed")
)

// Cipher borrows the Store's single protected epoch key. NewCipher retains its
// historical primitive entry point with an independently owned protected key.
// Temporary crypto implementation state is not an off-heap guarantee.
type Cipher struct {
	key      *securemem.Secret
	ownKey   bool
	initErr  error
	identity Identity
	closed   bool
}

func NewCipher(key RootKey, identity Identity) *Cipher {
	defer clear(key[:])
	k, err := securemem.New(key[:])
	return &Cipher{key: k, ownKey: true, initErr: err, identity: identity}
}
func NewCipherWithKey(key *securemem.Secret, identity Identity) *Cipher {
	return &Cipher{key: key, identity: identity}
}
func (c *Cipher) Close() {
	if c.ownKey {
		c.key.Close()
	}
	c.closed = true
}
func (c *Cipher) deriveFrame(ctx []byte) (out []byte, err error) {
	if c.initErr != nil {
		return nil, c.initErr
	}
	err = c.key.WithBytes(func(key []byte) error {
		var e error
		out, e = hkdf.Key(sha256.New, key, c.identity.Salt[:], string(append([]byte("B3F-KDF1"), ctx...)), 32)
		return e
	})
	if err != nil {
		clear(out)
		out = nil
	}
	return
}

func paddingFor(p Purpose, k Kind, n uint32, index uint32) (uint16, uint32, error) {
	if n > MaxPayload {
		return 0, 0, ErrFormat
	}
	var profile uint16
	var minimum uint32
	switch {
	case p == Meta && k >= RootMeta && k <= ChunkMap && index == NoChunk:
		if n < 256 || n > 65536 {
			return 0, 0, ErrFormat
		}
		return 0, n, nil
	case p == Record && (k == EntryRecord || k == SettingsRecord || k == RecoveryEvent) && index == NoChunk:
		profile, minimum = 2, 1024
	case p == EntrySummary && k == EntryRecord && index == NoChunk && n <= MaxSummaryPayload:
		profile, minimum = 2, 1024
	case p == Draft && k == DraftRecord && index == NoChunk:
		profile, minimum = 2, 1024
	case p == Chunk && k == BlobChunk && index != NoChunk:
		profile, minimum = 1, 4096
	case p == Thumbnail && k == ThumbnailPixels && index != NoChunk:
		profile, minimum = 1, 4096
	default:
		return 0, 0, ErrFormat
	}
	if n == 0 {
		return 0, 0, ErrFormat
	} // zero-length blob has no frames
	for minimum < n {
		minimum <<= 1
	}
	return profile, minimum, nil
}

func (r Ref) validate() error {
	profile, padded, err := paddingFor(r.Purpose, r.Kind, r.ValidLen, r.Index)
	if err != nil || r.Padding != profile || r.PaddedLen != padded || r.CipherLen != padded+40 {
		return ErrFormat
	}
	if r.SummaryLen != 0 && (r.Kind != EntryRecord || r.Purpose != Record || r.SummaryLen > MaxSummaryPayload) {
		return ErrFormat
	}
	if r.Object == (ID{}) || r.Version == (ID{}) || r.Frame == (ID{}) {
		return ErrFormat
	}
	return nil
}

// ValidateRange must run before ReadAt, int64 conversion, or allocation. It
// checks both logical and actual lengths without overflow-prone offset+length.
func (r Ref) ValidateRange(committedEnd, fileSize uint64) error {
	if err := r.validate(); err != nil {
		return err
	}
	if committedEnd < BodyStart || committedEnd > math.MaxInt64 || fileSize > math.MaxInt64 ||
		committedEnd > fileSize || r.Offset < BodyStart || r.Offset > committedEnd ||
		uint64(r.CipherLen) > committedEnd-r.Offset {
		return ErrFormat
	}
	if r.SummaryLen != 0 {
		sr := r.SummaryRef()
		if sr.Offset > r.Offset || sr.Offset < BodyStart {
			return ErrFormat
		}
	}
	return nil
}

func (r Ref) MarshalBinary() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	b := make([]byte, RefSize)
	copy(b[0:16], r.Object[:])
	copy(b[16:32], r.Version[:])
	copy(b[32:48], r.Frame[:])
	binary.LittleEndian.PutUint64(b[48:56], r.Offset)
	binary.LittleEndian.PutUint32(b[56:60], r.CipherLen)
	binary.LittleEndian.PutUint32(b[60:64], r.ValidLen)
	binary.LittleEndian.PutUint32(b[64:68], r.PaddedLen)
	binary.LittleEndian.PutUint16(b[68:70], uint16(r.Purpose))
	binary.LittleEndian.PutUint16(b[70:72], uint16(r.Kind))
	binary.LittleEndian.PutUint32(b[72:76], r.Index)
	binary.LittleEndian.PutUint16(b[76:78], r.Padding)
	binary.LittleEndian.PutUint32(b[78:82], r.SummaryLen)
	return b, nil
}

// ParseRef is used only after parent authentication. Flags/reserved fields must
// be zero. Range validation still needs the authenticated committedEnd.
func ParseRef(b []byte) (Ref, error) {
	var r Ref
	if len(b) != RefSize {
		return r, ErrFormat
	}
	for _, v := range b[82:] {
		if v != 0 {
			return r, ErrFormat
		}
	}
	copy(r.Object[:], b[:16])
	copy(r.Version[:], b[16:32])
	copy(r.Frame[:], b[32:48])
	r.Offset = binary.LittleEndian.Uint64(b[48:56])
	r.CipherLen = binary.LittleEndian.Uint32(b[56:60])
	r.ValidLen = binary.LittleEndian.Uint32(b[60:64])
	r.PaddedLen = binary.LittleEndian.Uint32(b[64:68])
	r.Purpose = Purpose(binary.LittleEndian.Uint16(b[68:70]))
	r.Kind = Kind(binary.LittleEndian.Uint16(b[70:72]))
	r.Index = binary.LittleEndian.Uint32(b[72:76])
	r.Padding = binary.LittleEndian.Uint16(b[76:78])
	r.SummaryLen = binary.LittleEndian.Uint32(b[78:82])
	return r, r.validate()
}

func (i Identity) context(r Ref) []byte {
	b := make([]byte, 104)
	binary.LittleEndian.PutUint16(b[0:2], 1)
	binary.LittleEndian.PutUint16(b[2:4], 1)
	binary.LittleEndian.PutUint16(b[4:6], uint16(r.Purpose))
	binary.LittleEndian.PutUint16(b[6:8], uint16(r.Kind))
	copy(b[8:24], i.Vault[:])
	copy(b[24:40], i.Epoch[:])
	copy(b[40:56], r.Object[:])
	copy(b[56:72], r.Version[:])
	copy(b[72:88], r.Frame[:])
	binary.LittleEndian.PutUint32(b[88:92], r.Index)
	binary.LittleEndian.PutUint32(b[92:96], r.ValidLen)
	binary.LittleEndian.PutUint32(b[96:100], r.PaddedLen)
	binary.LittleEndian.PutUint16(b[100:102], r.Padding)
	return b
}

func derive(key RootKey, salt ID, info []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, key[:], salt[:], string(info), 32)
}

// Seal always creates fresh version/frame IDs and a fresh nonce. A retry must
// call Seal again or copy exactly the previously sealed bytes; it cannot reuse
// an ID with a different payload. It does not expose a caller-chosen nonce API.
func (c *Cipher) Seal(object ID, purpose Purpose, kind Kind, index uint32, plain []byte) (Ref, []byte, error) {
	var r Ref
	if c.closed {
		return r, nil, ErrClosed
	}
	if len(plain) > MaxPayload {
		return r, nil, ErrFormat
	}
	profile, padded, err := paddingFor(purpose, kind, uint32(len(plain)), index)
	if err != nil || object == (ID{}) {
		return r, nil, ErrFormat
	}
	r = Ref{Object: object, Purpose: purpose, Kind: kind, Index: index, Padding: profile,
		ValidLen: uint32(len(plain)), PaddedLen: padded, CipherLen: padded + 40}
	if _, err = rand.Read(r.Version[:]); err != nil {
		return Ref{}, nil, err
	}
	if _, err = rand.Read(r.Frame[:]); err != nil {
		return Ref{}, nil, err
	}
	sealed, err := c.sealRef(r, plain)
	return r, sealed, err
}

func (r Ref) SummaryRef() Ref {
	s := r
	s.Purpose = EntrySummary
	s.ValidLen = r.SummaryLen
	s.SummaryLen = 0
	s.Padding, s.PaddedLen, _ = paddingFor(s.Purpose, s.Kind, s.ValidLen, s.Index)
	s.CipherLen = s.PaddedLen + 40
	s.Offset = r.Offset - uint64(s.CipherLen)
	return s
}

func (c *Cipher) SealEntry(object ID, summary, body []byte) (Ref, []byte, []byte, error) {
	if len(summary) == 0 || len(summary) > MaxSummaryPayload {
		return Ref{}, nil, nil, ErrFormat
	}
	r, b, err := c.Seal(object, Record, EntryRecord, NoChunk, body)
	if err != nil {
		return Ref{}, nil, nil, err
	}
	r.SummaryLen = uint32(len(summary))
	a, err := c.sealRef(r.SummaryRef(), summary)
	return r, a, b, err
}

func (c *Cipher) sealRef(r Ref, plain []byte) ([]byte, error) {
	ctx := c.identity.context(r)
	key, err := c.deriveFrame(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	payload := make([]byte, r.PaddedLen)
	copy(payload, plain)
	defer clear(payload)
	sealed := aead.Seal(nonce, nonce, payload, append([]byte("B3F-AAD1"), ctx...))
	return sealed, nil
}

// Open authenticates the entire bounded ciphertext before returning any bytes.
// The caller validates parent traversal, full-chunk rules and range before I/O.
func (c *Cipher) Open(r Ref, sealed []byte) ([]byte, error) {
	if c.closed {
		return nil, ErrClosed
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if len(sealed) != int(r.CipherLen) {
		return nil, ErrFormat
	}
	ctx := c.identity.context(r)
	key, err := c.deriveFrame(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, sealed[:24], sealed[24:], append([]byte("B3F-AAD1"), ctx...))
	if err != nil {
		return nil, ErrAuth
	}
	for _, v := range plain[r.ValidLen:] {
		if v != 0 {
			clear(plain)
			return nil, fmt.Errorf("%w: nonzero padding", ErrFormat)
		}
	}
	// Avoid handing the padding buffer to a parser that could reslice it.
	result := make([]byte, r.ValidLen)
	copy(result, plain[:r.ValidLen])
	clear(plain)
	return result, nil
}
