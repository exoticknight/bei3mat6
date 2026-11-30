package vaultformat

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/secure/precis"
	"golang.org/x/text/unicode/norm"
)

const HeadSize = 65536
const HeadFieldsSize = HeadSize - 64

// PreparePassword implements password_profile=1, not creation-strength policy.
// Keep profile interpretation fixed when upgrading Unicode/toolchain tables.
func PreparePassword(raw []byte) ([]byte, error) {
	if norm.Version != "17.0.0" || unicode.Version != "17.0.0" {
		return nil, errors.New("password profile requires Unicode 17.0.0")
	}
	if len(raw) > 4096 || !utf8.Valid(raw) {
		return nil, ErrFormat
	}
	prepared, err := precis.OpaqueString.Bytes(raw)
	if err != nil {
		return nil, err
	}
	if len(prepared) == 0 || len(prepared) > 1024 {
		clear(prepared)
		return nil, ErrFormat
	}
	// Profile.Bytes returns a new slice; caller owns and clears both buffers.
	return prepared, nil
}

// PasswordSlot is the authenticated content of a future fixed head slot.
// Only password slots are implemented in this slice; recovery remains off.
type PasswordSlot struct {
	ID, Salt ID
	KDF      uint16
	Wrapped  [60]byte
}

func (s PasswordSlot) aad(i Identity) []byte {
	b := make([]byte, 84)
	copy(b, "B3S-AAD1")
	for j, v := range []uint16{1, 1, 7, 1, 1, s.KDF} {
		binary.LittleEndian.PutUint16(b[8+j*2:], v)
	}
	copy(b[20:36], i.Vault[:])
	copy(b[36:52], i.Epoch[:])
	copy(b[52:68], s.ID[:])
	copy(b[68:84], s.Salt[:])
	return b
}

func (s PasswordSlot) kek(raw []byte) ([]byte, error) {
	// Validate the bounded KDF ID before doing password or KDF work. The head
	// reader must separately cap the number of credential attempts/tasks.
	var memory uint32
	switch s.KDF {
	case 1:
		memory = 64 * 1024
	case 2:
		memory = 256 * 1024
	default:
		return nil, ErrFormat
	}
	password, err := PreparePassword(raw)
	if err != nil {
		return nil, err
	}
	defer clear(password)
	return argon2.IDKey(password, s.Salt[:], 3, memory, 4, 32), nil
}

// WrapPassword has no implicit default KDF: the creation policy needs measured
// device budgets. This layer has no fallback to raw or legacy passwords.
func WrapPassword(raw []byte, root RootKey, i Identity, kdf uint16) (PasswordSlot, error) {
	s := PasswordSlot{KDF: kdf}
	if kdf != 1 && kdf != 2 {
		return PasswordSlot{}, ErrFormat
	}
	if _, err := rand.Read(s.ID[:]); err != nil {
		return PasswordSlot{}, err
	}
	if _, err := rand.Read(s.Salt[:]); err != nil {
		return PasswordSlot{}, err
	}
	key, err := s.kek(raw)
	if err != nil {
		return PasswordSlot{}, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return PasswordSlot{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return PasswordSlot{}, err
	}
	copy(s.Wrapped[:], aead.Seal(nil, nil, root[:], s.aad(i)))
	return s, nil
}

func (s PasswordSlot) Unwrap(raw []byte, i Identity) (RootKey, error) {
	var root RootKey
	if s.ID == (ID{}) || s.Salt == (ID{}) {
		return root, ErrFormat
	}
	key, err := s.kek(raw)
	if err != nil {
		return root, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return root, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return root, err
	}
	plain, err := aead.Open(nil, nil, s.Wrapped[:], s.aad(i))
	if err != nil {
		return root, ErrAuth
	}
	copy(root[:], plain)
	clear(plain)
	return root, nil
}

func headMAC(root RootKey, i Identity, fields []byte) ([]byte, error) {
	info := append([]byte("B3H-KDF1"), 1, 0, 1, 0, 1, 0)
	info = append(info, i.Vault[:]...)
	info = append(info, i.Epoch[:]...)
	key, err := derive(root, i.Salt, info)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("B3H-MAC1"))
	m.Write(fields)
	return m.Sum(nil), nil
}

// SealHead authenticates fixed-size caller-encoded fields. It intentionally
// does not imply that the field schema or the selected head/root is valid.
func SealHead(root RootKey, i Identity, fields []byte) ([]byte, error) {
	if len(fields) != HeadFieldsSize {
		return nil, ErrFormat
	}
	mac, err := headMAC(root, i, fields)
	if err != nil {
		return nil, err
	}
	b := make([]byte, HeadSize)
	copy(b, fields)
	copy(b[HeadFieldsSize:], mac)
	digest := sha256.Sum256(b[:HeadSize-32])
	copy(b[HeadSize-32:], digest[:])
	return b, nil
}

// HeadDigestValid is only a torn-write check. Never use it as authentication.
func HeadDigestValid(head []byte) bool {
	if len(head) != HeadSize {
		return false
	}
	digest := sha256.Sum256(head[:HeadSize-32])
	return hmac.Equal(digest[:], head[HeadSize-32:])
}

func VerifyHead(root RootKey, i Identity, head []byte) error {
	if !HeadDigestValid(head) {
		return ErrFormat
	}
	mac, err := headMAC(root, i, head[:HeadFieldsSize])
	if err != nil {
		return err
	}
	if !hmac.Equal(mac, head[HeadFieldsSize:HeadSize-32]) {
		return ErrAuth
	}
	return nil
}
