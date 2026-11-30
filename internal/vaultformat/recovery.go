package vaultformat

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"strings"
)

// RecoverySlot uses an independent 256-bit random secret, not a human password.
// Fixed domain/identity/slot inputs keep its KEK and AAD separate from passwords.
type RecoverySlot struct {
	ID      ID
	Wrapped [60]byte
}

func (s RecoverySlot) context(i Identity) []byte {
	b := append([]byte("B3REC001"), i.Vault[:]...)
	b = append(b, i.Salt[:]...)
	b = append(b, i.Epoch[:]...)
	return append(b, s.ID[:]...)
}
func recoverySecret(code string) (RootKey, error) {
	var key RootKey
	if len(code) > 128 || !strings.HasPrefix(code, "B3R-") {
		return key, ErrFormat
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(code[4:], "-", ""))
	if err != nil || len(raw) != 36 {
		return key, ErrFormat
	}
	defer clear(raw)
	sum := sha256.Sum256(raw[:32])
	if subtle.ConstantTimeCompare(sum[:4], raw[32:]) != 1 {
		return key, ErrFormat
	}
	copy(key[:], raw[:32])
	return key, nil
}
func WrapRecovery(root RootKey, i Identity) (RecoverySlot, string, error) {
	var secret RootKey
	defer clear(secret[:])
	if _, err := rand.Read(secret[:]); err != nil {
		return RecoverySlot{}, "", err
	}
	var s RecoverySlot
	if _, err := rand.Read(s.ID[:]); err != nil {
		return s, "", err
	}
	key, err := derive(secret, i.Salt, s.context(i))
	if err != nil {
		return s, "", err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return s, "", err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return s, "", err
	}
	copy(s.Wrapped[:], aead.Seal(nil, nil, root[:], s.context(i)))
	sum := sha256.Sum256(secret[:])
	raw := append(secret[:], sum[:4]...)
	defer clear(raw)
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	var groups []string
	for len(text) > 0 {
		n := min(5, len(text))
		groups = append(groups, text[:n])
		text = text[n:]
	}
	return s, "B3R-" + strings.Join(groups, "-"), nil
}
func (s RecoverySlot) Unwrap(code string, i Identity) (RootKey, error) {
	secret, err := recoverySecret(code)
	if err != nil {
		return RootKey{}, ErrAuth
	}
	defer clear(secret[:])
	key, err := derive(secret, i.Salt, s.context(i))
	if err != nil {
		return RootKey{}, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return RootKey{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return RootKey{}, err
	}
	raw, err := aead.Open(nil, nil, s.Wrapped[:], s.context(i))
	if err != nil {
		return RootKey{}, ErrAuth
	}
	defer clear(raw)
	var root RootKey
	copy(root[:], raw)
	return root, nil
}
