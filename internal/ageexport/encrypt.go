// Package ageexport writes age v1 files for a single scrypt recipient.
package ageexport

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

const (
	workFactorLog = 18
	chunkSize     = 64 * 1024
)

var b64 = base64.RawStdEncoding

// Encrypt writes the authenticated binary format specified by https://c2sp.org/age.
// plaintext is bounded by the caller. The file key, recipient salt, and payload
// nonce are fresh for each file. The caller must discard partial output on error.
func Encrypt(dst io.Writer, plaintext, passphrase []byte) error {
	if len(passphrase) == 0 {
		return errors.New("age export requires a passphrase")
	}
	var fileKey, salt, payloadNonce [16]byte
	defer clear(fileKey[:])
	for _, random := range [][]byte{fileKey[:], salt[:], payloadNonce[:]} {
		if _, err := rand.Read(random); err != nil {
			return err
		}
	}
	wrapKey, err := scrypt.Key(passphrase, append([]byte("age-encryption.org/v1/scrypt"), salt[:]...), 1<<workFactorLog, 8, 1, chacha20poly1305.KeySize)
	if err != nil {
		return err
	}
	defer clear(wrapKey)
	wrapper, err := chacha20poly1305.New(wrapKey)
	if err != nil {
		return err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	wrapped := wrapper.Seal(nil, nonce[:], fileKey[:], nil)
	header := fmt.Sprintf("age-encryption.org/v1\n-> scrypt %s %d\n%s\n---", b64.EncodeToString(salt[:]), workFactorLog, b64.EncodeToString(wrapped))
	headerKey, err := hkdf.Key(sha256.New, fileKey[:], nil, "header", sha256.Size)
	if err != nil {
		return err
	}
	defer clear(headerKey)
	mac := hmac.New(sha256.New, headerKey)
	mac.Write([]byte(header))
	if _, err := fmt.Fprintf(dst, "%s %s\n", header, b64.EncodeToString(mac.Sum(nil))); err != nil {
		return err
	}
	if _, err := dst.Write(payloadNonce[:]); err != nil {
		return err
	}
	payloadKey, err := hkdf.Key(sha256.New, fileKey[:], payloadNonce[:], "payload", chacha20poly1305.KeySize)
	if err != nil {
		return err
	}
	defer clear(payloadKey)
	payload, err := chacha20poly1305.New(payloadKey)
	if err != nil {
		return err
	}
	// The input fits in memory already. Encrypt bounded chunks directly into
	// the output stream, including a terminal chunk for an empty input.
	chunk := make([]byte, 0, chunkSize+chacha20poly1305.Overhead)
	for counter := uint64(0); ; counter++ {
		n := min(len(plaintext), chunkSize)
		final := len(plaintext) <= chunkSize
		binary.BigEndian.PutUint64(nonce[3:11], counter)
		if final {
			nonce[11] = 1
		}
		chunk = payload.Seal(chunk[:0], nonce[:], plaintext[:n], nil)
		if _, err := dst.Write(chunk); err != nil {
			return err
		}
		if final {
			return nil
		}
		plaintext = plaintext[n:]
	}
}
