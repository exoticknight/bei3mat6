package vaultformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"testing"
)

func fixture() (RootKey, Identity, Ref) {
	var root RootKey
	var i Identity
	for j := range root {
		root[j] = byte(j)
	}
	for j := range i.Vault {
		i.Vault[j] = byte(j)
		i.Epoch[j] = byte(16 + j)
		i.Salt[j] = byte(160 + j)
	}
	r := Ref{Offset: BodyStart, CipherLen: 4136, ValidLen: 17, PaddedLen: 4096,
		Purpose: Chunk, Kind: BlobChunk, Index: 3, Padding: 1}
	for j := range r.Object {
		r.Object[j] = byte(32 + j)
		r.Version[j] = byte(48 + j)
		r.Frame[j] = byte(64 + j)
	}
	return root, i, r
}

func TestReviewedVectors(t *testing.T) {
	// Synthetic design vectors matching fixture() (rk=00..1f, salt=a0..af).
	const (
		wantFrameContext = "0100010004000600000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f03000000110000000010000001000000"
		wantFrameKey     = "d6476fe21f5dca34668615fbb109bb553c157b97fb31cd187066504318b2fd22"
		wantFrameAAD     = "4233462d414144310100010004000600000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f03000000110000000010000001000000"
		wantHeadMAC      = "c5f34685c337e3e4e245b1ed41ab9a3b767d7ba5ec8528a97680501d6c0bc0dc"
		wantHeadDigest   = "07f9a6b45b398cfcb00a82bad80eb5b4b4052577a685d01e7ab152b6e85c0961"
		wantSlotAAD      = "4233532d41414431010001000700010001000100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f505152535455565758595a5b5c5d5e5fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
	)
	root, i, r := fixture()
	check := func(label string, got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Fatalf("%s: %x != %s", label, got, want)
		}
	}
	ctx := i.context(r)
	check("context", ctx, wantFrameContext)
	check("AAD", append([]byte("B3F-AAD1"), ctx...), wantFrameAAD)
	key, err := derive(root, i.Salt, append([]byte("B3F-KDF1"), ctx...))
	if err != nil {
		t.Fatal(err)
	}
	check("frame key", key, wantFrameKey)
	head, err := SealHead(root, i, make([]byte, HeadFieldsSize))
	if err != nil {
		t.Fatal(err)
	}
	check("head MAC", head[HeadFieldsSize:HeadSize-32], wantHeadMAC)
	check("head digest", head[HeadSize-32:], wantHeadDigest)
	s := PasswordSlot{KDF: 1, Salt: i.Salt}
	for j := range s.ID {
		s.ID[j] = byte(80 + j)
	}
	check("slot AAD", s.aad(i), wantSlotAAD)
	if err := VerifyHead(root, i, head); err != nil {
		t.Fatal(err)
	}
	head[0] ^= 1
	// An attacker can recompute SHA, but not HMAC.
	digest := sha256.Sum256(head[:HeadSize-32])
	copy(head[HeadSize-32:], digest[:])
	if !HeadDigestValid(head) || !errors.Is(VerifyHead(root, i, head), ErrAuth) {
		t.Fatal("digest mistaken for authentication")
	}
}

func TestFrameAuthenticationAndReference(t *testing.T) {
	root, i, base := fixture()
	c := NewCipher(root, i)
	defer c.Close()
	plain := []byte("synthetic payload")
	r, sealed, err := c.Seal(base.Object, Chunk, BlobChunk, 3, plain)
	if err != nil {
		t.Fatal(err)
	}
	r.Offset = BodyStart
	if r.CipherLen != 4136 {
		t.Fatal(r)
	}
	if err := r.ValidateRange(BodyStart+65536, BodyStart+65536); err != nil {
		t.Fatal(err)
	}
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	round, err := ParseRef(b)
	if err != nil || round != r {
		t.Fatalf("ref: %v", err)
	}
	got, err := c.Open(r, sealed)
	if err != nil || !bytes.Equal(got, plain) || cap(got) != len(got) {
		t.Fatalf("open: %q %v", got, err)
	}
	r2, sealed2, err := c.Seal(base.Object, Chunk, BlobChunk, 3, plain)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Version == r.Version || r2.Frame == r.Frame || bytes.Equal(sealed, sealed2) {
		t.Fatal("reused identity/nonce")
	}
	for name, mutate := range map[string]func(*Ref){
		"object": func(r *Ref) { r.Object[0] ^= 1 }, "version": func(r *Ref) { r.Version[0] ^= 1 },
		"frame": func(r *Ref) { r.Frame[0] ^= 1 }, "index": func(r *Ref) { r.Index++ },
		"valid length": func(r *Ref) { r.ValidLen++ }, "padding": func(r *Ref) { r.Padding = 0 },
		"purpose": func(r *Ref) { r.Purpose = Record },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			mutate(&bad)
			p, e := c.Open(bad, sealed)
			if e == nil || p != nil {
				t.Fatal("accepted altered context")
			}
		})
	}
	for _, pos := range []int{0, 24, len(sealed) - 1} {
		bad := bytes.Clone(sealed)
		bad[pos] ^= 1
		if p, e := c.Open(r, bad); e == nil || p != nil {
			t.Fatal("accepted damaged ciphertext")
		}
	}
	if p, e := c.Open(r, sealed[:len(sealed)-1]); e == nil || p != nil {
		t.Fatal("accepted short frame")
	}
	i.Epoch[0] ^= 1
	other := NewCipher(root, i)
	defer other.Close()
	if p, e := other.Open(r, sealed); e == nil || p != nil {
		t.Fatal("accepted cross epoch")
	}
	b[95] = 1
	if _, err := ParseRef(b); err == nil {
		t.Fatal("accepted reserved bytes")
	}
	for _, off := range []uint64{0, BodyStart - 1, BodyStart + 65536, math.MaxUint64} {
		bad := r
		bad.Offset = off
		if bad.ValidateRange(BodyStart+65536, BodyStart+65536) == nil {
			t.Fatal("accepted invalid offset", off)
		}
	}
	if r.ValidateRange(BodyStart-1, BodyStart+65536) == nil || r.ValidateRange(BodyStart+65536, BodyStart+100) == nil {
		t.Fatal("accepted invalid committed/file end")
	}
	c.Close()
	if _, err := c.Open(r, sealed); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestRecordPaddingBuckets(t *testing.T) {
	for _, tc := range []struct{ n, w uint32 }{{1, 1024}, {1024, 1024}, {1025, 2048}, {4095, 4096}, {4096, 4096}, {4097, 8192}, {MaxPayload, MaxPayload}} {
		p, n, err := paddingFor(Record, EntryRecord, tc.n, NoChunk)
		if err != nil || p != 2 || n != tc.w {
			t.Fatalf("%d: %d %d %v", tc.n, p, n, err)
		}
	}
	root, i, r := fixture()
	c := NewCipher(root, i)
	defer c.Close()
	a, _, err := c.Seal(r.Object, Record, EntryRecord, NoChunk, bytes.Repeat([]byte{'a'}, 513))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := c.Seal(r.Object, Record, EntryRecord, NoChunk, bytes.Repeat([]byte{'b'}, 520))
	if err != nil {
		t.Fatal(err)
	}
	if a.CipherLen != b.CipherLen || a.CipherLen != 1064 {
		t.Fatal("+7 exposed exact frame length")
	}
	if _, _, err := paddingFor(Record, EntryRecord, MaxPayload+1, NoChunk); err == nil {
		t.Fatal("oversized record")
	}
}

func TestPasswordPreparationAndSlot(t *testing.T) {
	for _, tc := range []struct{ in, out string }{{"Cafe\u0301", "Café"}, {"Café", "Café"}, {"\u00a0A\u3000", " A "}, {"Ａ", "Ａ"}} {
		raw := []byte(tc.in)
		p, err := PreparePassword(raw)
		if err != nil || string(p) != tc.out {
			t.Fatalf("prepare %q: %q %v", tc.in, p, err)
		}
		clear(p)
		if string(raw) != tc.in {
			t.Fatal("preparation aliases input")
		}
	}
	for _, raw := range [][]byte{nil, {'A', 0}, {0xff}, bytes.Repeat([]byte{'a'}, 1025), bytes.Repeat([]byte{'a'}, 4097)} {
		if _, err := PreparePassword(raw); err == nil {
			t.Fatal("accepted invalid password")
		}
	}
	root, i, _ := fixture()
	password := []byte("Fixture-only-passphrase-Cafe\u0301")
	s, err := WrapPassword(password, root, i, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Unwrap([]byte("Fixture-only-passphrase-Café"), i)
	if err != nil || got != root {
		t.Fatalf("slot roundtrip: %v", err)
	}
	if _, err := s.Unwrap([]byte("incorrect"), i); !errors.Is(err, ErrAuth) {
		t.Fatal("wrong password", err)
	}
	i.Epoch[0] ^= 1
	if _, err := s.Unwrap(password, i); !errors.Is(err, ErrAuth) {
		t.Fatal("slot cross epoch", err)
	}
	s.KDF = 0
	if _, err := s.Unwrap(password, i); !errors.Is(err, ErrFormat) {
		t.Fatal("KDF whitelist", err)
	}
}
