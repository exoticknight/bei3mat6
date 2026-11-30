package vaultformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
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
	b, err := os.ReadFile("../../research/evidence/R-21-encoding-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Frame struct {
			Context string `json:"context_hex"`
			Key     string `json:"derived_key_hex"`
			AAD     string `json:"aad_hex"`
		} `json:"frame"`
		Head struct {
			Key    string `json:"derived_mac_key_hex"`
			MAC    string `json:"mac_hex"`
			Digest string `json:"head_digest_hex"`
		} `json:"head_zero_field_fixture"`
		Slot string `json:"password_slot_aad_hex"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	root, i, r := fixture()
	check := func(label string, got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Fatalf("%s: %x != %s", label, got, want)
		}
	}
	ctx := i.context(r)
	check("context", ctx, v.Frame.Context)
	check("AAD", append([]byte("B3F-AAD1"), ctx...), v.Frame.AAD)
	key, err := derive(root, i.Salt, append([]byte("B3F-KDF1"), ctx...))
	if err != nil {
		t.Fatal(err)
	}
	check("frame key", key, v.Frame.Key)
	head, err := SealHead(root, i, make([]byte, HeadFieldsSize))
	if err != nil {
		t.Fatal(err)
	}
	check("head MAC", head[HeadFieldsSize:HeadSize-32], v.Head.MAC)
	check("head digest", head[HeadSize-32:], v.Head.Digest)
	s := PasswordSlot{KDF: 1, Salt: i.Salt}
	for j := range s.ID {
		s.ID[j] = byte(80 + j)
	}
	check("slot AAD", s.aad(i), v.Slot)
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
