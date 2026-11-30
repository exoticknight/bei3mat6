package vaultstore

import (
	"bytes"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestAuthenticatedLocatorSchemaRejectsInvalidStructure(t *testing.T) {
	s, _ := mustCreate(t)
	for j := byte(1); j <= 2; j++ {
		if err := s.PutEntry(id(j, 20, j), []byte("fixture summary"), []byte("synthetic"), s.Revision(), id(200, 1, j)); err != nil {
			t.Fatal(err)
		}
	}
	r := s.h.root
	b, err := readFrame(s.d, s.c, s.h, r)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := s.d.Stat()
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]byte){
		"oversized count":        func(b []byte) { put32(b, 12, 257) },
		"wrong revision":         func(b []byte) { put64(b, 16, s.h.revision+1) },
		"foreign epoch":          func(b []byte) { b[24] ^= 1 },
		"reserved":               func(b []byte) { b[200] = 1 },
		"multiple catalog roots": func(b []byte) { put32(b, 12, 2) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(b)
			mutate(bad)
			if _, err := decodeNode(bad, r, s.h, uint64(stat.Size())); err == nil {
				t.Fatal("accepted invalid authenticated locator")
			}
		})
	}
	blobID := id(8, 9, 1)
	data := bytes.Repeat([]byte{8}, f.MaxPayload+3)
	if err = s.PutBlob(blobID, bytes.NewReader(data), uint64(len(data)), s.Revision(), id(200, 2, 1)); err != nil {
		t.Fatal(err)
	}
	blob, err := s.blob(blobID)
	if err != nil {
		t.Fatal(err)
	}
	m, err := loadChunkMap(s.d, s.c, s.h, blob, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.refs[0], m.refs[1] = m.refs[1], m.refs[0]
	bad, err := m.encode(s.h.identity.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	stat, err = s.d.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeNode(bad, blob.refs[0], s.h, uint64(stat.Size())); err == nil {
		t.Fatal("accepted reordered chunk references")
	}
}
