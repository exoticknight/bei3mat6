package vaultworker

import (
	"bytes"
	"context"
	"unicode/utf8"

	"bei3mat6.mygo/internal/ageexport"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
)

// MaxTextExportPasswordBytes is the request field limit for either credential.
const MaxTextExportPasswordBytes = 4096

const (
	textPlain uint16 = iota
	textAge
)

// ExportTextBody returns saved body bytes for an explicitly confirmed export.
// A nonempty passphrase requests an age file instead of plaintext.
func (c *Client) ExportTextBody(ctx context.Context, id f.ID, revision uint64, current, passphrase []byte) ([]byte, error) {
	if len(current) > MaxTextExportPasswordBytes || len(passphrase) > MaxTextExportPasswordBytes {
		return nil, ErrInvalid
	}
	e := w.Encoder{}
	e.ID(id)
	e.U64(revision)
	mode := textPlain
	if len(passphrase) != 0 {
		mode = textAge
	}
	e.U16(mode)
	e.Bytes(current)
	e.Bytes(passphrase)
	defer clear(e.Data)
	return c.call(ctx, opExportTextBody, e.Data, false)
}

// TextExportReusesCurrentPassword also detects spellings that the vault password
// profile accepts as equivalent. The age passphrase itself is used as entered.
func TextExportReusesCurrentPassword(current, passphrase []byte) bool {
	if bytes.Equal(current, passphrase) {
		return true
	}
	normalizedCurrent, err := f.PreparePassword(current)
	if err != nil {
		return false
	}
	defer clear(normalizedCurrent)
	normalizedPassphrase, err := f.PreparePassword(passphrase)
	if err != nil {
		return false
	}
	defer clear(normalizedPassphrase)
	return bytes.Equal(normalizedCurrent, normalizedPassphrase)
}

func (v *server) exportTextBody(id f.ID, revision uint64, mode uint16, current, passphrase []byte) ([]byte, error) {
	if mode == textAge {
		if len(passphrase) == 0 || !utf8.Valid(passphrase) || TextExportReusesCurrentPassword(current, passphrase) {
			return nil, ErrInvalid
		}
	} else if mode != textPlain || len(passphrase) != 0 {
		return nil, ErrInvalid
	}
	if revision != v.store.Revision() {
		return nil, s.ErrConflict
	}
	if err := v.store.Reauthenticate(current); err != nil {
		return nil, err
	}
	info, err := v.store.Object(id)
	if err != nil {
		return nil, err
	}
	if info.Kind != f.EntryRecord {
		return nil, s.ErrNotFound
	}
	record, err := v.readRecord(id)
	if err != nil {
		return nil, err
	}
	defer clear(record)
	body, err := v.parser.Project(context.Background(), id, w.ProjectTextBody, 0, record, nil, 0)
	if err != nil || mode == textPlain {
		return body, err
	}
	defer clear(body)
	var out bytes.Buffer
	if err := ageexport.Encrypt(&out, body, passphrase); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
