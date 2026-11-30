package vaultworker

import (
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
	"bytes"
	"context"
	"io"
)

func (c *Client) ExportThirdParty(ctx context.Context, path, format string, current, password []byte) error {
	e := w.Encoder{}
	e.Bytes([]byte(path))
	e.Bytes([]byte(format))
	e.Bytes(current)
	e.Bytes(password)
	defer clear(e.Data)
	b, err := c.call(ctx, opExportThirdParty, e.Data, false)
	clear(b)
	return err
}
func (v *server) exportThirdParty(path, format string, current, password []byte) error {
	if format != "export-json" && format != "export-csv" && format != "export-kdbx" && format != "export-bitwarden" {
		return ErrInvalid
	}
	if err := v.store.Reauthenticate(current); err != nil {
		return err
	}
	if v.store.Counts().Entries > w.MaxTransferEntries {
		return ErrTransferEntryLimit
	}
	var input bytes.Buffer
	defer func() { clear(input.Bytes()) }()
	input.WriteByte('[')
	first := true
	err := v.validateRecords(func(validate func(f.ID, f.Kind, []byte) error) error {
		return v.store.VisitEntryRecords(func(id f.ID, kind f.Kind, b []byte) error {
			sep := 0
			if !first {
				sep = 1
			}
			if len(b)+sep > w.MaxTransfer-1-input.Len() {
				return ErrTransferByteLimit
			}
			if err := validate(id, kind, b); err != nil {
				return err
			}
			if !first {
				input.WriteByte(',')
			}
			first = false
			input.Write(b)
			return nil
		})
	})
	if err != nil {
		return err
	}
	input.WriteByte(']')
	var output []byte
	if format == "export-kdbx" {
		output, err = v.exportKDBX(input.Bytes(), password)
	} else {
		output, err = v.parser.Convert(context.Background(), format, password, input.Bytes())
	}
	defer clear(output)
	if err != nil {
		return err
	}
	return s.WritePlainExport(path, output)
}

func (v *server) exportKDBX(entries, password []byte) ([]byte, error) {
	raw, err := v.parser.Convert(context.Background(), "export-kdbx-refs", nil, entries)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw)%16 != 0 || len(raw)/16 > w.MaxTransferEntries {
		return nil, w.ErrProtocol
	}
	remaining := w.MaxTransfer - 8 - len(entries)
	set := make([]w.TransferBlob, 0, len(raw)/16)
	defer func() {
		for _, b := range set {
			clear(b.Data)
		}
	}()
	for len(raw) != 0 {
		id := w.ID(raw[:16])
		raw = raw[16:]
		size, err := v.store.BlobSize(f.ID(id))
		if err != nil {
			return nil, err
		}
		if remaining < 20 || size > uint64(remaining-20) {
			return nil, ErrTransferByteLimit
		}
		remaining -= int(size) + 20
		data := make([]byte, int(size))
		set = append(set, w.TransferBlob{ID: id, Data: data})
		r := &blobReader{store: v.store, id: f.ID(id)}
		for offset := 0; offset < len(data); {
			end := min(len(data), offset+f.MaxPayload)
			if _, err := io.ReadFull(r, data[offset:end]); err != nil {
				return nil, err
			}
			offset = end
		}
	}
	bundle, err := w.PackTransferBundle(entries, set)
	if err != nil {
		return nil, err
	}
	defer clear(bundle)
	return v.parser.Convert(context.Background(), "export-kdbx-bundle", password, bundle)
}
