package parserworker

import (
	"encoding/hex"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

func encodeStoredSummary(id f.ID, v r.Entry) ([]byte, error) {
	out := w.Encoder{}
	summary := w.EntrySummary{
		ID: w.ID(id), Kind: v.Kind, Title: v.Title, Tags: v.Tags,
		Favorite: v.Favorite, Archived: v.Archived, Trashed: v.TrashedAt > 0,
		Created: v.Created, Updated: v.Updated, Used: v.Used,
	}
	if v.Login != nil {
		summary.Account = v.Login.Username
	}
	if v.TOTP != nil {
		summary.Account = v.TOTP.Account
		summary.Provider = v.TOTP.Provider
	}
	summary.Encode(&out)
	out.U16(uint16(len(v.Links)))
	for _, link := range v.Links {
		var raw w.ID
		if len(link) != hex.EncodedLen(len(raw)) {
			clear(out.Data)
			return nil, r.ErrRecord
		}
		if _, err := hex.Decode(raw[:], []byte(link)); err != nil {
			clear(out.Data)
			return nil, r.ErrRecord
		}
		out.ID(raw)
	}
	return out.Data, nil
}

// The no-key parser validates the same full records as the single projection.
func projectSummaryBatch(d *w.Decoder) ([]byte, error) {
	count := d.U16()
	if count == 0 || count > w.MaxSummaryBatchRecords {
		return nil, w.ErrProtocol
	}
	out := w.Encoder{}
	out.U16(count)
	ok := false
	defer func() {
		if !ok {
			clear(out.Data)
		}
	}()
	for i := uint16(0); i < count; i++ {
		id, body := f.ID(d.ID()), d.Bytes(f.MaxPayload-16)
		if d.Err != nil || id == (f.ID{}) {
			return nil, w.ErrProtocol
		}
		v, err := r.DecodeEntry(id, body)
		if err != nil {
			return nil, err
		}
		raw, err := encodeStoredSummary(id, v)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 || len(raw) > f.MaxSummaryPayload {
			clear(raw)
			return nil, w.ErrProtocol
		}
		out.Bytes(raw)
		clear(raw)
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	ok = true
	return out.Data, nil
}
