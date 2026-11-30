package parserworker

import (
	"encoding/hex"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

// Draft values are materialized inside the no-key parser and encrypted again
// by the worker. Display DTOs carry only a source marker, never these values.
func projectDraft(id f.ID, mode, field uint16, payload, extra []byte) ([]byte, error) {
	switch mode {
	case w.ProjectDraftView:
		if field != 0 || len(extra) != 0 {
			return nil, w.ErrProtocol
		}
		d, err := r.DecodeDraft(id, payload)
		if err != nil {
			return nil, err
		}
		legacy := make([]bool, len(d.Entry.CustomFields))
		for i, f := range d.Entry.CustomFields {
			legacy[i] = f.ID == "" && d.KeepSecrets&w.SecretCustom != 0 && f.Kind == "secret" && f.Value == ""
		}
		d.Entry.EnsureCustomFieldIDs()
		redacted := false
		for i := range d.Entry.CustomFields {
			f := &d.Entry.CustomFields[i]
			if legacy[i] {
				f.Preserve = true
			}
			if f.Kind == "secret" && f.Value != "" {
				f.Value, f.Preserve = "", true
				redacted = true
			}
		}
		if redacted && d.KeepSecrets&w.SecretCustom != 0 {
			return nil, r.ErrRecord
		} // historical drafts could preserve old values, not mix new edits
		if redacted {
			d.KeepSecrets |= w.SecretCustom
		}
		for i := range d.Entry.History {
			h := &d.Entry.History[i]
			if h.Login != nil {
				h.Login.Password = ""
			}
			if h.Card != nil {
				h.Card.Number, h.Card.CVV = "", ""
			}
			if h.Phone != nil {
				h.Phone.Number = ""
			}
			if h.TOTP != nil {
				h.TOTP.Secret = ""
			}
			for j := range h.CustomFields {
				if h.CustomFields[j].Kind == "secret" {
					h.CustomFields[j].Value = ""
				}
			}
		}
		b, err := r.EncodeDraftView(d)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		out := w.Encoder{}
		if redacted {
			out.U16(1)
		} else {
			out.U16(0)
		}
		out.Bytes(b)
		return out.Data, nil
	case w.ProjectDraftSecret:
		if field != 0 || len(extra) != 16 {
			return nil, w.ErrProtocol
		}
		d, err := r.DecodeDraft(id, payload)
		if err != nil {
			return nil, err
		}
		d.Entry.EnsureCustomFieldIDs()
		key := hex.EncodeToString(extra)
		for _, f := range d.Entry.CustomFields {
			if f.ID == key && f.Kind == "secret" && !f.Preserve {
				return []byte(f.Value), nil
			}
		}
		return nil, r.ErrRecord
	case w.ProjectFreezeDraft, w.ProjectApplyDraftValues:
		options := w.Decoder{Data: extra}
		sourceID := f.ID(options.ID())
		raw := options.Bytes(f.MaxEntryView)
		if options.Done() != nil {
			return nil, w.ErrProtocol
		}
		var source r.Entry
		if field == uint16(f.EntryRecord) && mode == w.ProjectFreezeDraft {
			var err error
			source, err = r.DecodeEntry(sourceID, raw)
			if err != nil {
				return nil, err
			}
		} else if field == uint16(f.DraftRecord) {
			d, err := r.DecodeDraft(sourceID, raw)
			if err != nil {
				return nil, err
			}
			source = d.Entry
		} else {
			return nil, w.ErrProtocol
		}
		legacySlots := make([]bool, len(source.CustomFields))
		for i, f := range source.CustomFields {
			legacySlots[i] = f.ID == ""
		}
		source.EnsureCustomFieldIDs()
		if mode == w.ProjectFreezeDraft {
			target, err := r.DecodeDraftView(payload)
			if err != nil {
				return nil, err
			}
			if err = r.MergeCustomSecrets(target.Entry.CustomFields, source.CustomFields); err != nil {
				return nil, err
			}
			target.KeepSecrets &^= w.SecretCustom
			if target.KeepSecrets == 0 {
				target.SourceID, target.SourceUpdated, target.SourceStamp = "", 0, ""
			}
			body, err := r.EncodeAuxiliary(id, f.DraftRecord, target)
			if err == nil {
				return body, nil
			}
			if target.Entry.ID == source.ID {
				for i := range target.Entry.CustomFields {
					if i < len(legacySlots) && legacySlots[i] && target.Entry.CustomFields[i].ID == source.CustomFields[i].ID {
						target.Entry.CustomFields[i].ID = ""
					}
				}
				return r.EncodeAuxiliary(id, f.DraftRecord, target)
			}
			return nil, err
		}
		target, err := r.DecodeView(id, payload)
		if err != nil {
			return nil, err
		}
		if err = r.MergeCustomSecrets(target.CustomFields, source.CustomFields); err != nil {
			return nil, err
		}
		body, err := r.EncodePatch(target)
		if err != nil || len(body) <= f.MaxPayload-16 || target.ID != source.ID {
			return body, err
		}
		clear(body)
		for i := range target.CustomFields {
			if i < len(legacySlots) && legacySlots[i] && target.CustomFields[i].ID == source.CustomFields[i].ID {
				target.CustomFields[i].ID = ""
			}
		}
		return r.EncodePatch(target)
	}
	return nil, w.ErrProtocol
}
