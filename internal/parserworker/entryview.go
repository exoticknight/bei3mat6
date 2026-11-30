package parserworker

import (
	"bei3mat6.mygo/internal/audit"
	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
	"encoding/hex"
	"time"
)

func project(d *w.Decoder) ([]byte, error) {
	id := f.ID(d.ID())
	mode, field := d.U16(), d.U16()
	when := d.U64()
	limit := uint32(f.MaxPayload - 16)
	if mode == w.ProjectApplyDraftValues || mode == w.ProjectFreezeDraft {
		limit = f.MaxEntryView
	} else if mode == w.ProjectAuditBatch {
		limit = w.MaxPayload
	}
	extraLimit := uint32(f.MaxEntryView + 32)
	if mode == w.ProjectAuditBatch {
		extraLimit = w.MaxPayload
	}
	payload, extra := d.Bytes(limit), d.Bytes(extraLimit)
	if d.Done() != nil {
		return nil, w.ErrProtocol
	}
	if mode >= w.ProjectDraftView && mode <= w.ProjectApplyDraftValues {
		return projectDraft(id, mode, field, payload, extra)
	}
	if mode == w.ProjectAuditBatch {
		return projectAuditBatch(payload, extra)
	}
	out := w.Encoder{}
	v, err := r.DecodeEntry(id, payload)
	if err != nil {
		return nil, err
	}
	if mode == w.ProjectSummary {
		return encodeStoredSummary(id, v)
	}
	var legacySlots []bool
	if mode == w.ProjectView || mode == w.ProjectMerge || mode == w.ProjectCopyMerge || mode == w.ProjectCustomSecret {
		legacySlots = make([]bool, len(v.CustomFields))
		for i, field := range v.CustomFields {
			legacySlots[i] = field.ID == ""
		}
		v.EnsureCustomFieldIDs()
	}
	flags := uint16(0)
	if v.Login != nil && v.Login.Password != "" {
		flags |= w.SecretPassword
	}
	if v.Card != nil {
		if v.Card.Number != "" {
			flags |= w.SecretCardNumber
		}
		if v.Card.CVV != "" {
			flags |= w.SecretCVV
		}
	}
	if v.Phone != nil && v.Phone.Number != "" {
		flags |= w.SecretPhone
	}
	if v.TOTP != nil {
		flags |= w.SecretTOTP
	}
	for _, cf := range v.CustomFields {
		if cf.Kind == "secret" && cf.Value != "" {
			flags |= w.SecretCustom
			break
		}
	}
	switch mode {
	case w.ProjectTextBody:
		if field != 0 || when != 0 || len(extra) != 0 || v.Kind != "text" || v.Text == nil || v.TrashedAt > 0 {
			return nil, r.ErrRecord
		}
		return []byte(v.Text.Body), nil
	case w.ProjectEntryReferences:
		if field != 0 || len(extra) != 0 {
			return nil, w.ErrProtocol
		}
		for _, ids := range [][]string{v.Links, v.Attachments} {
			out.U16(uint16(len(ids)))
			for _, id := range ids {
				raw, err := hex.DecodeString(id)
				if err != nil || len(raw) != 16 {
					return nil, r.ErrRecord
				}
				out.ID(w.ID(raw))
			}
		}
		return out.Data, nil
	case w.ProjectRemoveLinks:
		d := w.Decoder{Data: extra}
		n := d.U32()
		if n > 65536 {
			return nil, r.ErrRecord
		}
		removed := map[string]bool{}
		for i := uint32(0); i < n; i++ {
			id := d.ID()
			removed[hex.EncodeToString(id[:])] = true
		}
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		links := []string{}
		for _, link := range v.Links {
			if !removed[link] {
				links = append(links, link)
			}
		}
		if len(links) == len(v.Links) {
			return nil, nil
		}
		v.Links = links
		v.Updated = max(v.Created, int64(when))
		return r.Encode(v)
	case w.ProjectView:
		if v.Login != nil {
			v.Login.Password = ""
		}
		if v.Card != nil {
			v.Card.Number = ""
			v.Card.CVV = ""
		}
		if v.Phone != nil {
			v.Phone.Number = ""
		}
		if v.TOTP != nil {
			v.TOTP.Secret = ""
		}
		for i := range v.CustomFields {
			if v.CustomFields[i].Kind == "secret" {
				v.CustomFields[i].Preserve = v.CustomFields[i].Value != ""
				v.CustomFields[i].Value = ""
			}
		}
		for i := range v.History {
			h := &v.History[i]
			if h.Login != nil {
				h.Login.Password = ""
			}
			if h.Card != nil {
				h.Card.Number = ""
				h.Card.CVV = ""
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
		b, e := r.EncodePatch(v)
		if e != nil {
			return nil, e
		}
		out.U16(flags)
		out.Bytes(b)
		clear(b)
		return out.Data, nil
	case w.ProjectCustomSecret:
		if field != 0 || len(extra) != 16 || (when != 0 && uint64(v.Updated) != when-1) {
			return nil, r.ErrRecord
		}
		key := hex.EncodeToString(extra)
		for _, f := range v.CustomFields {
			if f.ID == key && f.Kind == "secret" {
				return []byte(f.Value), nil
			}
		}
		return nil, r.ErrRecord
	case w.ProjectSecret:
		if when != 0 && uint64(v.Updated) != when-1 {
			return nil, r.ErrRecord
		}
		var value string
		switch field {
		case w.SecretPassword:
			if v.Login != nil {
				value = v.Login.Password
			}
		case w.SecretCardNumber:
			if v.Card != nil {
				value = v.Card.Number
			}
		case w.SecretCVV:
			if v.Card != nil {
				value = v.Card.CVV
			}
		case w.SecretPhone:
			if v.Phone != nil {
				value = v.Phone.Number
			}
		case w.SecretTOTP:
			if v.TOTP != nil {
				value = v.TOTP.Secret
			}
		default:
			return nil, r.ErrRecord
		}
		return []byte(value), nil
	case w.ProjectTOTP:
		if v.TOTP == nil || when > 1<<62 {
			return nil, r.ErrRecord
		}
		now := time.Unix(int64(when), 0)
		if len(extra) > 0 {
			d := w.Decoder{Data: extra}
			v.TOTP.Digits = d.U32()
			v.TOTP.Period = d.U32()
			v.TOTP.Algorithm = string(d.Bytes(16))
			if d.Done() != nil {
				return nil, w.ErrProtocol
			}
		}
		code, remaining, e := otpservice.Code(*v.TOTP, now)
		if e != nil {
			return nil, e
		}
		next, _, e := otpservice.Code(*v.TOTP, now.Add(time.Duration(remaining)*time.Second))
		if e != nil {
			return nil, e
		}
		out.Bytes([]byte(code))
		out.Bytes([]byte(next))
		out.U32(remaining)
		out.U32(v.TOTP.Period)
		return out.Data, nil
	case w.ProjectMerge, w.ProjectCopyMerge:
		target := id
		if mode == w.ProjectCopyMerge {
			options := w.Decoder{Data: extra}
			target = f.ID(options.ID())
			updated := options.U64()
			extra = options.Bytes(f.MaxEntryView)
			if options.Done() != nil || target == id || updated != uint64(v.Updated) {
				return nil, r.ErrRecord
			}
		}
		patch, e := r.DecodeView(target, extra)
		if e != nil || patch.Kind != v.Kind || field&^w.AllSecrets != 0 {
			return nil, r.ErrRecord
		}
		if field&w.SecretPassword != 0 && patch.Login != nil {
			patch.Login.Password = v.Login.Password
		}
		if patch.Card != nil {
			if field&w.SecretCardNumber != 0 {
				patch.Card.Number = v.Card.Number
			}
			if field&w.SecretCVV != 0 {
				patch.Card.CVV = v.Card.CVV
			}
		}
		if field&w.SecretPhone != 0 && patch.Phone != nil {
			patch.Phone.Number = v.Phone.Number
		}
		if field&w.SecretTOTP != 0 && patch.TOTP != nil {
			patch.TOTP.Secret = v.TOTP.Secret
		}
		if patch.SchemaVersion == 0 && v.SchemaVersion != 0 {
			patch.SchemaVersion = v.SchemaVersion
		}
		if patch.KeepsCustomSecrets() {
			if field&w.SecretCustom == 0 {
				return nil, r.ErrRecord
			}
			if err := r.MergeCustomSecrets(patch.CustomFields, v.CustomFields); err != nil {
				return nil, err
			}
		}
		if mode == w.ProjectMerge {
			patch.History = append([]r.HistorySnapshot(nil), v.History...)
			if v.ContentDiffers(patch) {
				patch.PushHistory(v.Snapshot())
			}
		} else {
			patch.History = nil
		}
		body, err := r.Encode(patch)
		if err == nil || mode != w.ProjectMerge {
			return body, err
		}
		// An unchanged legacy slot can retain its compact disk representation.
		// If it moves, persisting its identity is required to preserve semantics.
		for i := range patch.CustomFields {
			if i < len(legacySlots) && legacySlots[i] && patch.CustomFields[i].ID == v.CustomFields[i].ID {
				patch.CustomFields[i].ID = ""
			}
		}
		return r.Encode(patch)
	case w.ProjectHistorySecret:
		if when >= uint64(len(v.History)) {
			return nil, r.ErrRecord
		}
		h := v.History[int(when)]
		var value string
		switch field {
		case w.SecretPassword:
			if h.Login != nil {
				value = h.Login.Password
			}
		case w.SecretCardNumber:
			if h.Card != nil {
				value = h.Card.Number
			}
		case w.SecretCVV:
			if h.Card != nil {
				value = h.Card.CVV
			}
		case w.SecretPhone:
			if h.Phone != nil {
				value = h.Phone.Number
			}
		case w.SecretTOTP:
			if h.TOTP != nil {
				value = h.TOTP.Secret
			}
		default:
			return nil, r.ErrRecord
		}
		return []byte(value), nil
	case w.ProjectRestoreHistory:
		idx := int(field)
		if idx < 0 || idx >= len(v.History) {
			return nil, r.ErrRecord
		}
		snap := v.History[idx]
		prev := v.Snapshot()
		v.ApplySnapshot(snap)
		v.Updated = max(v.Created, int64(when))
		v.PushHistory(prev)
		return r.Encode(v)
	}
	return nil, r.ErrRecord
}

func projectAuditBatch(payload, extra []byte) ([]byte, error) {
	ed := w.Decoder{Data: extra}
	keyBytes := ed.Bytes(32)
	if len(keyBytes) != 32 {
		return nil, w.ErrProtocol
	}
	var key [32]byte
	copy(key[:], keyBytes)
	defer clear(key[:])
	now := time.Unix(int64(ed.U64()), 0)
	totpCount := ed.U32()
	if totpCount > 65536 {
		return nil, w.ErrProtocol
	}
	totpIDs := make(map[string]bool, totpCount)
	for i := uint32(0); i < totpCount; i++ {
		tid := ed.ID()
		totpIDs[hex.EncodeToString(tid[:])] = true
	}
	if ed.Done() != nil {
		return nil, w.ErrProtocol
	}

	pd := w.Decoder{Data: payload}
	count := pd.U16()
	if count > 64 {
		return nil, w.ErrProtocol
	}
	out := w.Encoder{}
	out.U16(0)
	var written uint16
	for i := uint16(0); i < count; i++ {
		eid := f.ID(pd.ID())
		raw := pd.Bytes(f.MaxPayload)
		if pd.Err != nil {
			return nil, w.ErrProtocol
		}
		entry, err := r.DecodeEntry(eid, raw)
		if err != nil {
			return nil, err
		}
		if entry.TrashedAt > 0 || entry.Archived {
			continue
		}
		var flags uint16
		var digest [32]byte
		var hasPW bool
		switch entry.Kind {
		case "login":
			flags = audit.EvaluateLogin(entry, totpIDs)
			digest, hasPW = audit.PasswordHMAC(key, entry.Login.Password)
		case "card":
			flags = audit.EvaluateCard(entry.Card.Expiry, now)
		default:
			return nil, w.ErrProtocol
		}
		if flags == 0 && !hasPW {
			continue
		}
		out.ID(w.ID(eid))
		out.U16(flags)
		if hasPW {
			out.U16(1)
			out.Bytes(digest[:])
		} else {
			out.U16(0)
		}
		written++
	}
	if pd.Done() != nil {
		return nil, w.ErrProtocol
	}
	out.Data[0] = byte(written)
	out.Data[1] = byte(written >> 8)
	return out.Data, nil
}
