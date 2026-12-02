package main

import (
	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
	"fmt"
)

// Draft plaintext is retrieved only after the user chooses recovery, not when
// the library is unlocked merely to display the recovery prompt.
func (a *application) loadDraftsOnDemand(next func(), fork bool) bool {
	needed := false
	for _, d := range a.recoveredDrafts {
		needed = needed || d.Value.Entry.ID == ""
	}
	if !needed || a.worker == nil {
		return false
	}
	if a.busy {
		return true
	}
	c, g, aRevision := a.worker, a.generation, a.state.Revision
	drafts := append([]storedDraft(nil), a.recoveredDrafts...)
	ctx := a.begin("正在读取加密草稿…")
	go func() {
		var err error
		total, projected := 0, 0
		for i := range drafts {
			frame, e := c.DraftProjection(ctx, drafts[i].ID, aRevision, f.ID{}, w.ProjectDraftView, nil)
			if e != nil {
				err = e
				break
			}
			wire := w.Decoder{Data: frame}
			version := f.ID(wire.ID())
			storageBytes := wire.U32()
			body := w.Decoder{Data: wire.Bytes(f.MaxEntryView + 8)}
			frozen := body.U16()
			raw := body.Bytes(f.MaxEntryView)
			total += int(storageBytes)
			projected += len(raw)
			if wire.Done() != nil || body.Done() != nil || frozen > 1 || version == (f.ID{}) || storageBytes == 0 || storageBytes > f.MaxPayload-16 || total > 64<<20 || projected > 160<<20 {
				clear(frame)
				err = fmt.Errorf("草稿响应无效或超出恢复预算")
				break
			}
			drafts[i].Value, err = r.DecodeDraftView(raw)
			clear(frame)
			if err != nil {
				break
			}
			if frozen == 1 {
				drafts[i].CustomVersion = version
			}
			d := &drafts[i].Value
			for _, field := range d.Entry.CustomFields {
				if field.Kind == "secret" && field.Value != "" {
					err = w.ErrProtocol
					break
				}
			}
			if err == nil {
				for _, h := range d.Entry.History {
					if h.Login != nil && h.Login.Password != "" || h.Card != nil && (h.Card.Number != "" || h.Card.CVV != "") || h.Phone != nil && h.Phone.Number != "" || h.TOTP != nil && h.TOTP.Secret != "" {
						err = w.ErrProtocol
						break
					}
					for _, cf := range h.CustomFields {
						if cf.Kind == "secret" && cf.Value != "" {
							err = w.ErrProtocol
							break
						}
					}
					if err != nil {
						break
					}
				}
			}
			if err != nil {
				break
			}
			if d.FormProfile == 0 && d.Entry.TOTP != nil {
				d.Digits = fmt.Sprint(d.Entry.TOTP.Digits)
				d.Period = fmt.Sprint(d.Entry.TOTP.Period)
			}
			savedMask := d.KeepSecrets
			if frozen == 1 {
				savedMask &^= w.SecretCustom
			}
			if savedMask != 0 {
				source, updated, stamp := d.Entry.ID, d.BaseUpdated, d.BaseStamp
				if d.SourceID != "" {
					source, updated, stamp = d.SourceID, d.SourceUpdated, d.SourceStamp
				}
				id, e := entryID(source)
				if e != nil {
					err = e
					break
				}
				invalid := false
				if stamp == "" {
					sm, e := c.SummaryByID(ctx, aRevision, id)
					if e != nil || sm.Damaged || sm.Updated != updated {
						invalid = true
					}
				}
				if !invalid {
					got, e := c.ObjectVersion(ctx, id, aRevision, f.EntryRecord)
					if e != nil || (stamp != "" && fmt.Sprintf("%x", got) != stamp) {
						invalid = true
					} else if d.SourceID == "" {
						d.BaseStamp = fmt.Sprintf("%x", got)
					} else {
						d.SourceStamp = fmt.Sprintf("%x", got)
					}
				}
				drafts[i].SourceInvalid = invalid
			} else if d.WasPresent && d.BaseStamp != "" {
				id, e := entryID(d.Entry.ID)
				if e != nil {
					err = e
					break
				}
				got, e := c.ObjectVersion(ctx, id, aRevision, f.EntryRecord)
				if e != nil || fmt.Sprintf("%x", got) != d.BaseStamp {
					drafts[i].BaseConflict = true
				}
			}
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "恢复失败：" + err.Error()
				return
			}
			a.recoveredDrafts = drafts
			next()
		})
	}()
	return true
}
