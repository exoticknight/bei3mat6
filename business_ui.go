package main

import (
	"context"
	"fmt"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/vaultworker"
	"github.com/egoist/mygo/ui"
)

type storedDraft struct {
	ID                          f.ID
	Value                       r.Draft
	CustomVersion               f.ID
	SourceInvalid, BaseConflict bool
}

type auxiliaryData struct {
	Settings r.Settings
	Drafts   []storedDraft
}

func defaultSettings() r.Settings {
	return r.Settings{Theme: "light", Locale: "zh-CN", AutoLockSeconds: 300, ClipboardSeconds: 30}
}

func loadAuxiliary(ctx context.Context, c *w.Client, state w.State) (auxiliaryData, error) {
	out := auxiliaryData{Settings: defaultSettings()}
	if state.Counts.Settings > 0 {
		id := state.Systems.Settings
		b, err := c.ReadRecord(ctx, id, f.SettingsRecord)
		if err != nil {
			return out, err
		}
		out.Settings, err = r.DecodeSettings(id, b)
		clear(b)
		if err != nil {
			return out, err
		}
	}
	var after f.ID
	for uint64(len(out.Drafts)) < state.Counts.Drafts {
		items, err := c.List(ctx, after, 256)
		if err != nil {
			return out, err
		}
		for _, item := range items {
			after = item.ID
			if item.Kind == f.DraftRecord {
				out.Drafts = append(out.Drafts, storedDraft{ID: item.ID})
			}
		}
		if len(items) < 256 {
			break
		}
	}
	if uint64(len(out.Drafts)) != state.Counts.Drafts {
		return out, fmt.Errorf("草稿计数与认证目录不一致")
	}

	return out, nil
}

func (a *application) installAuxiliary(v auxiliaryData) {
	a.settings = v.Settings
	a.recoveredDrafts = v.Drafts
	a.draftPrompt = len(v.Drafts) > 0
	a.draftIDs = map[string]bool{}
	for _, d := range v.Drafts {
		a.draftIDs[fmt.Sprintf("%x", d.ID)] = true
	}
	a.baseUpdated = map[string]int64{}
	a.lastActivity = time.Time{}
	a.draftAttemptedEdit = a.draftEdit
}

func (a *application) view(c *ui.Context) {
	now := c.Now()
	if a.capture.preview != nil {
		if now.Before(a.capture.expiry) {
			c.After(a.capture.expiry.Sub(now))
		} else {
			a.clearScreenCapture()
			a.status = "截图预览已过期"
		}
	}
	for name, until := range a.secretExpiry {
		if !now.Before(until) {
			delete(a.secretExpiry, name)
			delete(a.secretValues, name)
			delete(a.shown, name)
		}
	}
	if a.historySecretKey != "" && !a.historySecretExp.IsZero() && !now.Before(a.historySecretExp) {
		a.historySecretKey = ""
		a.historySecretVal = ""
		a.historySecretExp = time.Time{}
	}
	if a.qr.bitmap != nil && !a.qr.expiry.IsZero() && !now.Before(a.qr.expiry) {
		a.clearQRState()
	}
	if a.qr.decoded != nil && !a.qr.decodeExpiry.IsZero() && !now.Before(a.qr.decodeExpiry) {
		a.clearQRState()
	}
	if a.ready && !a.dialogOpen {
		if a.lastActivity.IsZero() {
			a.lastActivity = now
		}
		c.After(time.Second)
		if a.settings.AutoLockSeconds > 0 && now.Sub(a.lastActivity) >= time.Duration(a.settings.AutoLockSeconds)*time.Second {
			a.lockWithDraftFlush("已自动锁定；被中断的操作请重开后核对", "已自动锁定")
		} else if a.dirty && !a.busy && !a.draftSaving && !a.draftPrompt && a.draftEdit != a.draftAttemptedEdit && now.Sub(a.lastEdit) >= 2*time.Second {
			a.saveDraft(false)
		}
	}
	ui.Column(c).Fill().ObserveInput(func(ev ui.InputEvent) { a.lastActivity = ev.Time }).Children(func() { a.content(c) })
}
