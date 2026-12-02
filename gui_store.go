package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"sort"
	"strconv"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/vaultworker"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

func randomID() (id f.ID, err error)            { _, err = rand.Read(id[:]); return }
func (a *application) persisted(id string) bool { return a.known[id] }
func (a *application) begin(status string) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	a.cancel = cancel
	a.busy = true
	a.status = status
	return ctx
}
func (a *application) endTask() {
	a.busy = false
	a.savingInline = false
	a.lastActivity = time.Now()
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
}
func (a *application) sameSession(g uint64, c *w.Client) bool {
	return a.generation == g && a.worker == c && a.ready
}
func (a *application) accept(g uint64, c *w.Client) bool {
	if !a.sameSession(g, c) {
		return false
	}
	select {
	case <-c.Done():
		return false
	default:
		return true
	}
}
func (a *application) snapshotChanges() ([]w.EntryChange, error) {
	return a.snapshotScope("")
}

// An empty target is reserved for explicitly confirmed import/development batches.
func (a *application) snapshotScope(target string) ([]w.EntryChange, error) {
	var changes []w.EntryChange
	total := 0
	targets := map[string]bool{}
	for _, e := range a.entries {
		targets[e.ID] = true
	}
	for _, e := range a.entries {
		if target != "" && e.ID != target {
			continue
		}
		for _, id := range e.Links {
			if !targets[id] {
				clearChanges(changes)
				return nil, fmt.Errorf("%s：关联条目不存在", e.Title)
			}
			if target != "" && !a.known[id] {
				clearChanges(changes)
				return nil, fmt.Errorf("%s：关联资料尚未保存，请先保存关联资料，或解除关联后再保存当前资料", e.Title)
			}
		}
		if !e.changed {
			total += e.encodedSize
			continue
		}
		_, b, err := prepareEntry(e)
		if err != nil {
			clearChanges(changes)
			return nil, fmt.Errorf("%s：%w", e.Title, err)
		}
		id, err := entryID(e.ID)
		if err != nil {
			clear(b)
			clearChanges(changes)
			return nil, err
		}
		change := w.EntryChange{ID: id, Payload: b, KeepSecrets: e.keepSecrets, Merge: e.needsEntryMerge()}
		if e.KeepsCustomSecrets() && e.draftCustomID != (f.ID{}) {
			change.CustomSource, change.CustomVersion, change.CustomKind = e.draftCustomID, e.draftCustomVersion, f.DraftRecord
		}
		if e.secretSource != "" && e.keepSecrets != 0 {
			change.SecretSource, err = entryID(e.secretSource)
			if err != nil {
				clear(b)
				clearChanges(changes)
				return nil, err
			}
			change.SourceUpdated = e.sourceUpdated
			if e.sourceStamp != "" {
				change.SourceVersion, err = entryID(e.sourceStamp)
				if err != nil {
					clear(b)
					clearChanges(changes)
					return nil, err
				}
			}
		}
		changes = append(changes, change)
		e.encodedSize = len(b)
		total += len(b)
	}
	// Bound the explicitly edited batch; saved bodies are no longer GUI state.
	if total > 64<<20 {
		clearChanges(changes)
		return nil, fmt.Errorf("本次编辑超过 64 MiB，请分批保存")
	}
	if target == "" && a.settingsDirty {
		b, err := r.EncodeAuxiliary(a.state.Systems.Settings, f.SettingsRecord, a.settings)
		if err != nil {
			clearChanges(changes)
			return nil, err
		}
		changes = append(changes, w.EntryChange{ID: a.state.Systems.Settings, Kind: f.SettingsRecord, Payload: b})
	}
	pendingDeletes := make(map[string]bool, len(a.deleted))
	for id := range a.deleted {
		pendingDeletes[fmt.Sprintf("%x", draftID(id))] = true
	}
	for text := range a.draftIDs {
		if pendingDeletes[text] {
			continue
		}
		if target != "" && text != fmt.Sprintf("%x", draftID(target)) && text != a.draftOrigins[target] {
			continue
		}
		id, err := entryID(text)
		if err != nil {
			clearChanges(changes)
			return nil, err
		}
		changes = append(changes, w.EntryChange{ID: id, Delete: true})
	}
	return changes, nil
}
func clearChanges(changes []w.EntryChange) {
	for i := range changes {
		clear(changes[i].Payload)
		changes[i].Payload = nil
	}
}
func (a *application) markSaved() {
	a.editOriginal = nil
	a.editing = false
	a.newEditing = false
	a.hideSecrets()
	a.known = map[string]bool{}
	for _, e := range a.entries {
		if e.TOTP != nil {
			d, _ := strconv.ParseUint(e.digits, 10, 32)
			p, _ := strconv.ParseUint(e.period, 10, 32)
			e.TOTP.Digits, e.TOTP.Period = uint32(d), uint32(p)
		}
		e.changed = false
		a.known[e.ID] = true
	}
	a.deleted = map[string]bool{}
	a.settingsDirty = false
	a.draftIDs = map[string]bool{}
	a.draftOrigins = nil
	a.baseUpdated = map[string]int64{}
	for _, e := range a.entries {
		a.baseUpdated[e.ID] = e.Updated
	}
	a.dirty = false
	a.evictSavedViews()
}
func openVault(ctx context.Context, exe, path string, password []byte, creating bool, kdf uint16) (client *w.Client, state w.State, entries []*entry, err error) {
	return openVaultPage(ctx, exe, path, password, creating, kdf, false)
}
func openVaultPage(ctx context.Context, exe, path string, password []byte, creating bool, kdf uint16, firstPage bool) (client *w.Client, state w.State, entries []*entry, err error) {
	client, err = startWorker(ctx, exe)
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			client.Close()
			client = nil
			entries = nil
		}
	}()
	if creating {
		state, err = client.Create(ctx, path, password, kdf)
	} else {
		// Bounded unauthenticated head inspection happens before password KDF;
		// Degraded state is retained and displayed after authentication, never repaired silently.
		_, err = client.Open(ctx, path, true)
		if err == nil {
			state, err = client.Unlock(ctx, password)
		}
	}
	if err != nil {
		return
	}
	if firstPage {
		entries, err = loadSummaryPage(ctx, client, state.Revision, f.ID{})
	} else {
		entries, err = loadSummaries(ctx, client, state.Revision)
	}
	if err == nil && ((!firstPage && uint64(len(entries)) != state.Counts.Entries) || uint64(len(entries)) > state.Counts.Entries || (len(entries) == 0 && state.Counts.Entries > 0)) {
		err = fmt.Errorf("条目计数与认证目录不一致，已停止打开")
	}
	return
}

func loadSummaryPage(ctx context.Context, client *w.Client, revision uint64, after f.ID) ([]*entry, error) {
	values, err := client.Summaries(ctx, revision, after, 256)
	if err != nil {
		return nil, err
	}
	out := make([]*entry, 0, len(values))
	for _, sum := range values {
		out = append(out, entryFromSummary(sum))
	}
	return out, nil
}

func entryFromSummary(sum wire.EntrySummary) *entry {
	if sum.Damaged {
		sum.Title = "摘要损坏 · 可尝试打开详情"
	}
	var trashedAt int64
	if sum.Trashed {
		trashedAt = 1
	}
	e := &entry{Entry: r.Entry{ID: fmt.Sprintf("%x", sum.ID), Kind: sum.Kind, Title: sum.Title, Favorite: sum.Favorite, Archived: sum.Archived, TrashedAt: trashedAt, Created: sum.Created, Updated: sum.Updated, Used: sum.Used, Tags: sum.Tags}, summaryOnly: true, summaryDamaged: sum.Damaged, searchAccount: sum.Account, searchProvider: sum.Provider}
	initVariant(e)
	return e
}

func loadSummaries(ctx context.Context, client *w.Client, revision uint64) ([]*entry, error) {
	var out []*entry
	var after f.ID
	for {
		page, err := loadSummaryPage(ctx, client, revision, after)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		out = append(out, page...)
		after, _ = entryID(page[len(page)-1].ID)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Updated == out[j].Updated {
			return out[i].ID < out[j].ID
		}
		return out[i].Updated > out[j].Updated
	})
	return out, nil
}

// Publish one page at a time. Schedule the next read only after applying the
// previous one so a stalled UI cannot queue an unbounded number of pages.
func (a *application) continueSummaryScan(after f.ID) {
	a.summariesLoading = true
	a.readNextSummaryPage(after)
}

func (a *application) readNextSummaryPage(after f.ID) {
	c, g, revision := a.worker, a.generation, a.state.Revision
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	a.cancelSummaryScan = cancel
	go func() {
		defer cancel()
		rows, err := loadSummaryPage(ctx, c, revision, after)
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			if a.state.Revision != revision {
				a.cancelSummaryScan = nil
				a.summariesLoading = false
				a.summariesIncomplete = true
				return
			}
			a.cancelSummaryScan = nil
			if err != nil || len(rows) == 0 || uint64(len(a.known)+len(rows)) > a.state.Counts.Entries {
				a.summariesLoading = false
				a.summariesIncomplete = true
				return
			}
			for _, entry := range rows {
				a.known[entry.ID] = true
				a.baseUpdated[entry.ID] = entry.Updated
			}
			a.entries = append(a.entries, rows...)
			if uint64(len(a.known)) == a.state.Counts.Entries {
				a.summariesLoading = false
				return
			}
			next, _ := entryID(rows[len(rows)-1].ID)
			a.continueSummaryScan(next)
		})
	}()
}

func initVariant(e *entry) {
	switch e.Kind {
	case "login":
		if e.Login == nil {
			e.Login = &r.Login{}
		}
	case "text":
		if e.Text == nil {
			e.Text = &r.Text{}
		}
	case "totp":
		if e.TOTP == nil {
			e.TOTP = &r.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}
		}
		e.digits = fmt.Sprint(e.TOTP.Digits)
		e.period = fmt.Sprint(e.TOTP.Period)
	case "card":
		if e.Card == nil {
			e.Card = &r.Card{}
		}
	case "phone":
		if e.Phone == nil {
			e.Phone = &r.Phone{}
		}
	}
}

func readView(ctx context.Context, c *w.Client, e *entry, revision uint64) (*entry, error) {
	id, err := entryID(e.ID)
	if err != nil {
		return nil, err
	}
	b, err := c.ProjectEntry(ctx, id, revision, wire.ProjectView, 0, 0)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	d := wire.Decoder{Data: b}
	flags := d.U16()
	payload := d.Bytes(f.MaxEntryView)
	if d.Done() != nil || flags&^wire.AllSecrets != 0 {
		return nil, wire.ErrProtocol
	}
	v, err := r.DecodeView(id, payload)
	if err != nil {
		return nil, err
	}
	for _, field := range v.CustomFields {
		if field.ID == "" || field.Kind == "secret" && field.Value != "" {
			return nil, wire.ErrProtocol
		}
	}
	if v.KeepsCustomSecrets() != (flags&wire.SecretCustom != 0) {
		return nil, wire.ErrProtocol
	}

	if v.Login != nil && v.Login.Password != "" || v.Card != nil && (v.Card.Number != "" || v.Card.CVV != "") || v.Phone != nil && v.Phone.Number != "" || v.TOTP != nil && v.TOTP.Secret != "" {
		return nil, wire.ErrProtocol
	}
	for _, h := range v.History {
		if h.Login != nil && h.Login.Password != "" || h.Card != nil && (h.Card.Number != "" || h.Card.CVV != "") || h.Phone != nil && h.Phone.Number != "" || h.TOTP != nil && h.TOTP.Secret != "" {
			return nil, wire.ErrProtocol
		}
		for _, cf := range h.CustomFields {
			if cf.Kind == "secret" && cf.Value != "" {
				return nil, wire.ErrProtocol
			}
		}
	}
	stamp, err := c.ObjectVersion(ctx, id, revision, f.EntryRecord)
	if err != nil {
		return nil, err
	}
	out := &entry{Entry: v, keepSecrets: flags, savedStamp: fmt.Sprintf("%x", stamp), summaryDamaged: e.summaryDamaged, searchAccount: e.searchAccount, searchProvider: e.searchProvider}
	initVariant(out)
	return out, nil
}
func (a *application) busyView(c *ui.Context) {
	title := "正在处理"
	if a.restoring {
		title = "正在验证备份"
		if a.toolStep == 2 {
			title = "正在恢复新库"
		}
	} else if !a.ready {
		if a.creating {
			title = "正在创建资料库"
		} else {
			title = "正在解锁"
		}
	} else if a.toolAction != "" {
		title = "正在" + a.toolsTitle()
	} else {
		title = "正在保存"
	}
	a.taskScreen(c, title, func() { ui.Spinner(c).Size(32, 32) }, func() {
		if a.restoring {
			if ui.Button(c, "取消恢复").Clicked() {
				a.endTask()
				a.cancelRestore()
				a.status = "恢复未确认完成；输出若存在可能不完整，请选择新位置重试"
			}
			return
		}
		ui.Text(c, "中止后请重新打开并核对保存结果。").FontSize(12).TextColor(muted).Grow(1)
		if ui.Button(c, "中止并锁定").Clicked() {
			a.finish("lock")
		}
	})
}
func (a *application) recoveryView(c *ui.Context) {
	a.taskScreen(c, "文件需要修复", func() { ui.Text(c, "最近保存可能丢失，或文件曾被改动。").TextColor(c.Theme().Warning) }, func() {
		if ui.Button(c, "锁定并返回").Clicked() {
			a.finish("lock")
		}
		if ui.PrimaryButton(c, "验证并修复").Label("验证并修复头部").Clicked() {
			a.repair()
		}
	})
}
func (a *application) repair() {
	id, err := randomID()
	if err != nil {
		a.status = err.Error()
		return
	}
	client, g := a.worker, a.generation
	degraded := a.state.Health.Degraded
	ctx := a.begin("正在完整验证与修复头部…")
	go func() {
		var state w.State
		var err error
		if degraded {
			state, err = client.RepairHead(ctx, id)
		} else {
			state, err = client.FinishMirror(ctx)
		}
		a.post(func() {
			if !a.accept(g, client) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "恢复失败：" + err.Error()
				return
			}
			a.state = state
			a.status = "已验证并完成头部恢复"
			if degraded {
				a.status += "；恢复事件已记录"
			}
		})
	}()
}
func syntheticEntries() ([]*entry, error) {
	var out []*entry
	for _, kind := range entryKinds {
		e, err := newEntry(kind)
		if err != nil {
			return nil, err
		}
		e.Title = "合成样例 · " + kindName(kind)
		e.Notes = "仅供开发验证；全部资料均为虚构。"
		e.Favorite = kind == "login"
		switch kind {
		case "login":
			e.Login = &r.Login{Username: "fixture@example.invalid", Password: "Synthetic-only!2026", URL: "https://example.invalid"}
		case "text":
			e.Text.Body = "仅用于开发验证的合成文本正文。\n不包含任何真实秘密。"
		case "totp":
			e.TOTP = &r.TOTP{Provider: "合成服务", Account: "fixture@example.invalid", Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30, URL: "https://example.invalid", IconURL: "https://example.invalid/icon.png"}
		case "card":
			e.Card = &r.Card{Issuer: "虚构银行", Holder: "合成持卡人", Number: "0000 0000 0000 0000", Expiry: "12/30", CVV: "000"}
		case "phone":
			e.Phone = &r.Phone{Country: "合成地区", DialCode: "+00", Number: "00000000000", Carrier: "虚构运营商"}
		}
		out = append(out, e)
	}
	return out, nil
}

func (a *application) post(fn func()) {
	if a.postUI != nil {
		a.postUI(fn)
	} else {
		a.win.Update(fn)
	}
}

func (a *application) blockWritesDuringSummaryScan() bool {
	if !a.summariesLoading && !a.summariesIncomplete {
		return false
	}
	a.status = "摘要尚未读取完整，暂无法修改资料"
	return true
}
