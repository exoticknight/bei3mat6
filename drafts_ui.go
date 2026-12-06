package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"
	"unicode/utf8"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/vaultworker"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

func draftID(target string) f.ID {
	sum := sha256.Sum256([]byte("B3draft1:" + target))
	var id f.ID
	copy(id[:], sum[:16])
	return id
}

func (a *application) draftChanges() ([]w.EntryChange, error) {
	var changes []w.EntryChange
	add := func(e *entry, deleted bool) error {
		v := r.Draft{KeepSecrets: e.keepSecrets, FormProfile: 1, Entry: e.Entry, Digits: e.digits, Period: e.period, BaseUpdated: a.baseUpdated[e.ID], WasPresent: a.known[e.ID], Deleted: deleted}
		v.Entry.History = nil
		if v.WasPresent {
			v.BaseStamp = e.savedStamp
		}
		if e.secretSource != "" && e.keepSecrets != 0 {
			v.SourceID, v.SourceUpdated, v.SourceStamp = e.secretSource, e.sourceUpdated, e.sourceStamp
		}
		id := draftID(e.ID)
		var b []byte
		var err error
		if e.KeepsCustomSecrets() {
			b, err = r.EncodeDraftView(v)
		} else {
			b, err = r.EncodeAuxiliary(id, f.DraftRecord, v)
		}
		if err != nil {
			return err
		}
		change := w.EntryChange{ID: id, Kind: f.DraftRecord, Payload: b}
		if e.KeepsCustomSecrets() {
			if e.draftCustomID != (f.ID{}) {
				change.CustomSource, change.CustomVersion, change.CustomKind = e.draftCustomID, e.draftCustomVersion, f.DraftRecord
			} else {
				source, stamp := e.ID, e.savedStamp
				if e.secretSource != "" {
					source, stamp = e.secretSource, e.sourceStamp
				}
				change.CustomSource, err = entryID(source)
				if err == nil {
					change.CustomVersion, err = entryID(stamp)
				}
				if err != nil {
					clear(b)
					return fmt.Errorf("无法验证秘密字段的草稿来源")
				}
				change.CustomKind = f.EntryRecord
			}
		}
		changes = append(changes, change)
		return nil
	}
	for _, e := range a.entries {
		if e.changed {
			if err := add(e, false); err != nil {
				clearChanges(changes)
				return nil, err
			}
		}
	}
	for id := range a.deleted {
		e := &entry{Entry: r.Entry{ID: id, Kind: "text", Text: &r.Text{}}}
		if err := add(e, true); err != nil {
			clearChanges(changes)
			return nil, err
		}
	}
	total, projected := 0, 0
	current := map[string]bool{}
	for _, change := range changes {
		if change.CustomSource == (f.ID{}) {
			total += len(change.Payload)
		}
		projected += len(change.Payload)
		current[fmt.Sprintf("%x", change.ID)] = true
	}
	if total > 64<<20 || projected > 160<<20 {
		clearChanges(changes)
		return nil, fmt.Errorf("加密草稿超过 64 MiB 预算")
	}
	for text := range a.draftIDs {
		if !current[text] {
			id, err := entryID(text)
			if err != nil {
				clearChanges(changes)
				return nil, err
			}
			changes = append(changes, w.EntryChange{ID: id, Delete: true})
		}
	}
	return changes, nil
}

func (a *application) saveDraft(lock bool) {
	if a.summariesLoading || a.summariesIncomplete {
		if lock {
			a.finish("lock")
		}
		return
	}

	changes, err := a.draftChanges()
	if err != nil {
		a.status = "草稿无法暂存：" + err.Error()
		if lock {
			a.finish("lock")
			a.status = "已锁定，草稿暂存失败"
		}
		return
	}
	if len(changes) == 0 {
		if lock {
			a.finish("lock")
		}
		a.draftAttemptedEdit = a.draftEdit
		return
	}
	a.draftSaving = true
	a.lockAfterDraft = lock
	if lock {
		a.busy = true
	}
	client, generation, revision := a.worker, a.generation, a.state.Revision
	snapshotEdit := a.draftEdit
	operation, err := randomID()
	if err != nil {
		clearChanges(changes)
		a.draftSaving = false
		return
	}
	ids := []string{}
	for _, v := range changes {
		if !v.Delete {
			ids = append(ids, fmt.Sprintf("%x", v.ID))
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		defer clearChanges(changes)
		state, err := client.SaveEntries(ctx, changes, revision, operation)
		a.post(func() {
			if !a.accept(generation, client) {
				return
			}
			a.draftSaving = false
			a.draftAttemptedEdit = snapshotEdit
			if a.sealingDraftCopies && err != nil {
				a.finishDraftCopyFailure()
				return
			}
			if err == nil {
				a.state = state
				a.draftIDs = map[string]bool{}
				for _, id := range ids {
					a.draftIDs[id] = true
				}
				if a.win != nil {
					a.win.Invalidate()
				}
				a.recomputeDirty()
			} else {
				a.status = "草稿暂存失败：" + err.Error()
			}
			if a.lockAfterDraft {
				if err == nil && a.draftEdit != snapshotEdit {
					// A system lock can arrive while an older automatic snapshot was in flight.
					a.hideSecrets()
					a.saveDraft(true)
					return
				}
				a.lockAfterDraft = false
				a.finish("lock")
				if err == nil {
					a.status = "已自动锁定；加密草稿将在解锁后提供恢复"
				} else {
					a.status = "已锁定，草稿暂存失败"
				}
				return
			}
			if next := a.afterDraftAction; next != nil {
				a.afterDraftAction = nil
				a.busy, a.savingInline = false, false
				if err == nil {
					next()
				}
				return
			}
		})
	}()
}

func (a *application) draftView(c *ui.Context) {
	p := a.palette
	if a.summariesLoading || a.summariesIncomplete {
		a.taskScreen(c, "未完成的编辑", func() {
			if a.summariesIncomplete {
				ui.Text(c, "目录读取未完成。请锁定后重新打开，草稿仍保留。")
			} else {
				ui.Text(c, fmt.Sprintf("正在读取资料目录 · %d/%d", len(a.known), a.state.Counts.Entries))
			}
		}, func() {
			if svButton(c, "锁定密码库").Clicked() {
				a.finish("lock")
			}
		})
		return
	}

	if a.confirmStaleDrafts {
		invalid := a.invalidRecoveredDrafts(a.staleDraftFork)
		remain := len(a.recoveredDrafts) - len(invalid)
		a.taskScreen(c, "丢弃失效的未保存草稿？", func() {
			if remain > 0 {
				ui.Text(c, fmt.Sprintf("检测到 %d 条未保存草稿的来源资料已变更，无法恢复；确认后将丢弃失效草稿并继续恢复其余 %d 条。", len(invalid), remain)).TextColor(p.warning)
			} else {
				ui.Text(c, fmt.Sprintf("检测到 %d 条未保存草稿的来源资料已变更，无法恢复；确认后将丢弃这些未保存草稿。", len(invalid))).TextColor(p.warning)
			}
			for i, d := range invalid {
				if i >= 5 {
					break
				}
				if d.Value.Entry.Title != "" {
					ui.Text(c, d.Value.Entry.Title).TextColor(p.muted)
				}
			}
		}, func() {
			if svButton(c, "返回").Clicked() {
				a.confirmStaleDrafts = false
			}
			confirmLabel := "确认丢弃失效草稿"
			if remain > 0 {
				confirmLabel = "丢弃失效草稿并继续"
			}
			if svPrimaryButton(c, confirmLabel).Clicked() {
				a.discardInvalidDrafts()
			}
		})
		return
	}

	a.taskScreen(c, "未完成的编辑", func() {
		ui.Text(c, fmt.Sprintf("检测到 %d 条未保存的加密草稿", len(a.recoveredDrafts))).FontSize(16).Bold()
		ui.Text(c, "你可以直接恢复到原资料继续编辑，或作为新副本恢复以保留原资料不变。").FontSize(13).TextColor(p.muted)
		if svButton(c, "恢复为副本").Label("作为新条目恢复（不执行草稿中的删除）").Clicked() {
			a.restoreDraftCopies()
		}
	}, func() {
		if svButton(c, "丢弃").Label("丢弃草稿").TextColor(p.danger).Clicked() {
			a.discardChanges("drafts")
		}
		if svPrimaryButton(c, "恢复编辑").Label("恢复草稿").Clicked() {
			a.restoreDrafts()
		}
	})
}

func (a *application) restoreDraftCopies() {
	if a.blockWritesDuringSummaryScan() {
		return
	}

	if a.loadDraftsOnDemand(a.restoreDraftCopies, true) {
		return
	}
	if len(a.invalidRecoveredDrafts(true)) > 0 {
		a.confirmStaleDrafts, a.staleDraftFork = true, true
		return
	}
	a.confirmStaleDrafts = false
	mapping := map[string]string{}
	for _, d := range a.recoveredDrafts {
		if !d.Value.Deleted {
			id, err := randomID()
			if err != nil {
				a.status = err.Error()
				return
			}
			mapping[d.Value.Entry.ID] = fmt.Sprintf("%x", id)
		}
	}
	existing := map[string]bool{}
	for _, e := range a.entries {
		existing[e.ID] = true
	}
	var copies []*entry
	a.draftOrigins = map[string]string{}
	for _, stored := range a.recoveredDrafts {
		d := stored.Value
		if d.Deleted {
			continue
		}
		v := d.Entry
		v.ID = mapping[v.ID]
		a.draftOrigins[v.ID] = fmt.Sprintf("%x", stored.ID)
		v.Title = draftCopyTitle(v.Title)
		var links []string
		for _, id := range v.Links {
			if next, ok := mapping[id]; ok {
				links = append(links, next)
			} else if existing[id] {
				links = append(links, id)
			}
		}
		v.Links = links
		copyEntry := &entry{Entry: v, digits: d.Digits, period: d.Period, changed: true, keepSecrets: d.KeepSecrets}
		if stored.CustomVersion != (f.ID{}) {
			copyEntry.draftCustomID, copyEntry.draftCustomVersion = stored.ID, stored.CustomVersion
		}
		if d.KeepSecrets&^wire.SecretCustom != 0 || (stored.CustomVersion == (f.ID{}) && d.KeepSecrets != 0) {
			copyEntry.secretSource, copyEntry.sourceUpdated, copyEntry.sourceStamp = d.Entry.ID, d.BaseUpdated, d.BaseStamp
			if d.SourceID != "" {
				copyEntry.secretSource, copyEntry.sourceUpdated, copyEntry.sourceStamp = d.SourceID, d.SourceUpdated, d.SourceStamp
			}
		}
		copies = append(copies, copyEntry)
	}
	a.entries = append(copies, a.entries...)
	if len(copies) == 0 {
		a.discardChanges("drafts")
		return
	}
	a.recoveredDrafts = nil
	a.draftPrompt = false
	a.dirty = true
	a.markEdit()
	a.selected, a.focusDetail = copies[0].ID, true
	if a.worker == nil {
		a.status = "已恢复为新条目"
		return
	}
	a.status = "正在将副本写成独立的加密草稿…"
	// Do not expose a working copy until its private values have an independent
	// durable draft. Original saved entries remain untouched.
	a.sealingDraftCopies = true
	a.afterDraftAction = func() {
		a.sealingDraftCopies = false
		for _, copy := range copies {
			delete(a.draftOrigins, copy.ID)
		}
		a.status = "已恢复为新条目；副本草稿已加密暂存"
	}
	a.saveDraft(false)
	if a.draftSaving {
		a.busy = true
	} else {
		a.finishDraftCopyFailure()
	}
}

func (a *application) finishDraftCopyFailure() {
	a.finish("lock")
	a.status = "副本草稿未确认写入，请重新解锁查看已保存的草稿"
}

func (a *application) restoreDrafts() {
	if a.blockWritesDuringSummaryScan() {
		return
	}

	if a.loadDraftsOnDemand(a.restoreDrafts, false) {
		return
	}
	if len(a.invalidRecoveredDrafts(false)) > 0 {
		a.confirmStaleDrafts, a.staleDraftFork = true, false
		return
	}
	a.confirmStaleDrafts = false
	firstRestored := ""
	restoredSelected := false
	for _, stored := range a.recoveredDrafts {
		d := stored.Value
		if d.Deleted {
			a.deleted[d.Entry.ID] = true
			for i, e := range a.entries {
				if e.ID == d.Entry.ID {
					a.entries = append(a.entries[:i], a.entries[i+1:]...)
					break
				}
			}
		} else {
			e := &entry{Entry: d.Entry, digits: d.Digits, period: d.Period, changed: true, keepSecrets: d.KeepSecrets, secretSource: d.SourceID, sourceUpdated: d.SourceUpdated, sourceStamp: d.SourceStamp, savedStamp: d.BaseStamp}
			if stored.CustomVersion != (f.ID{}) {
				e.draftCustomID, e.draftCustomVersion = stored.ID, stored.CustomVersion
			}
			if firstRestored == "" {
				firstRestored = e.ID
			}
			if a.selected == e.ID {
				restoredSelected = true
			}
			found := false
			for i, v := range a.entries {
				if v.ID == e.ID {
					a.entries[i] = e
					found = true
					break
				}
			}
			if !found {
				a.entries = append(a.entries, e)
			}
		}
	}
	if firstRestored != "" {
		if !restoredSelected {
			a.selected = firstRestored
		}
		a.focusDetail = true
	}
	a.recoveredDrafts = nil
	a.draftPrompt = false
	a.dirty = true
	a.markEdit()
	a.status = "已恢复草稿；逐条保存资料，删除草稿需单独确认"
}

func (a *application) discardChanges(after string) {
	if a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(func() { a.discardChanges(after) }) {
		return
	}
	var changes []w.EntryChange
	for text := range a.draftIDs {
		id, err := entryID(text)
		if err != nil {
			a.status = err.Error()
			return
		}
		changes = append(changes, w.EntryChange{ID: id, Delete: true})
	}
	if len(changes) == 0 {
		if after == "drafts" {
			a.draftPrompt = false
			a.recoveredDrafts = nil
			return
		}
		a.finish(after)
		return
	}
	client, generation, revision := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在移除加密草稿…")
	operation, err := randomID()
	if err != nil {
		a.endTask()
		a.status = err.Error()
		return
	}
	go func() {
		state, err := client.SaveEntries(ctx, changes, revision, operation)
		a.post(func() {
			if !a.accept(generation, client) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "草稿未删除：" + err.Error()
				return
			}
			a.state = state
			a.draftIDs = map[string]bool{}
			a.draftPrompt = false
			a.recoveredDrafts = nil
			if after != "drafts" {
				a.finish(after)
			}
		})
	}()
}

func draftCopyTitle(title string) string {
	const suffix = "（草稿副本）"
	end := min(len(title), 1024-len(suffix))
	for end < len(title) && !utf8.RuneStart(title[end]) {
		end--
	}
	return title[:end] + suffix
}

func (d storedDraft) invalidFor(byID map[string]*entry, fork bool) bool {
	if d.SourceInvalid {
		return true
	}
	if fork {
		return false
	}
	old := byID[d.Value.Entry.ID]
	return d.BaseConflict || (d.Value.WasPresent && (old == nil || old.Updated != d.Value.BaseUpdated)) || (!d.Value.WasPresent && old != nil)
}

func (a *application) invalidRecoveredDrafts(fork bool) []storedDraft {
	byID := make(map[string]*entry, len(a.entries))
	for _, e := range a.entries {
		byID[e.ID] = e
	}
	var out []storedDraft
	for _, d := range a.recoveredDrafts {
		if d.invalidFor(byID, fork) {
			out = append(out, d)
		}
	}
	return out
}

func (a *application) discardInvalidDrafts() {
	if a.blockWritesDuringSummaryScan() || a.busy || a.dialogOpen || a.draftSaving {
		return
	}
	fork := a.staleDraftFork
	byID := make(map[string]*entry, len(a.entries))
	for _, e := range a.entries {
		byID[e.ID] = e
	}
	var changes []w.EntryChange
	var kept []storedDraft
	droppedHex := map[string]bool{}
	for _, d := range a.recoveredDrafts {
		if d.invalidFor(byID, fork) {
			changes = append(changes, w.EntryChange{ID: d.ID, Delete: true})
			droppedHex[fmt.Sprintf("%x", d.ID)] = true
		} else {
			kept = append(kept, d)
		}
	}
	if len(changes) == 0 {
		a.confirmStaleDrafts = false
		return
	}
	client, generation, revision := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在丢弃失效的加密草稿…")
	op, err := randomID()
	if err != nil {
		a.endTask()
		a.status = err.Error()
		return
	}
	go func() {
		state, err := client.SaveEntries(ctx, changes, revision, op)
		a.post(func() {
			if !a.accept(generation, client) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "草稿未删除：" + err.Error()
				return
			}
			a.state = state
			for hexID := range droppedHex {
				delete(a.draftIDs, hexID)
			}
			a.recoveredDrafts = kept
			a.confirmStaleDrafts = false
			if len(kept) == 0 {
				a.draftPrompt = false
				a.status = "已丢弃失效的未保存草稿"
				return
			}
			if fork {
				a.restoreDraftCopies()
			} else {
				a.restoreDrafts()
			}
		})
	}()
}
