package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/vaultworker"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

func (a *application) recoveredDeletionView(c *ui.Context) {
	if len(a.deleted) == 0 {
		return
	}
	ui.Column(c).Padding(10, 24).Gap(8).Background(a.palette.warningBG).Children(func() {
		for id := range a.deleted {
			ui.Row(c.Key(id)).Gap(12).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "草稿中的待删除资料 · "+id[:8]).Grow(1)
				if ui.Button(c, "撤销删除").Clicked() {
					if a.busy || a.dialogOpen {
						return
					}
					if a.waitForDraft(func() { a.undoRecoveredDeletion(id) }) {
						return
					}
					a.undoRecoveredDeletion(id)
				}
				if ui.Button(c, "移入回收站").Clicked() {
					a.trashRecoveredEntry(id)
				}
			})
		}
	})
}

func (a *application) trashRecoveredEntry(target string) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || a.blockWritesDuringSummaryScan() || !a.deleted[target] {
		return
	}
	if a.waitForDraft(func() { a.trashRecoveredEntry(target) }) {
		return
	}
	id, err := entryID(target)
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, rev := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在读取待删除资料…")
	go func() {
		var view *entry
		summary, err := c.SummaryByID(ctx, rev, id)
		if err == nil {
			view, err = readView(ctx, c, entryFromSummary(summary), rev)
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "无法读取待删除资料：" + err.Error()
				return
			}
			if view.TrashedAt != 0 {
				a.undoRecoveredDeletion(target)
				return
			}
			a.trashEntry(view)
		})
	}()
}
func (a *application) undoRecoveredDeletion(target string) {
	id := draftID(target)
	a.commitOperation([]w.EntryChange{{ID: id, Delete: true}}, target, "已撤销草稿中的删除", nil)
}

// Keep unrelated recovered edits in memory; only the acknowledged operation
// may consume its draft or reset its editor. Summaries include link cleanup.
func (a *application) mergeCommitted(deltas []w.EntryDelta, view *entry, target string, all bool) {
	updates := make(map[string]*entry, len(deltas))
	var removed map[string]bool
	if a.known == nil {
		a.known = map[string]bool{}
	}
	if a.baseUpdated == nil {
		a.baseUpdated = map[string]int64{}
	}
	for _, delta := range deltas {
		id := fmt.Sprintf("%x", delta.Summary.ID)
		if delta.Deleted {
			if removed == nil {
				removed = map[string]bool{}
			}
			removed[id] = true
			updates[id] = nil
			delete(a.known, id)
			delete(a.baseUpdated, id)
			if a.selected == id {
				a.selected = ""
				a.focusDetail = false
			}
		} else {
			updates[id] = entryFromSummary(delta.Summary)
			a.known[id] = true
			a.baseUpdated[id] = delta.Summary.Updated
		}
	}
	kept := a.entries[:0]
	for _, old := range a.entries {
		if old.changed && old.ID != target && !all && old.keepSecrets != 0 && old.secretSource != "" {
			if _, srcChanged := updates[old.secretSource]; srcChanged {
				if a.selected == old.ID {
					a.selected, a.focusDetail = "", false
				}
				delete(a.draftIDs, fmt.Sprintf("%x", draftID(old.ID)))
				delete(a.draftIDs, a.draftOrigins[old.ID])
				delete(a.draftOrigins, old.ID)
				continue
			}
		}
		if old.changed && len(removed) > 0 {
			old.Links = slices.DeleteFunc(old.Links, func(id string) bool { return removed[id] })
		}
		next, changed := updates[old.ID]
		if !changed {
			kept = append(kept, old)
			continue
		}
		delete(updates, old.ID)
		if next == nil {
			continue
		}
		if old.changed && old.ID != target && !all {
			kept = append(kept, old)
		} else {
			kept = append(kept, next)
		}
	}
	clear(a.entries[len(kept):])
	for _, delta := range deltas {
		id := fmt.Sprintf("%x", delta.Summary.ID)
		if next := updates[id]; next != nil {
			kept = append(kept, next)
		}
	}
	a.entries = kept
	if all {
		a.markSaved()
	} else {
		delete(a.deleted, target)
		delete(a.draftIDs, fmt.Sprintf("%x", draftID(target)))
		delete(a.draftIDs, a.draftOrigins[target])
		delete(a.draftOrigins, target)
		if target == a.selected || a.selected == "" {
			a.editOriginal, a.editing, a.newEditing = nil, false, false
		}
		a.hideSecrets()
		a.recomputeDirty()
	}
	if view != nil {
		for i, e := range a.entries {
			if e.ID == view.ID && !e.changed {
				a.entries[i] = view
				break
			}
		}
	}
}

func changedView(ctx context.Context, c *w.Client, revision uint64, selected string, deltas []w.EntryDelta) (*entry, error) {
	for _, delta := range deltas {
		if !delta.Deleted && fmt.Sprintf("%x", delta.Summary.ID) == selected {
			return readView(ctx, c, entryFromSummary(delta.Summary), revision)
		}
	}
	return nil, nil
}

// Serialize foreground operations behind a draft transaction without taking a
// stale revision. The whole operation is retried only before it has begun.
func (a *application) waitForDraft(next func()) bool {
	if !a.draftSaving {
		return false
	}
	a.afterDraftAction = next
	a.busy, a.savingInline = true, true
	a.status = "正在等待草稿暂存…"
	return true
}

func (a *application) toggleFavorite(e *entry) {
	if a.busy || a.dialogOpen || a.editing || !a.ready {
		return
	}
	if a.waitForDraft(func() { a.toggleFavorite(e) }) {
		return
	}
	if e.changed {
		a.status = "请先保存这条资料，再收藏"
		return
	}
	if e.TrashedAt > 0 {
		a.status = "回收站中的资料请先还原再收藏"
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.toggleFavorite(e) }) {
		return
	}
	v := duplicateEntry(e)
	v.Favorite = !v.Favorite
	v.Updated = max(v.Created, time.Now().UnixMilli())
	v.changed = true
	_, payload, err := prepareEntry(v)
	if err != nil {
		a.status = err.Error()
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		clear(payload)
		a.status = err.Error()
		return
	}
	a.commitOperation([]w.EntryChange{{ID: id, Payload: payload, KeepSecrets: v.keepSecrets, Merge: v.needsEntryMerge()}}, e.ID, "已更新收藏", nil)
}

func (a *application) toggleArchive(e *entry) {
	if a.busy || a.dialogOpen || a.editing || !a.ready {
		return
	}
	if a.waitForDraft(func() { a.toggleArchive(e) }) {
		return
	}
	if e.changed {
		a.status = "请先保存这条资料，再归档"
		return
	}
	if e.TrashedAt > 0 {
		a.status = "回收站中的资料请先还原再归档"
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.toggleArchive(e) }) {
		return
	}
	v := duplicateEntry(e)
	v.Archived = !v.Archived
	v.Updated = max(v.Created, time.Now().UnixMilli())
	v.changed = true
	_, payload, err := prepareEntry(v)
	if err != nil {
		a.status = err.Error()
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		clear(payload)
		a.status = err.Error()
		return
	}
	msg := "已归档"
	if !v.Archived {
		msg = "已取消归档"
	}
	a.commitOperation([]w.EntryChange{{ID: id, Payload: payload, KeepSecrets: v.keepSecrets, Merge: v.needsEntryMerge()}}, e.ID, msg, func() {
		a.moreMenu = false
		a.confirmDelete = false
	})
}

func (a *application) trashEntry(e *entry) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || e.TrashedAt != 0 {
		return
	}
	if a.waitForDraft(func() { a.trashEntry(e) }) {
		return
	}
	if e.changed || !a.known[e.ID] {
		a.status = "请先保存或取消这条资料"
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.trashEntry(e) }) {
		return
	}
	v := duplicateEntry(e)
	now := max(v.Created, time.Now().UnixMilli())
	v.TrashedAt = now
	v.Updated = now
	v.changed = true
	_, payload, err := prepareEntry(v)
	if err != nil {
		a.status = err.Error()
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		clear(payload)
		a.status = err.Error()
		return
	}
	changes := []w.EntryChange{{ID: id, Payload: payload, KeepSecrets: v.keepSecrets, Merge: v.needsEntryMerge()}}
	draft := draftID(e.ID)
	if a.draftIDs[fmt.Sprintf("%x", draft)] {
		changes = append(changes, w.EntryChange{ID: draft, Delete: true})
	}
	a.commitOperation(changes, e.ID, "已移入回收站", func() {
		a.moreMenu = false
		a.confirmDelete = false
	})
}

func (a *application) restoreTrashedEntry(e *entry) {
	if a.busy || a.dialogOpen || a.editing || !a.ready {
		return
	}
	if a.waitForDraft(func() { a.restoreTrashedEntry(e) }) {
		return
	}
	if e.changed || e.TrashedAt == 0 {
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.restoreTrashedEntry(e) }) {
		return
	}
	v := duplicateEntry(e)
	v.TrashedAt = 0
	v.Updated = max(v.Created, time.Now().UnixMilli())
	v.changed = true
	_, payload, err := prepareEntry(v)
	if err != nil {
		a.status = err.Error()
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		clear(payload)
		a.status = err.Error()
		return
	}
	a.commitOperation([]w.EntryChange{{ID: id, Payload: payload, KeepSecrets: v.keepSecrets, Merge: v.needsEntryMerge()}}, e.ID, "已从回收站还原", func() {
		a.moreMenu = false
		a.confirmDelete = false
	})
}

func (a *application) emptyTrash() {
	if a.busy || a.dialogOpen || a.editing || !a.ready || a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(a.emptyTrash) {
		return
	}
	var changes []w.EntryChange
	var ids []string
	seenDraft := map[string]bool{}
	queueDraftDelete := func(hexID string) {
		if hexID == "" || !a.draftIDs[hexID] || seenDraft[hexID] {
			return
		}
		if id, err := entryID(hexID); err == nil {
			seenDraft[hexID] = true
			changes = append(changes, w.EntryChange{ID: id, Delete: true})
		}
	}
	for _, e := range a.entries {
		if e.TrashedAt > 0 && a.known[e.ID] {
			if a.confirmDiscardDependents(e.ID, a.emptyTrash) {
				return
			}
			id, err := entryID(e.ID)
			if err != nil {
				a.status = err.Error()
				return
			}
			changes = append(changes, w.EntryChange{ID: id, Delete: true})
			queueDraftDelete(fmt.Sprintf("%x", draftID(e.ID)))
			queueDraftDelete(a.draftOrigins[e.ID])
			ids = append(ids, e.ID)
		}
	}
	if len(changes) == 0 {
		a.confirmEmptyTrash = false
		a.status = "回收站已空"
		return
	}
	op, err := randomID()
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, rev := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在清空回收站…")
	a.savingInline = true
	go func() {
		state, err := c.SaveEntries(ctx, changes, rev, op)
		var deltas []w.EntryDelta
		var refreshErr error
		if err == nil {
			deltas, refreshErr = c.EntryDeltas(ctx, state.Revision)
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "清空回收站失败：" + err.Error()
				return
			}
			a.state = state
			if refreshErr != nil {
				a.finish("lock")
				a.status = "回收站已清空，请重新解锁读取资料"
				return
			}
			a.mergeCommitted(deltas, nil, "", false)
			for _, id := range ids {
				delete(a.known, id)
				delete(a.baseUpdated, id)
				delete(a.draftIDs, fmt.Sprintf("%x", draftID(id)))
				delete(a.draftIDs, a.draftOrigins[id])
				delete(a.draftOrigins, id)
			}
			a.recomputeDirty()
			a.selected, a.focusDetail, a.confirmDelete, a.confirmEmptyTrash, a.moreMenu = "", false, false, false, false
			a.status = fmt.Sprintf("已彻底删除回收站中的 %d 条资料", len(ids))
		})
	}()
}

func (a *application) restoreHistorySnapshot(e *entry, index int) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || e.changed || a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(func() { a.restoreHistorySnapshot(e, index) }) {
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.restoreHistorySnapshot(e, index) }) {
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		a.status = err.Error()
		return
	}
	op, err := randomID()
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, rev := a.worker, a.generation, a.state.Revision
	when := uint64(max(e.Created, time.Now().UnixMilli()))
	ctx := a.begin("正在回滚到历史版本…")
	a.savingInline = true
	go func() {
		state, err := c.RestoreHistory(ctx, id, rev, index, when, op)
		var deltas []w.EntryDelta
		var view *entry
		var refreshErr error
		if err == nil {
			deltas, refreshErr = c.EntryDeltas(ctx, state.Revision)
			if refreshErr == nil {
				view, refreshErr = changedView(ctx, c, state.Revision, e.ID, deltas)
			}
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				if errors.Is(err, s.ErrNotFound) {
					a.status = "旧版本的资料、关联或附件已不存在；未回滚"
					return
				}
				a.status = "回滚历史版本失败：" + err.Error()
				return
			}
			a.state = state
			if refreshErr != nil {
				a.finish("lock")
				a.status = "历史版本已回滚，请重新解锁读取"
				return
			}
			a.mergeCommitted(deltas, view, e.ID, false)
			a.status = "已回滚到所选历史版本"
		})
	}()
}

func (a *application) deleteEntry(e *entry) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || e.TrashedAt == 0 || !a.confirmDelete {
		return
	}
	if a.waitForDraft(func() { a.deleteEntry(e) }) {
		return
	}
	if !a.known[e.ID] {
		a.status = "请先保存或取消这条资料"
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.deleteEntry(e) }) {
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		a.status = err.Error()
		return
	}
	changes := []w.EntryChange{{ID: id, Delete: true}}
	draft := draftID(e.ID)
	if a.draftIDs[fmt.Sprintf("%x", draft)] {
		changes = append(changes, w.EntryChange{ID: draft, Delete: true})
	}
	a.commitOperation(changes, e.ID, "已删除，关联已解除", func() {
		delete(a.known, e.ID)
		delete(a.baseUpdated, e.ID)
		// Recovered local edits must not reintroduce the deleted relationship.
		for _, other := range a.entries {
			if other.changed {
				for i := 0; i < len(other.Links); {
					if other.Links[i] == e.ID {
						other.Links = append(other.Links[:i], other.Links[i+1:]...)
						other.Updated = max(other.Created, time.Now().UnixMilli())
						a.markEdit()
					} else {
						i++
					}
				}
			}
		}
		a.selected, a.confirmDelete, a.moreMenu = "", false, false
	})
}

func (a *application) saveSecuritySettings(next r.Settings) {
	if a.busy || a.dialogOpen || !a.ready {
		return
	}
	if a.waitForDraft(func() { a.saveSecuritySettings(next) }) {
		return
	}
	b, err := r.EncodeAuxiliary(a.state.Systems.Settings, f.SettingsRecord, next)
	if err != nil {
		a.status = "设置无效：" + err.Error()
		return
	}
	a.commitOperation([]w.EntryChange{{ID: a.state.Systems.Settings, Kind: f.SettingsRecord, Payload: b}}, "", "安全设置已保存", func() {
		a.settings = next
		a.settingsDirty = false
		a.recomputeDirty()
	})
}

func (a *application) commitOperation(changes []w.EntryChange, target, success string, done func()) {
	if a.blockWritesDuringSummaryScan() {
		clearChanges(changes)
		return
	}
	op, err := randomID()
	if err != nil {
		clearChanges(changes)
		a.status = err.Error()
		return
	}
	c, g, rev, selected := a.worker, a.generation, a.state.Revision, a.selected
	ctx := a.begin("正在保存…")
	a.savingInline = true
	go func() {
		defer clearChanges(changes)
		state, err := c.SaveEntries(ctx, changes, rev, op)
		var deltas []w.EntryDelta
		var view *entry
		if err == nil && target != "" {
			deltas, err = c.EntryDeltas(ctx, state.Revision)
			if err == nil && len(deltas) == 0 {
				// Undoing a recovered deletion changes only the draft, not the entry.
				var id f.ID
				var sum wire.EntrySummary
				id, err = entryID(target)
				if err == nil {
					sum, err = c.SummaryByID(ctx, state.Revision, id)
				}
				if err == nil {
					deltas = append(deltas, w.EntryDelta{Summary: sum})
				}
			}
			if err == nil {
				view, err = changedView(ctx, c, state.Revision, selected, deltas)
			}
			if err != nil {
				a.post(func() {
					if !a.accept(g, c) {
						return
					}
					a.finish("lock")
					a.status = "操作已提交，请重新解锁读取资料"
				})
				return
			}
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "保存失败：" + err.Error()
				return
			}
			a.state = state
			if target != "" {
				a.mergeCommitted(deltas, view, target, false)
			}
			if done != nil {
				done()
			}
			if success != "" {
				a.notify(statusSuccess, success)
			}
		})
	}()
}

func (a *application) repairEntrySummary(e *entry) {
	if a.busy || a.editing || e.changed || !e.summaryDamaged || a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(func() { a.repairEntrySummary(e) }) {
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.repairEntrySummary(e) }) {
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		a.status = err.Error()
		return
	}
	op, err := randomID()
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, revision := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在从已认证正文重建摘要…")
	go func() {
		state, err := c.RepairSummary(ctx, id, revision, op)
		var deltas []w.EntryDelta
		var view *entry
		var refreshErr error
		if err == nil {
			deltas, refreshErr = c.EntryDeltas(ctx, state.Revision)
			if refreshErr == nil {
				view, refreshErr = changedView(ctx, c, state.Revision, e.ID, deltas)
			}
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "摘要重建失败：" + err.Error()
				return
			}
			a.state = state
			if refreshErr != nil {
				a.finish("lock")
				a.status = "摘要已提交，请重新解锁读取"
				return
			}
			// Repair rewrites the committed pair but must not consume a working draft.
			a.mergeCommitted(deltas, view, "", false)
			a.status = "摘要已重建"
		})
	}()
}

func (a *application) dependentUnsavedEntries(target string) []*entry {
	if target == "" {
		return nil
	}
	var out []*entry
	for _, e := range a.entries {
		if e.changed && e.ID != target && e.secretSource == target && e.keepSecrets != 0 {
			out = append(out, e)
		}
	}
	return out
}

func (a *application) confirmDiscardDependents(target string, proceed func()) bool {
	deps := a.dependentUnsavedEntries(target)
	if len(deps) == 0 {
		return false
	}
	if a.discardDependentsConfirmed == target {
		a.discardDependentsConfirmed = ""
		return false
	}
	a.confirmDiscardTarget = target
	a.confirmDiscardNext = proceed
	return true
}

func (a *application) discardDependentsView(c *ui.Context) {
	deps := a.dependentUnsavedEntries(a.confirmDiscardTarget)
	a.taskScreen(c, "丢弃未保存副本？", func() {
		ui.Text(c, fmt.Sprintf("变更此资料会使 %d 条依赖原秘密的未保存草稿副本失效，继续后将丢弃这些未保存副本。", len(deps))).TextColor(c.Theme().Warning)
		for i, dep := range deps {
			if i >= 5 {
				break
			}
			ui.Text(c, dep.Title).TextColor(muted)
		}
	}, func() {
		if ui.Button(c, "返回").Label("取消并保留未保存副本").Clicked() {
			a.confirmDiscardTarget = ""
			a.confirmDiscardNext = nil
		}
		if ui.PrimaryButton(c, "确认丢弃并继续").Clicked() {
			a.executeDiscardDependents()
		}
	})
}

func (a *application) executeDiscardDependents() {
	if a.busy || a.dialogOpen {
		return
	}
	if a.waitForDraft(a.executeDiscardDependents) {
		return
	}
	target := a.confirmDiscardTarget
	next := a.confirmDiscardNext
	a.confirmDiscardTarget = ""
	a.confirmDiscardNext = nil
	deps := a.dependentUnsavedEntries(target)
	if len(deps) == 0 {
		if next != nil {
			a.discardDependentsConfirmed = target
			next()
			a.discardDependentsConfirmed = ""
		}
		return
	}
	dropSet := make(map[string]bool, len(deps))
	var draftDeletes []w.EntryChange
	seenDraft := map[string]bool{}
	queueDraftDelete := func(hexID string) {
		if hexID == "" || !a.draftIDs[hexID] || seenDraft[hexID] {
			return
		}
		if id, err := entryID(hexID); err == nil {
			seenDraft[hexID] = true
			draftDeletes = append(draftDeletes, w.EntryChange{ID: id, Delete: true})
		}
	}
	for _, dep := range deps {
		dropSet[dep.ID] = true
		queueDraftDelete(fmt.Sprintf("%x", draftID(dep.ID)))
		queueDraftDelete(a.draftOrigins[dep.ID])
	}
	removeFromMemory := func() {
		kept := a.entries[:0]
		for _, e := range a.entries {
			if !dropSet[e.ID] {
				kept = append(kept, e)
			}
		}
		clear(a.entries[len(kept):])
		a.entries = kept
		for id := range dropSet {
			if a.selected == id {
				a.selected, a.focusDetail = "", false
			}
			delete(a.draftIDs, fmt.Sprintf("%x", draftID(id)))
			delete(a.draftIDs, a.draftOrigins[id])
			delete(a.draftOrigins, id)
		}
		a.recomputeDirty()
	}
	if len(draftDeletes) == 0 || a.worker == nil {
		removeFromMemory()
		if next != nil {
			a.discardDependentsConfirmed = target
			next()
			a.discardDependentsConfirmed = ""
		}
		return
	}
	op, err := randomID()
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, rev := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在丢弃失效的未保存副本…")
	go func() {
		state, err := c.SaveEntries(ctx, draftDeletes, rev, op)
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "丢弃未保存副本失败：" + err.Error()
				return
			}
			a.state = state
			removeFromMemory()
			if next != nil {
				a.discardDependentsConfirmed = target
				next()
				a.discardDependentsConfirmed = ""
			}
		})
	}()
}
