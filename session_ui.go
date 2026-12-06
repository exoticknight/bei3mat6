package main

import (
	"bei3mat6.mygo/internal/vaultformat"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"bei3mat6.mygo/internal/vaultstore"
	"bei3mat6.mygo/internal/vaultworker"
	wire "bei3mat6.mygo/internal/workerwire"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func (a *application) save() { a.saveThen("") }
func (a *application) saveThen(after string) {
	if a.blockWritesDuringSummaryScan() {
		return
	}
	if a.draftSaving {
		a.saveQueued = true
		a.afterDraftSave = after
		return
	}
	if a.busy || a.dialogOpen || !a.ready {
		return
	}
	target := a.selected
	// Development seed has its own explicit batch action.
	all := a.synthetic && len(a.known) == 0 && !a.editing
	if target == "" && !all {
		return
	}
	if all {
		target = ""
	}
	if target != "" {
		if cur := a.current(); cur != nil && cur.ID == target && strings.TrimSpace(cur.tagDraft) != "" && len(cur.Tags) < 64 {
			a.addTagFromDraft(cur, true)
		}
	}
	if target != "" && a.confirmDiscardDependents(target, func() { a.saveThen(after) }) {
		return
	}
	changes, err := a.snapshotScope(target)
	if err != nil {
		a.status = "尚未保存：" + err.Error()
		return
	}
	if len(changes) == 0 {
		a.editing = false
		a.newEditing = false
		a.editOriginal = nil
		a.clearQRState()
		a.recomputeDirty()
		a.continueAfterSave(after)
		return
	}
	a.commitEntryChanges(changes, target, all, after)
}

func (a *application) commitEntryChanges(changes []vaultworker.EntryChange, target string, all bool, after string) {
	a.commitEntryChangesWithAttachments(changes, nil, target, all, after)
}

func (a *application) commitEntryChangesWithAttachments(changes []vaultworker.EntryChange, blobs []wire.TransferBlob, target string, all bool, after string) {
	operation, err := randomID()
	if err != nil {
		a.status = err.Error()
		clearChanges(changes)
		clearTransferBlobs(blobs)
		return
	}
	client, revision, generation := a.worker, a.state.Revision, a.generation
	selected := a.selected
	ctx := a.begin("正在保存当前资料…")
	a.savingInline = true
	go func() {
		defer clearChanges(changes)
		defer clearTransferBlobs(blobs)
		save := client.SaveEntriesWithAttachments
		if after == "ui:import-done" {
			save = client.SaveImportedEntries
		}
		state, err := save(ctx, changes, blobs, revision, operation)
		var deltas []vaultworker.EntryDelta
		var refreshErr error
		var currentView *entry
		if err == nil {
			deltas, refreshErr = client.EntryDeltas(ctx, state.Revision)
			if refreshErr == nil && !all {
				currentView, refreshErr = changedView(ctx, client, state.Revision, selected, deltas)
			}
		}
		a.post(func() {
			if !a.accept(generation, client) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = "保存失败，编辑仍保留：" + err.Error()
				return
			}
			a.state = state
			if refreshErr != nil {
				a.finish("lock")
				a.status = "保存已提交，请重新解锁读取资料目录"
				return
			}
			a.mergeCommitted(deltas, currentView, target, all)
			a.notify(statusSuccess, "已保存 · "+time.Now().Format("15:04:05"))
			if after == "ui:import-done" {
				a.selected, a.focusDetail, a.filter = "", false, "全部条目"
			}
			a.continueAfterSave(after)
		})
	}()
}
func (a *application) selectUnsaved() {
	if e := a.current(); e != nil && e.changed {
		return
	}
	for _, e := range a.entries {
		if e.changed {
			a.selected = e.ID
			return
		}
	}
	for id := range a.deleted {
		a.selected = id
		return
	}
}
func (a *application) continueAfterSave(after string) {
	if after == "" {
		return
	}
	if a.dirty && !strings.HasPrefix(after, "ui:") {
		a.selectUnsaved()
		a.pending = after
		return
	}
	a.finish(after)
}
func (a *application) request(action string) {
	if a.busy || a.dialogOpen {
		return
	}
	if a.dirty {
		a.selectUnsaved()
		a.pending = action
		return
	}
	a.finish(action)
}
func (a *application) clearSession() {
	captureWindowHidden := a.capture.hidden
	a.clearScreenCapture()
	a.capture.hidden = false
	if a.cancelSummaryScan != nil {
		// Session teardown below also terminates the worker and invalidates callbacks.
		a.cancelSummaryScan()
		a.cancelSummaryScan = nil
	}
	a.summariesLoading, a.summariesIncomplete = false, false
	a.closeRestoreSource()
	a.restoring = false
	a.editOriginal = nil
	a.editing = false
	a.newEditing = false
	a.recent = nil
	a.moreMenu = false
	a.vaultMenu = false
	a.focusDetail = false
	a.generation++
	if a.clipboardTimer != nil {
		a.clipboardTimer.Stop()
		a.clipboardTimer = nil
	}
	a.clipboardSequence++
	a.linkQuery = ""
	a.editLinks = false
	a.toolAction = ""
	a.autoSeconds = ""
	a.clipSeconds = ""
	a.lastActivity = time.Time{}
	a.lastEdit = time.Time{}
	a.draftEdit, a.draftAttemptedEdit = 0, 0
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	if a.worker != nil {
		a.worker.Close()
		a.worker = nil
	}
	if a.win != nil {
		_, busy, pendingHex := a.clip.RevokeSession(a.generation)
		if busy {
			a.pendingClipboardToken = pendingHex
		} else {
			a.pendingClipboardToken = ""
		}
	} else if a.lastCopied != "" && mygo.Clipboard.ReadText() == a.lastCopied {
		mygo.Clipboard.Clear()
	}
	a.lastCopied = ""
	a.masterPassword = ""
	a.confirmation = ""
	a.entries = nil
	a.selected = ""
	a.query = ""
	a.hideSecrets()
	a.confirmDelete = false
	a.choosingKind = false
	a.dirty = false
	a.busy = false
	a.savingInline = false
	a.dialogOpen = false
	a.ready = false
	a.pending = ""
	a.deleted = map[string]bool{}
	a.known = map[string]bool{}
	a.state = vaultworker.State{}
	a.settings = defaultSettings()
	a.settingsDirty = false
	a.settingsPage = false
	a.toolsPage = false
	a.toolPassword = ""
	a.toolNew = ""
	a.toolConfirm = ""
	a.toolCode = ""
	a.toolPath = ""
	a.recoveryConsent = false
	a.draftIDs = nil
	a.draftOrigins = nil
	a.baseUpdated = nil
	a.recoveredDrafts = nil
	a.draftPrompt = false
	a.draftSaving = false
	a.saveQueued = false
	a.lockAfterDraft = false
	a.afterDraftAction = nil
	a.sealingDraftCopies = false
	a.confirmDiscardTarget = ""
	a.discardDependentsConfirmed = ""
	a.confirmDiscardNext = nil
	a.confirmStaleDrafts = false
	a.staleDraftFork = false
	a.recoveryMode = false
	a.clearImportPreview()
	a.clearAttachmentState()
	a.clearAuditState()
	a.clearQRState()
	a.toolCompleted = false
	a.completedAction = ""
	a.completedPath = ""
	a.failureDetails = false
	a.transferDetails = false
	a.textExportID = ""
	a.formShown = nil
	a.confirmRestoreHistory = false
	a.confirmRestoreHistoryIdx = 0
	a.entryAdvanced = false
	a.clearGeneratorHistory()
	if captureWindowHidden && a.win != nil && a.onSessionLocked == nil {
		a.win.Show()
	}
}
func (a *application) handleSystemLockEvent(reason string) {
	hadGenerator := a.generatorWindow != nil || a.formGenerator.open
	a.closeGeneratorWindow()
	a.formGenerator.clear()
	a.clearScreenCapture()
	if !a.ready {
		a.masterPassword, a.confirmation, a.toolCode = "", "", ""
		if a.busy || a.restoring {
			a.finish("lock")
			a.status = "系统已锁定或休眠，已中止正在进行的解锁或恢复操作"
		} else if hadGenerator || a.generatedClipboardUsed {
			a.finish("lock")
		}
		return
	}
	a.hideSecrets()
	if a.busy {
		if !a.lockAfterDraft {
			a.finish("lock")
			a.status = "系统已锁定或休眠，已撤销会话；被中断的操作请重开后核对"
		}
		return
	}
	if a.draftSaving {
		a.lockAfterDraft = true
		a.busy = true
		return
	}
	if a.dirty {
		a.saveDraft(true)
		return
	}
	a.finish("lock")
	a.status = "系统已锁定或休眠，密码库已自动锁定"
}
func (a *application) finish(action string) {
	if strings.HasPrefix(action, "ui:") {
		a.pending = ""
		a.performNavigation(strings.TrimPrefix(action, "ui:"))
		return
	}
	if strings.HasPrefix(action, "switch:") {
		target := strings.TrimPrefix(action, "switch:")
		a.pending = ""
		a.clearSession()
		a.creating = false
		a.recoveryMode = false
		a.path = target
		a.status = "已锁定原资料库，请输入目标资料库主密码"
		if a.onSessionLocked != nil {
			a.onSessionLocked()
		}
		return
	}
	a.pending = ""
	a.clearSession()
	if action == "close" {
		a.allowClose = true
		a.win.Close()
		return
	}
	if action == "quit" {
		a.allowClose = true
		mygo.App.Quit()
		return
	}
	a.creating = false
	a.status = "密码库已锁定，请重新输入主密码"
	if a.onSessionLocked != nil {
		a.onSessionLocked()
	}
}
func (a *application) pendingView(c *ui.Context) {
	a.workspaceView(c)
	if a.pending == "ui:backup" {
		a.renderModal(c, "创建备份前有未保存更改", func() {
			ui.Text(c, "当前有未保存的编辑。你可以先保存再备份，或仅备份已保存的资料（当前编辑与草稿会保留）。").FontSize(13).TextColor(a.palette.muted)
		}, func() {
			if ui.Button(c, "继续编辑").Label("返回编辑").Clicked() {
				a.pending = ""
			}
			if ui.Button(c, "仅备份已保存资料").Clicked() {
				a.pending = ""
				a.toolsPage = true
				a.settingsPage = false
				a.audit.open = false
				a.toolSection = "backup"
				a.chooseTool("backup")
			}
			if ui.PrimaryButton(c, "保存后备份").Clicked() {
				a.pending = ""
				a.saveThen("ui:backup")
			}
		})
		return
	}

	a.renderModal(c, "保存更改？", func() {
		if e := a.current(); e != nil {
			ui.Text(c, "当前资料："+e.Title).FontSize(14).Bold()
		}
		count := len(a.deleted)
		for _, e := range a.entries {
			if e.changed {
				count++
			}
		}
		if count > 1 {
			ui.Text(c, fmt.Sprintf("还有 %d 条未保存资料；保存将只提交当前资料，随后继续确认。", count)).FontSize(13).TextColor(a.palette.muted)
		} else {
			ui.Text(c, "离开前是否保存当前修改？").FontSize(13).TextColor(a.palette.muted)
		}
	}, func() {
		if ui.Button(c, "继续编辑").Label("返回编辑").Clicked() {
			a.pending = ""
		}
		if ui.Button(c, "放弃更改").Label("放弃更改并继续").TextColor(a.palette.danger).Clicked() {
			if strings.HasPrefix(a.pending, "ui:") {
				action := a.pending
				a.cancelEditing()
				if !a.editing {
					a.finish(action)
				}
			} else {
				a.discardChanges(a.pending)
			}
		}
		if ui.PrimaryButton(c, "保存并继续").Clicked() {
			action := a.pending
			a.pending = ""
			a.saveThen(action)
		}
	})
}
func (a *application) pickPath() {
	defaultPath := ""
	if a.creating {
		defaultPath = "我的密码库.b3vault"
	}
	a.pickPathWithOptions(defaultPath, "")
}

func (a *application) pickPathWithOptions(defaultPath, buttonLabel string) {
	if a.busy || a.dialogOpen {
		return
	}
	creating := a.creating
	generation := a.generation
	a.dialogOpen = true
	a.status = "请选择密码库位置…"
	go func() {
		var path string
		var err error
		filters := []mygo.FileFilter{{Name: "bei3mat6 加密库", Extensions: []string{"b3vault"}}}
		if creating {
			if runtime.GOOS == "darwin" {
				// AppKit adds the filter's extension. With a dynamic type
				// it can append it even when the prefilled name has it.
				defaultPath = strings.TrimSuffix(defaultPath, ".b3vault")
			}
			path, err = mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: a.win, Title: "新建加密库（请选择新文件名）", DefaultPath: defaultPath, ButtonLabel: buttonLabel, Filters: filters})
		} else {
			var paths []string
			paths, err = mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: a.win, Title: "打开加密库", DefaultPath: defaultPath, ButtonLabel: buttonLabel, Filters: filters})
			if len(paths) > 0 {
				path = paths[0]
			}
		}
		a.post(func() { a.completeVaultPath(generation, path, err) })
	}()
}

func (a *application) completeVaultPath(generation uint64, path string, err error) {
	if generation != a.generation {
		return
	}
	a.dialogOpen = false
	a.lastActivity = time.Now()
	if err != nil {
		a.status = "选择文件失败：" + err.Error()
		return
	}
	if path == "" {
		a.focusVaultPicker = true
		a.status = "已取消选择"
		return
	}
	a.path, a.status = path, ""
}

func (a *application) unlock() {
	if a.busy || a.dialogOpen {
		return
	}
	path := strings.TrimSpace(a.path)
	if path == "" {
		a.status = "请先选择文件位置"
		return
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		a.status = err.Error()
		return
	}
	path = abs
	password := []byte(a.masterPassword)
	if len(password) == 0 {
		a.status = "请输入主密码"
		return
	}
	if (a.creating || a.recoveryMode) && a.masterPassword != a.confirmation {
		clear(password)
		a.status = "两次主密码不一致"
		return
	}
	creating, kdf, synthetic := a.creating, a.kdf, a.synthetic
	recovery, code := a.recoveryMode, a.toolCode
	allowRepair := a.recoveryConsent
	a.toolCode = ""
	a.masterPassword = ""
	a.confirmation = ""
	a.formShown = nil
	a.formGenerator.clear()
	a.generation++
	generation := a.generation
	ctx := a.begin("正在启动隔离进程并验证密码…")
	exe := a.workerPath
	go func() {
		defer clear(password)
		var client *vaultworker.Client
		var state vaultworker.State
		var entries []*entry
		var err error
		if recovery {
			client, state, entries, err = openWithRecovery(ctx, exe, path, code, password, kdf, allowRepair)
		} else {
			client, state, entries, err = openVaultPage(ctx, exe, path, password, creating, kdf, true)
		}
		var auxiliary auxiliaryData
		if err == nil {
			auxiliary, err = loadAuxiliary(ctx, client, state)
		}
		if err == nil && creating && synthetic {
			entries, err = syntheticEntries()
			if err == nil {
				for _, e := range entries {
					e.changed = true
				}
			}
		}
		a.post(func() {
			if generation != a.generation {
				if client != nil {
					client.Close()
				}
				return
			}
			a.endTask()
			if err != nil {
				if client != nil {
					client.Close()
				}
				switch {
				case errors.Is(err, vaultstore.ErrUnsupported):
					a.status = "无法打开：此程序仅支持 Vault v1 资料库，当前文件格式不受支持（原文件未修改）"
				case errors.Is(err, vaultformat.ErrAuth):
					a.status = "无法打开：请核对主密码或恢复码和所选资料库"
				case errors.Is(err, vaultstore.ErrLocked):
					a.status = "无法打开：该资料库已被另一个实例打开，已阻止并发写入"
				default:
					a.status = "无法打开：" + err.Error()
				}
				return
			}
			a.worker, a.state, a.entries, a.path, a.ready = client, state, entries, path, true
			a.recordRecentVault(path)
			a.installAuxiliary(auxiliary)
			a.kdf = state.KDFProfile
			a.deleted = map[string]bool{}
			a.known = map[string]bool{}
			for _, e := range entries {
				if !e.changed {
					a.known[e.ID] = true
					a.baseUpdated[e.ID] = e.Updated
				}
			}
			a.filter, a.query, a.selected = "全部条目", "", ""
			a.hideSecrets()
			a.dirty = creating && synthetic
			a.focusDetail = false
			saveKeys := "Ctrl+S"
			if ui.Cmd == ui.Super {
				saveKeys = "⌘S"
			}
			a.status = fmt.Sprintf("资料库已解锁 · %d 条资料 · %s 保存当前资料", len(entries), saveKeys)
			if !creating && len(entries) > 0 && uint64(len(entries)) < state.Counts.Entries {
				last, _ := entryID(entries[len(entries)-1].ID)
				a.continueSummaryScan(last)
			}
			go func() {
				<-client.Done()
				a.post(func() {
					if a.sameSession(generation, client) {
						a.finish("lock")
						a.status = "密钥 worker 已退出，已撤销页面明文。请重新打开并核对最近提交。"
					}
				})
			}()
		})
	}()
}
func (a *application) welcomeView(c *ui.Context) {
	if !a.creating && a.path == "" && !a.recoveryMode {
		a.taskScreen(c, "资料库", func() {
			openButton := a.actionRow(c, "lock-keyhole", "打开已有库", "", func() { a.creating = false; a.status = ""; a.pickPath() })
			if a.focusVaultPicker {
				openButton.Focus()
				a.focusVaultPicker = false
			}
			a.actionRow(c, "grid", "创建新库", "", func() { a.creating = true; a.masterPassword = ""; a.confirmation = ""; a.status = "" })
			a.actionRow(c, "restore", "从备份恢复", "创建独立新库", a.startRestore)
			if len(a.local.RecentVaults) > 0 {
				divider(c)
				label(c, "最近使用的资料库")
				for _, p := range a.local.RecentVaults {
					path := p
					name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
					ui.Row(c.Key("recent-" + path)).Gap(8).AlignItems(ui.Center).Children(func() {
						b := ui.ButtonBase(c.Key("open-recent-"+path)).Padding(10, 8).Radius(6).Grow(1).MinWidth(0).Label("打开最近库 " + name)
						if b.Hovered() {
							b.Background(a.palette.hover)
						}
						b.Children(func() {
							ui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
								ui.Text(c, name).Bold().SingleLine()
								ui.Text(c, path).FontSize(11).TextColor(muted).SingleLine()
							})
						})
						if b.Clicked() {
							a.creating = false
							a.recoveryMode = false
							a.path = path
							a.status = ""
						}
						if iconButton(c, "close", "移除最近记录 "+name).Clicked() {
							a.removeRecentVault(path)
						}
					})
				}
			}
		}, nil)
		return
	}
	title, primary := "解锁资料库", "解锁"
	if a.creating {
		title, primary = "创建资料库", "创建"
	}
	if a.recoveryMode {
		title, primary = "使用恢复码", "重设主密码"
	}
	submitted := false
	a.taskScreen(c, title, func() {
		picker := fileInput(c, "加密库路径", "文件位置", &a.path, a.pickPath)
		if a.recoveryMode {
			a.formInput(c, "输入恢复码", "恢复码", &a.toolCode, true)
		}
		passwordLabel := "主密码"
		if a.recoveryMode {
			passwordLabel = "新主密码"
		}
		input := a.formInput(c, "输入主密码", passwordLabel, &a.masterPassword, true)
		if a.path != "" && !a.creating && !a.recoveryMode {
			input.AutoFocus()
		}
		if a.focusVaultPicker {
			picker.Focus()
			a.focusVaultPicker = false
		}
		submitted = input.Submitted()
		if a.creating || a.recoveryMode {
			a.svPasswordStrength(c, a.masterPassword, 12)
			if a.masterPassword == "" {
				label(c, "建议 12 个字符以上，不强制限制")
			}
			if a.formInput(c, "确认主密码", "再次输入", &a.confirmation, true).Submitted() {
				submitted = true
			}
			a.masterGenerator(c, &a.masterPassword)
		}
		if !a.creating {
			ui.Row(c).Gap(8).Wrap().Children(func() {
				recLabel := "忘记主密码？使用恢复码"
				if a.recoveryMode {
					recLabel = "返回主密码解锁"
				}
				if ui.Button(c, recLabel).FontSize(12).Clicked() {
					a.recoveryMode = !a.recoveryMode
					a.toolCode = ""
					a.masterPassword = ""
					a.confirmation = ""
					a.formShown = nil
					a.formGenerator.clear()
					a.status = ""
				}
				if !a.recoveryMode && ui.Button(c, "从备份恢复").FontSize(12).Clicked() {
					a.startRestore()
				}
			})
		}
		if a.recoveryMode {
			if ui.Button(c, "文件恢复选项").FontSize(12).Clicked() {
				a.recoveryAdvanced = !a.recoveryAdvanced
			}
			if a.recoveryAdvanced {
				ui.Checkbox(c, &a.recoveryConsent, "验证后修复损坏文件")
				if a.recoveryConsent {
					ui.Text(c, "最近保存可能丢失。").TextColor(c.Theme().Warning)
				}
			}
		}
	}, func() {
		backLabel := "返回"
		if !a.creating && !a.recoveryMode {
			backLabel = "切换或新建库"
		}
		if ui.Button(c, backLabel).Label("返回").Clicked() {
			a.creating = false
			a.recoveryMode = false
			a.path = ""
			a.masterPassword = ""
			a.confirmation = ""
			a.formShown = nil
			a.formGenerator.clear()
			a.toolCode = ""
			a.status = ""
		}
		accessible := "解锁密码库"
		if a.creating {
			accessible = "创建加密库"
		}
		if a.recoveryMode {
			accessible = "验证恢复码并设置新密码"
		}
		if ui.PrimaryButton(c, primary).Label(accessible).Padding(10, 24).Clicked() || submitted {
			a.failureDetails = false
			a.unlock()
		}
	})
}
