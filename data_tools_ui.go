package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/vaultworker"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func (a *application) closeTools() {
	if a.toolsPage {
		a.status = ""
	}
	a.closeRestoreSource()
	a.restoring = false
	a.toolsPage = false
	a.toolCompleted = false
	a.clearImportPreview()
	a.failureDetails = false
	a.toolAction = ""
	a.textExportID = ""
	a.toolPassword = ""
	a.toolNew = ""
	a.toolConfirm = ""
	a.formGenerator.clear()
	a.toolCode = ""
	a.recoveryConsent = false
}

func (a *application) toolsView(c *ui.Context) {
	if a.toolCompleted {
		a.toolResult(c)
		return
	}
	back := func() {
		if a.toolAction == "restore" && a.toolStep > 0 {
			a.toolStep--
			a.formGenerator.clear()
			return
		}
		if a.toolCode != "" {
			a.status = "请先离线保存恢复码"
			return
		}
		if a.importChecked {
			a.clearImportPreview()
			return
		}
		if a.toolAction != "" {
			a.chooseTool("")
		} else {
			a.closeTools()
		}
	}
	a.taskPanel(c, a.toolsTitle(), back, func() {
		p := a.palette
		if a.toolAction == "" {
			if a.toolSection == "transfer" || a.toolSection == "backup" || a.toolSection == "import" {
				ui.Tabs(c, &a.dataTab, "备份与恢复", "导入资料", "导出资料")
				switch a.dataTab {
				case 0:
					a.svBanner(c, statusInfo, a.backupDescription(), "", nil)
					svFieldGroup(c, p, func() {
						a.actionRow(c, "arrow-down-to-line", "创建完整加密备份", "包含已保存资料、可达历史、附件与设置，不含草稿", func() {
							if a.dirty {
								a.pending = "ui:backup"
							} else {
								a.chooseTool("backup")
							}
						})
						a.actionRow(c, "restore", "从备份恢复到新库", "只读验证备份后创建独立新库，原文件不变", func() {
							a.startRestore()
						})
					})
				case 1:
					svSectionHeader(c, "shield", "主流密码管理器", nil)
					svFieldGroup(c, p, func() {
						for _, k := range []string{"import-kdbx", "import-1pux", "import-bitwarden", "import-protonpass"} {
							key := k
							for _, it := range dataToolActions {
								if it.key == key {
									a.actionRow(c, "arrow-down-to-line", it.label, "隔离沙箱解析，预览后确认写入", func() { a.chooseTool(key) })
								}
							}
						}
					})
					svSectionHeader(c, "file-text", "通用格式", nil)
					svFieldGroup(c, p, func() {
						for _, k := range []string{"import-browser-csv", "import-csv", "import-json"} {
							key := k
							for _, it := range dataToolActions {
								if it.key == key {
									a.actionRow(c, "file-text", it.label, "预览后确认写入，源文件保持不变", func() { a.chooseTool(key) })
								}
							}
						}
					})
				case 2:
					svSectionHeader(c, "lock-keyhole", "加密导出", nil)
					svFieldGroup(c, p, func() {
						a.actionRow(c, "lock-keyhole", "导出 KDBX", "KeePass KDBX 4.1 加密交换文件，含历史与附件", func() { a.chooseTool("export-kdbx") })
					})
					svSectionHeader(c, "alert-triangle", "明文导出（需主密码二次验证与风险确认）", nil)
					svFieldGroup(c, p, func() {
						for _, k := range []string{"export-bitwarden", "export-csv", "export-json"} {
							key := k
							for _, it := range dataToolActions {
								if it.key == key {
									a.actionRow(c, "arrow-up-from-line", it.label, "明文输出，不包含附件原件", func() { a.chooseTool(key) })
								}
							}
						}
					})
				}
				return
			}
			for _, item := range dataToolActions {
				if !a.showTool(item.key) {
					continue
				}
				if item.key == "recovery-off" && !a.state.Health.RecoveryEnabled {
					continue
				}
				icon := "key-round"
				description := ""
				if item.key == "recovery-on" {
					if a.state.Health.RecoveryEnabled {
						description = "已启用"
					} else {
						description = "未启用"
					}
				}
				title := item.label
				if item.key == "recovery-on" {
					title = "启用恢复码"
					if a.state.Health.RecoveryEnabled {
						title = "重新生成恢复码"
					}
				}
				a.actionRow(c, icon, title, description, func() {
					a.chooseTool(item.key)
				})
			}
			return
		}
		if a.toolCode != "" {
			ui.Text(c, a.toolCode).FontSize(18).Bold().Selectable()
			a.svBanner(c, statusWarn, "请离线保存此恢复码。此码仅显示一次，可用于重设主密码。", "", nil)
			if svButton(c, "复制恢复码").Clicked() {
				a.copy(c, a.toolCode)
			}
			svCheckbox(c, &a.recoveryConsent, "我已离线保存")
			return
		}
		if isTextExport(a.toolAction) {
			a.textExportForm(c)
			return
		}
		if isTransfer(a.toolAction) {
			a.transferView(c)
			return
		}
		if a.toolAction == "restore" {
			a.svStepIndicator(c, []string{"验证来源", "预览内容", "设置新库"}, a.toolStep)
			a.restoreForm(c)
			return
		}
		a.formInput(c, "操作当前主密码", "当前主密码", &a.toolPassword, true)
		if a.toolAction == "password" {
			a.formInput(c, "操作新主密码", "新主密码", &a.toolNew, true)
			a.svPasswordStrength(c, a.toolNew, 12)
			if a.toolNew == "" {
				label(c, "建议 12 个字符以上，不强制限制")
			}
			a.formInput(c, "操作确认主密码", "确认主密码", &a.toolConfirm, true)
			a.masterGenerator(c, &a.toolNew)
		}

		if a.toolAction == "backup" {
			fileInput(c, "数据输出路径", "保存位置", &a.toolPath, func() { a.pickToolPath(false) })
		}
		switch a.toolAction {
		case "password", "recovery-off":
		case "recovery-on":
			svCheckbox(c, &a.recoveryConsent, "我会离线保存恢复码")
		case "backup":
			a.svBanner(c, statusInfo, fmt.Sprintf("包含 %d 条已保存资料、设置与附件，不含未保存草稿。", a.state.Counts.Entries), "", nil)
			ui.Text(c, a.backupDescription()).FontSize(12).TextColor(p.muted)
			ui.Text(c, "建议保存到其他磁盘或离线介质。").FontSize(12).TextColor(p.warning)
		}
	}, func() {
		if a.toolAction == "" {
			if svButton(c, "返回资料").Label("返回条目").Clicked() {
				a.closeTools()
			}
			return
		}
		if a.toolCode != "" {
			if svPrimaryButton(c, "完成").Disabled(!a.recoveryConsent).Clicked() {
				a.toolCode = ""
				a.closeTools()
			}
			return
		}
		if isTextExport(a.toolAction) {
			if svPrimaryButton(c, "导出").Disabled(!a.recoveryConsent).Clicked() {
				a.runTextExport()
			}
			return
		}
		if isTransfer(a.toolAction) {
			a.transferActions(c)
			return
		}
		if a.toolAction == "restore" {
			a.restoreActions(c)
			return
		}
		text := map[string]string{"password": "更改主密码", "backup": "创建备份", "restore": "恢复新库", "recovery-on": "生成恢复码", "recovery-off": "关闭恢复码"}[a.toolAction]
		if svPrimaryButton(c, text).Clicked() {
			a.runDataOperation()
		}
	})
}
func (a *application) pickToolPath(open bool) {
	if a.busy || a.dialogOpen {
		return
	}
	generation := a.generation
	action := a.toolAction
	a.dialogOpen = true
	a.status = "请选择文件位置…"
	go func() {
		var path string
		var err error
		if open {
			var paths []string
			options := mygo.OpenDialogOptions{Parent: a.win, Title: "选择导入文件"}
			paths, err = mygo.Dialog.Open(options)
			if len(paths) > 0 {
				path = paths[0]
			}
		} else {
			proposed := a.suggestedOutput(action)
			if isTransfer(action) {
				// Plaintext exchange keeps its existing private, non-recent-directory
				// default. The new documents/last-location policy is for backups.
				var dir string
				dir, err = os.UserCacheDir()
				if err == nil {
					dir = filepath.Join(dir, "bei3mat6", "exports")
					err = os.MkdirAll(dir, 0700)
					proposed = filepath.Join(dir, filepath.Base(proposed))
				}
			}
			if err == nil {
				path, err = mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: a.win, Title: "选择新的输出文件", DefaultPath: proposed})
			}
		}
		a.post(func() {
			if a.generation != generation {
				return
			}
			a.dialogOpen = false
			a.lastActivity = time.Now()
			if err != nil {
				a.status = err.Error()
			} else if path != "" {
				a.toolPath = path
				a.clearImportPreview()
				a.status = "位置已选择"
			} else {
				a.status = "已取消选择"
			}
		})
	}()
}
func (a *application) runDataOperation() {
	if a.toolAction == "restore" {
		a.restoreNew()
		return
	}
	if a.busy || a.dialogOpen || a.draftSaving || (a.dirty && a.toolAction != "backup") {
		a.status = "请先保存全部更改，再执行密钥或备份操作"
		return
	}
	action := a.toolAction
	if (action == "password" || action == "restore") && a.toolNew != a.toolConfirm {
		a.status = "两次新主密码不一致"
		return
	}
	if action == "recovery-on" && !a.recoveryConsent {
		a.status = "请先确认离线保存恢复码"
		return
	}
	path := a.toolPath
	if action == "backup" || action == "restore" {
		if path == "" {
			a.status = "请选择输出位置"
			return
		}
		var err error
		path, err = filepath.Abs(path)
		if err != nil {
			a.status = err.Error()
			return
		}
	}
	old, newPassword := []byte(a.toolPassword), []byte(a.toolNew)
	a.toolPassword = ""
	a.toolNew = ""
	a.toolConfirm = ""
	a.formGenerator.clear()
	client, generation, state, kdf := a.worker, a.generation, a.state, a.kdf
	if client == nil {
		clear(old)
		clear(newPassword)
		a.status = "资料库未解锁"
		return
	}
	operation, err := randomID()
	if err != nil {
		clear(old)
		clear(newPassword)
		a.status = err.Error()
		return
	}
	ctx := a.begin("正在验证、换钥或写入完整备份，请勿修改文件…")
	go func() {
		defer clear(old)
		defer clear(newPassword)
		var err error
		var code string
		switch action {
		case "password":
			state, err = client.Rotate(ctx, old, newPassword, kdf, operation)
		case "backup", "restore":
			err = client.ExportVault(ctx, path, old, newPassword, kdf, action == "restore")
		case "recovery-on", "recovery-off":
			code, state, err = client.SetRecovery(ctx, old, action == "recovery-on", kdf, operation)
		default:
			err = fmt.Errorf("未知数据操作")
		}
		a.post(func() {
			if !a.accept(generation, client) {
				return
			}
			a.endTask()
			if err != nil {
				if action == "backup" && errors.Is(err, os.ErrExist) {
					a.status = "操作未确认完成：目标已存在，请选择新的备份位置"
					return
				}
				if errors.Is(err, s.ErrSummaryDamaged) {
					a.status = "无法继续：有条目摘要损坏，未执行此操作。请返回工作台，打开该条目并重建摘要。"
					return
				}
				if action == "restore" {
					a.toolStep = 0
				}
				a.status = "操作未确认完成：" + err.Error() + "；失败输出可能不完整，请勿当作备份使用"
				return
			}
			a.state = state
			a.toolCode = code
			if code != "" {
				a.recoveryConsent = false
			}
			a.status = "操作已完成"
			a.toolCompleted = code == ""
			a.completedAction = action
			a.completedPath = path
			if code == "" {
				a.toolAction = ""
			}
			if action == "backup" || action == "restore" {
				a.status = "完整文件已验证写入：" + path
				if action == "backup" {
					a.recordBackup(path)
				}
			}
		})
	}()
}
func openWithRecovery(ctx context.Context, exe, path, code string, password []byte, kdf uint16, allowRepair bool) (client *w.Client, state w.State, entries []*entry, err error) {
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
	if _, err = client.Open(ctx, path, true); err != nil {
		return
	}
	operation, e := randomID()
	if e != nil {
		err = e
		return
	}
	state, err = client.RecoverWithRepair(ctx, code, password, kdf, operation, allowRepair)
	if err != nil {
		return
	}
	entries, err = loadSummaryPage(ctx, client, state.Revision, f.ID{})
	return
}
