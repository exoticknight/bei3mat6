package main

import (
	"bei3mat6.mygo/internal/vaultformat"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	w "bei3mat6.mygo/internal/vaultworker"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func (a *application) closeRestoreSource() {
	a.restoreSerial++
	if a.restoreClient != nil {
		a.restoreClient.Close()
		a.restoreClient = nil
	}
	a.restoreState = w.State{}
}
func (a *application) startRestore() {
	a.chooseTool("restore")
	a.restoring = true
	a.restoreSource = ""
	if a.ready {
		a.toolsPage, a.settingsPage = true, false
	}
}
func (a *application) cancelRestore() {
	a.closeRestoreSource()
	a.restoring = false
	a.toolPassword, a.toolNew, a.toolConfirm, a.restoreSource = "", "", "", ""
	a.formGenerator.clear()
	a.toolAction, a.toolPath, a.status = "", "", ""
	a.toolCompleted = false
}
func (a *application) restoreWelcome(c *ui.Context) {
	p := a.palette
	if a.toolCompleted {
		a.taskScreen(c, "新库已恢复", func() {
			a.svBanner(c, statusSuccess, "新资料库已验证写入，原备份文件保持不变。", "", nil)
			svFieldGroup(c, p, func() {
				ui.Row(c).Padding(10, 0).Gap(10).AlignItems(ui.Center).Children(func() {
					ui.Text(c, a.completedPath).FontSize(13).Selectable().Grow(1).MinWidth(0)
					if a.completedPath != "" {
						a.svCopyButton(c, "restore-path", "复制新库路径", func() {
							a.copy(c, a.completedPath)
							a.notify(statusSuccess, "已复制新库路径")
						})
					}
				})
			})
			ui.Text(c, "新库将使用你刚设置的新主密码解锁。").FontSize(12).TextColor(p.muted)
		}, func() {
			if svButton(c, "返回").Clicked() {
				a.cancelRestore()
			}
			if svPrimaryButton(c, "打开新库").Clicked() {
				path := a.completedPath
				a.cancelRestore()
				a.path, a.creating, a.recoveryMode = path, false, false
			}
		})
		return
	}
	a.taskScreen(c, a.toolsTitle(), func() {
		a.svStepIndicator(c, []string{"验证来源", "预览内容", "设置新库"}, a.toolStep)
		a.restoreForm(c)
	}, func() {
		if svButton(c, "取消恢复").Clicked() {
			a.cancelRestore()
		}
		if a.toolStep > 0 && svButton(c, "上一步").Clicked() {
			a.toolStep--
			a.formGenerator.clear()
			if a.toolStep == 0 {
				a.closeRestoreSource()
				a.toolPassword = ""
			}
		}
		a.restoreActions(c)
	})
}

func (a *application) restoreForm(c *ui.Context) {
	p := a.palette
	switch a.toolStep {
	case 0:
		before := a.restoreSource
		fileInput(c, "备份文件路径", "备份文件", &a.restoreSource, a.pickRestoreSource)
		if before != a.restoreSource {
			a.closeRestoreSource()
		}
		a.formInput(c, "输入备份主密码", "备份主密码", &a.toolPassword, true)
		ui.Text(c, "只读验证备份文件完整性后，再恢复到全新的资料库位置。").FontSize(12).TextColor(p.muted)
	case 1:
		svFormSection(c, p, "shield-check", "备份验证通过", nil, func() {
			ui.Text(c, filepath.Base(a.restoreSource)).FontSize(16).Bold()
			ui.Row(c).Gap(8).Wrap().Children(func() {
				svBadge(c, fmt.Sprintf("%d 条资料", a.restoreState.Counts.Entries), p.accent, p.accentSoft, p.infoBorder)
				svBadge(c, fmt.Sprintf("%d 个附件", a.restoreState.Counts.Blobs), p.muted, p.surface, p.line)
				svBadge(c, "含设置 · 不含草稿", p.muted, p.surface, p.line)
			})
			ui.Text(c, "原备份文件保持只读不变，下一步将为恢复出的新库设置独立主密码。").FontSize(12).TextColor(p.muted)
		})
	case 2:
		a.formInput(c, "操作新主密码", "新主密码", &a.toolNew, true)
		a.svPasswordStrength(c, a.toolNew, 12)
		if a.toolNew == "" {
			label(c, "建议 12 个字符以上，不强制限制")
		}
		a.formInput(c, "操作确认主密码", "再次输入", &a.toolConfirm, true)
		a.masterGenerator(c, &a.toolNew)
		fileInput(c, "数据输出路径", "保存位置", &a.toolPath, func() { a.pickToolPath(false) })
		ui.Text(c, "新库使用独立根密钥，恢复码默认关闭，原备份不受影响。").FontSize(12).TextColor(p.muted)
	}
}
func (a *application) restoreActions(c *ui.Context) {
	switch a.toolStep {
	case 0:
		if svPrimaryButton(c, "预览备份").Clicked() {
			a.previewRestore()
		}
	case 1:
		if svPrimaryButton(c, "设置新库").Clicked() {
			a.toolStep = 2
		}
	case 2:
		if svPrimaryButton(c, "恢复新库").Clicked() {
			a.restoreNew()
		}
	}
}
func (a *application) pickRestoreSource() {
	if a.busy || a.dialogOpen {
		return
	}
	g := a.generation
	a.dialogOpen = true
	a.status = "请在对话框中选择备份文件"
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: a.win, Title: "选择备份文件（只读）", Filters: []mygo.FileFilter{{Name: "bei3mat6 加密备份", Extensions: []string{"b3vault"}}}})
		a.post(func() {
			if g != a.generation {
				return
			}
			a.dialogOpen, a.lastActivity = false, time.Now()
			if err != nil {
				a.status = "选择备份失败：" + err.Error()
				return
			}
			if len(paths) > 0 {
				a.closeRestoreSource()
				a.restoreSource, a.toolPassword = paths[0], ""
			}
			a.status = ""
		})
	}()
}
func (a *application) previewRestore() {
	if a.busy || a.dialogOpen || a.draftSaving {
		return
	}
	if a.restoreSource == "" || a.toolPassword == "" {
		a.status = "请选择备份文件并输入备份主密码"
		return
	}
	path, err := filepath.Abs(a.restoreSource)
	if err != nil {
		a.status = err.Error()
		return
	}
	a.closeRestoreSource()
	password := []byte(a.toolPassword)
	g, serial, exe := a.generation, a.restoreSerial, a.workerPath
	ctx := a.begin("正在只读验证备份…")
	go func() {
		defer clear(password)
		c, err := startWorker(ctx, exe)
		var state w.State
		if err == nil {
			_, err = c.Open(ctx, path, false)
		}
		if err == nil {
			state, err = c.Unlock(ctx, password)
		}
		if err == nil && state.Health.NeedsRecovery {
			err = fmt.Errorf("备份需要修复，请先保留副本再处理")
		}
		if err == nil {
			err = c.Verify(ctx)
		}
		if err != nil && c != nil {
			c.Close()
			c = nil
		}
		a.post(func() {
			if g != a.generation || serial != a.restoreSerial {
				if c != nil {
					c.Close()
				}
				return
			}
			a.endTask()
			if err != nil {
				if errors.Is(err, vaultformat.ErrAuth) {
					a.status = "无法验证备份：请核对备份主密码和所选文件"
				} else {
					a.status = "无法验证备份：" + err.Error()
				}
				a.toolPassword = ""
				return
			}
			a.restoreClient, a.restoreState, a.restoreSource = c, state, path
			a.toolStep, a.status = 1, ""
		})
	}()
}
func (a *application) restoreNew() {
	if a.busy || a.dialogOpen || a.restoreClient == nil || a.toolStep != 2 {
		return
	}
	if a.toolNew != a.toolConfirm {
		a.status = "两次新主密码不一致"
		return
	}
	if a.toolPath == "" {
		a.status = "请选择新库保存位置"
		return
	}
	path, err := filepath.Abs(a.toolPath)
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, serial, kdf := a.restoreClient, a.generation, a.restoreSerial, a.restoreState.KDFProfile
	old, next := []byte(a.toolPassword), []byte(a.toolNew)
	a.toolNew, a.toolConfirm = "", ""
	a.formGenerator.clear()
	ctx := a.begin("正在恢复并验证独立新库…")
	go func() {
		defer clear(old)
		defer clear(next)
		err := c.ExportVault(ctx, path, old, next, kdf, true)
		a.post(func() {
			if g != a.generation || serial != a.restoreSerial || a.restoreClient != c {
				return
			}
			a.endTask()
			if err != nil {
				a.closeRestoreSource()
				a.toolStep, a.toolPassword = 0, ""
				a.status = "恢复未完成：" + err.Error() + "；输出若存在可能不完整，请选择新位置重试"
				return
			}
			a.closeRestoreSource()
			a.toolPassword = ""
			a.toolCompleted, a.completedAction, a.completedPath = true, "restore", path
			a.status = "新库已恢复，原备份保留"
		})
	}()
}
