package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// Shared non-workspace page grammar: one title, one scrolling content column,
// and a stable action area. Backend terminology belongs in explicit details.
func (a *application) taskScreen(c *ui.Context, title string, body, actions func()) {
	p := a.palette
	width, _ := c.Size()
	cardW := min(float32(480), max(float32(280), width-40))
	ui.Column(c).Fill().AlignItems(ui.Stretch).Background(p.canvas).Children(func() {
		ui.Row(c).Height(52).Padding(8, 24).Gap(10).AlignItems(ui.Center).Background(p.nav).Border(1, p.line).BorderWidth(0, 0, 1, 0).Children(func() {
			ui.Box(c).TextColor(p.accent).Children(func() { nativeIcon(c, "shield-check", 18) })
			ui.Text(c, "bei3mat6").FontSize(17).Bold()
			ui.Box(c).Grow(1)
			if a.synthetic {
				svBadge(c, "合成测试", p.warning, p.warningBG, p.warningBorder)
			}
			a.appearanceButton(c)
		})
		ui.Scroll(c).Grow(1).MinHeight(0).Children(func() {
			ui.Column(c).Padding(36, 20, 40).AlignItems(ui.Center).Children(func() {
				ui.Column(c).Width(cardW).Radius(12).Background(p.surface).Border(1, p.line).AlignItems(ui.Stretch).Children(func() {
					ui.Column(c).Padding(24, 26, 16).Gap(4).Children(func() {
						ui.Text(c, title).FontSize(22).Bold()
					})
					divider(c)
					ui.Column(c).Padding(20, 26).Gap(16).AlignItems(ui.Stretch).Children(func() {
						body()
						a.taskFeedback(c)
					})
					if actions != nil {
						divider(c)
						ui.Column(c).Padding(16, 26).Gap(10).AlignItems(ui.Stretch).Children(func() {
							if risk := a.taskRisk(); risk != "" {
								ui.Text(c, risk).FontSize(12).TextColor(p.warning)
							}
							ui.Row(c).Gap(10).AlignItems(ui.Center).Justify(ui.End).Children(actions)
						})
					}
				})
			})
		})
	})
}
func (a *application) taskPanel(c *ui.Context, title string, back func(), body, actions func()) {
	p := a.palette
	ui.Column(c).Grow(1).MinWidth(0).MinHeight(0).AlignItems(ui.Stretch).Background(p.surface).Children(func() {
		ui.Column(c).Padding(20, 32, 12).AlignItems(ui.Stretch).Border(1, p.line).BorderWidth(0, 0, 1, 0).Children(func() {
			ui.Row(c).MaxWidth(680).Gap(10).AlignItems(ui.Center).Children(func() {
				if back != nil && iconButton(c, "back", "返回").Clicked() {
					back()
				}
				ui.Text(c, title).FontSize(22).Bold()
			})
		})
		ui.Scroll(c).Grow(1).MinHeight(0).Children(func() {
			ui.Column(c).Padding(20, 32, 28).AlignItems(ui.Stretch).Children(func() {
				ui.Column(c).MaxWidth(680).Gap(16).AlignItems(ui.Stretch).Children(func() { body(); a.taskFeedback(c) })
			})
		})
		if actions != nil {
			ui.Column(c).MinHeight(68).Padding(14, 32).AlignItems(ui.Stretch).Border(1, p.line).BorderWidth(1, 0, 0, 0).Background(p.nav).Children(func() {
				ui.Column(c).MaxWidth(680).Gap(10).AlignItems(ui.Stretch).Children(func() {
					if risk := a.taskRisk(); risk != "" {
						ui.Text(c, risk).FontSize(12).TextColor(p.warning)
					}
					ui.Row(c).Gap(10).AlignItems(ui.Center).Justify(ui.End).Children(actions)
				})
			})
		}
	})
}
func (a *application) formInput(c *ui.Context, name, labelText string, value *string, secret bool) ui.Element {
	var e ui.Element
	shown := secret && a.formShown[name]
	ui.Column(c.Key(name)).Gap(7).AlignItems(ui.Stretch).Children(func() {
		label(c, labelText)
		if secret {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				e = ui.TextInput(c.Key("input"), value).Label(name).Height(40).Padding(10, 12).Grow(1).MinWidth(0)
				if !shown {
					e.Password()
				}
				icon, tip := "eye", "显示"+labelText
				if shown {
					icon, tip = "eye-off", "隐藏"+labelText
				}
				if iconButton(c, icon, tip).Height(40).Width(40).Clicked() {
					if a.formShown == nil {
						a.formShown = map[string]bool{}
					}
					a.formShown[name] = !a.formShown[name]
				}
			})
		} else {
			e = ui.TextInput(c.Key("input"), value).Label(name).Height(40).Padding(10, 12)
		}
	})
	return e
}
func fileInput(c *ui.Context, name, labelText string, value *string, pick func()) ui.Element {
	var button ui.Element
	ui.Column(c.Key(name)).Gap(7).AlignItems(ui.Stretch).Children(func() {
		label(c, labelText)
		ui.Row(c).Gap(8).Children(func() {
			ui.TextInput(c, value).Label(name).Placeholder("选择文件").Height(40).Padding(10, 12).Grow(1).MinWidth(0)
			button = ui.Button(c, "选择").Label("选择" + labelText).Height(40)
			if button.Clicked() {
				pick()
			}
		})
	})
	return button
}
func (a *application) taskFeedback(c *ui.Context) {
	if !a.hasFailure() && !strings.Contains(a.status, "不一致") && !strings.Contains(a.status, "未确认") {
		return
	}
	message := a.status
	if strings.Contains(message, "sandbox") || strings.Contains(message, "isolated helper") {
		message = "安全组件启动失败。请查看错误详情。"
	} else if len([]rune(message)) > 75 {
		message = "操作未完成，请查看错误详情。"
	}
	ui.Column(c).Padding(12).Radius(7).Gap(8).Background(a.palette.dangerBG).AlignItems(ui.Stretch).Children(func() {
		ui.Text(c, message).TextColor(a.palette.danger)
		if message != a.status {
			if ui.Button(c, "错误详情").FontSize(12).Clicked() {
				a.failureDetails = !a.failureDetails
			}
			if a.failureDetails {
				ui.Text(c, a.status).FontSize(12).Selectable().TextColor(muted)
			}
		}
	})
}
func (a *application) chooseTool(action string) {
	a.closeRestoreSource()
	a.toolStep = 0
	a.toolAction = action
	a.textExportID = ""
	a.transferDetails = false
	a.clearImportPreview()
	a.toolCompleted = false
	a.toolPassword = ""
	a.toolNew = ""
	a.toolConfirm = ""
	a.formGenerator.clear()
	a.toolPath = ""
	a.toolCode = ""
	a.recoveryConsent = false
	a.failureDetails = false
	a.formShown = nil
	a.status = ""
}
func (a *application) actionRow(c *ui.Context, icon, title, description string, clicked func()) ui.Element {
	b := ui.ButtonBase(c.Key(title)).Padding(16, 0).Gap(14).Label(title).Border(1, a.palette.line).BorderWidth(0, 0, 1, 0)
	if b.Hovered() {
		b.Background(a.palette.hover)
	}
	b.Children(func() {
		nativeIcon(c, icon, 20)
		ui.Column(c).Grow(1).Gap(5).Children(func() {
			ui.Text(c, title).Bold()
			if description != "" {
				ui.Text(c, description).FontSize(12).TextColor(muted)
			}
		})
		ui.Text(c, "›").FontSize(20).TextColor(muted)
	})
	if b.Clicked() {
		clicked()
	}
	return b
}
func toolResultTitle(action string) string {
	switch action {
	case "import":
		return "导入完成"
	case "backup":
		return "备份已创建"
	case "restore":
		return "新库已恢复"
	case "password":
		return "主密码已更改"
	case "recovery-off":
		return "恢复码已关闭"
	}
	if strings.HasPrefix(action, "export-") {
		return "导出完成"
	}
	return "已完成"
}
func (a *application) toolResult(c *ui.Context) {
	a.taskPanel(c, toolResultTitle(a.completedAction), nil, func() {
		if a.completedAction == "import" {
			ui.Text(c, fmt.Sprintf("已导入%d条资料", a.completedCount)).FontSize(18)
		}
		if a.completedPath != "" {
			ui.Text(c, filepath.Base(a.completedPath)).FontSize(18).Bold()
			ui.Text(c, a.completedPath).TextColor(muted).Selectable()
			ui.Row(c).Gap(8).Children(func() {
				if ui.Button(c, "复制路径").FontSize(12).Clicked() {
					if a.win != nil {
						mygo.Clipboard.WriteText(a.completedPath)
					}
					a.notify(statusSuccess, "已复制文件路径")
				}
				if a.win != nil && ui.Button(c, "在文件夹中显示").FontSize(12).Clicked() {
					target := a.completedPath
					go mygo.Shell.ShowItemInFolder(target)
				}
			})
		}
		if a.completedAction == "password" || a.completedAction == "recovery-off" {
			ui.Text(c, "旧备份仍使用当时的密码或恢复码。").TextColor(a.palette.warning)
		}
	}, func() {
		if ui.PrimaryButton(c, "完成").Clicked() {
			a.closeTools()
		}
	})
}

func (a *application) taskRisk() string {
	if a.busy || !a.toolsPage || a.toolCompleted || a.toolCode != "" {
		return ""
	}
	switch a.toolAction {
	case "password", "recovery-off":
		return "将重新加密整个库并撤销旧恢复码。旧备份仍使用当时的密码。"
	case "restore":
		if a.toolStep > 0 {
			return "创建独立新库，原文件不变；恢复码默认关闭。"
		}
	}
	return ""
}
