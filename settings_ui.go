package main

import (
	"fmt"
	"strconv"

	"github.com/egoist/mygo/ui"
)

func (a *application) openSettings() {
	a.customAuto = false
	a.customClip = false
	a.settingsPage = true
	a.toolsPage = false
	a.audit.open = false
	a.autoSeconds = strconv.FormatUint(uint64(a.settings.AutoLockSeconds), 10)
	a.clipSeconds = strconv.FormatUint(uint64(a.settings.ClipboardSeconds), 10)
}

func (a *application) settingsView(c *ui.Context) {
	p := a.palette
	a.taskPanel(c, "设置", func() { a.settingsPage = false }, func() {
		ui.Tabs(c, &a.settingsTab, "通用与外观", "安全与锁定", "主密码与恢复码")
		switch a.settingsTab {
		case 0:
			svSectionHeader(c, "shield-check", "资料库概览", nil)
			svFieldGroup(c, p, func() {
				recStatus := "未启用"
				if a.state.Health.RecoveryEnabled {
					recStatus = "已启用"
				}
				autoText := fmt.Sprintf("%d 秒后自动锁定", a.settings.AutoLockSeconds)
				if a.settings.AutoLockSeconds == 0 {
					autoText = "已关闭"
				}
				for i, row := range []struct{ k, v string }{
					{"文件位置", a.path},
					{"格式与规模", fmt.Sprintf("Vault v1 · %d 条资料 · %d 个附件 · KDF 档位 %d", a.state.Counts.Entries, a.state.Counts.Blobs, a.state.KDFProfile)},
					{"安全状态", fmt.Sprintf("恢复码：%s · 自动锁定：%s", recStatus, autoText)},
				} {
					r := ui.Row(c.Key("vault-info-"+strconv.Itoa(i))).MinHeight(44).Padding(10, 0).Gap(16).AlignItems(ui.Center)
					if i < 2 {
						r.Border(1, p.line).BorderWidth(0, 0, 1, 0)
					}
					r.Children(func() {
						ui.Text(c, row.k).Width(84).FontSize(12).TextColor(p.muted).Shrink(0)
						ui.Text(c, row.v).FontSize(13).Grow(1).MinWidth(0).Selectable()
					})
				}
			})
			svSectionHeader(c, "sun", "外观", nil)
			svFieldGroup(c, p, func() {
				ui.Row(c).MinHeight(64).Padding(12, 0).Gap(20).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Grow(1).Gap(2).Children(func() {
						ui.Text(c, "外观主题").FontSize(14).Bold()
						ui.Text(c, "本机偏好，切换立即生效且不修改资料库。").FontSize(12).TextColor(p.muted)
					})
					idx := 0
					if a.appearance == "dark" {
						idx = 1
					} else if a.appearance == "system" {
						idx = 2
					}
					if ui.Segmented(c, &idx, "浅色", "深色", "跟随系统").Label("外观").Changed() {
						modes := []string{"light", "dark", "system"}
						a.setAppearance(modes[idx])
					}
				})
			})
			svSectionHeader(c, "sparkles", "快捷键速查", nil)
			svFieldGroup(c, p, func() {
				mod := "Ctrl+"
				if ui.Cmd == ui.Super {
					mod = "⌘"
				}
				shortcuts := []struct{ keys, desc string }{
					{mod + "F", "聚焦搜索框"},
					{mod + "N", "在当前分类新建资料"},
					{mod + "E", "编辑当前选中资料"},
					{mod + "S", "保存当前编辑"},
					{mod + "L", "立即锁定资料库"},
					{"↑ / ↓", "在资料列表中上下切换"},
					{"Esc", "退出编辑、关闭弹窗或清空搜索"},
				}
				for i, sc := range shortcuts {
					r := ui.Row(c.Key("sc-"+strconv.Itoa(i))).MinHeight(38).Padding(6, 0).Gap(16).AlignItems(ui.Center)
					if i < len(shortcuts)-1 {
						r.Border(1, p.line).BorderWidth(0, 0, 1, 0)
					}
					r.Children(func() {
						svBadge(c, sc.keys, p.ink, p.surface, p.line)
						ui.Text(c, sc.desc).FontSize(13).TextColor(p.muted).Grow(1)
					})
				}
			})
		case 1:
			svFieldGroup(c, p, func() {
				a.durationSetting(c, "自动锁定", &a.autoSeconds, &a.customAuto, []durationOption{{"1分钟", "60"}, {"5分钟", "300"}, {"15分钟", "900"}, {"30分钟", "1800"}, {"1小时", "3600"}, {"关闭", "0"}})
				if a.autoSeconds == "0" {
					ui.Box(c).Padding(0, 0, 10).Children(func() {
						ui.Text(c, "关闭后需手动锁定。").FontSize(12).TextColor(p.warning)
					})
				}
				divider(c)
				a.durationSetting(c, "剪贴板清除", &a.clipSeconds, &a.customClip, []durationOption{{"15秒", "15"}, {"30秒", "30"}, {"1分钟", "60"}, {"2分钟", "120"}, {"关闭", "0"}})
				if a.clipSeconds == "0" {
					ui.Box(c).Padding(0, 0, 10).Children(func() {
						ui.Text(c, "复制后不会自动清除剪贴板。").FontSize(12).TextColor(p.warning)
					})
				}
				divider(c)
				ui.Row(c).MinHeight(64).Padding(12, 0).Gap(20).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Grow(1).Gap(2).Children(func() {
						ui.Text(c, "切换窗口时自动隐藏明文").FontSize(14).Bold()
						ui.Text(c, "本机偏好，默认开启；关闭后切去其他应用时不会立即收起已展开的密码或二维码。").FontSize(12).TextColor(p.muted)
					})
					hideOnBlur := !a.local.KeepSecretsOnBlur
					if svCheckbox(c, &hideOnBlur, "开启").Label("切换窗口时自动隐藏明文").Changed() {
						a.setHideSecretsOnBlur(a.local.KeepSecretsOnBlur)
					}
				})
			})
		case 2:
			svFieldGroup(c, p, func() {
				a.actionRow(c, "key-round", "更改主密码", "使用新主密码重新加密整个资料库并撤销旧恢复码", func() {
					a.settingsPage = false
					a.toolsPage = true
					a.toolSection = "tools"
					a.chooseTool("password")
				})
				recTitle := "启用恢复码"
				recDesc := "未启用 · 离线保存可用于忘记主密码时重设"
				if a.state.Health.RecoveryEnabled {
					recTitle = "重新生成恢复码"
					recDesc = "已启用 · 重新生成会立即撤销旧恢复码"
				}
				a.actionRow(c, "shield", recTitle, recDesc, func() {
					a.settingsPage = false
					a.toolsPage = true
					a.toolSection = "tools"
					a.chooseTool("recovery-on")
				})
				if a.state.Health.RecoveryEnabled {
					a.actionRow(c, "trash-2", "关闭恢复码", "撤销当前恢复码并重新加密根密钥", func() {
						a.settingsPage = false
						a.toolsPage = true
						a.toolSection = "tools"
						a.chooseTool("recovery-off")
					})
				}
			})
		}
	}, func() {
		if svButton(c, "返回资料").Label("返回条目").Clicked() {
			a.settingsPage = false
		}
	})
}

func (a *application) applySecuritySettings() {
	auto, e1 := strconv.ParseUint(a.autoSeconds, 10, 32)
	clip, e2 := strconv.ParseUint(a.clipSeconds, 10, 32)
	if e1 != nil || auto > 86400 {
		a.status = "请输入有效的自动锁定时间，最长24小时。"
	} else if e2 != nil || clip > 3600 {
		a.status = "请输入有效的剪贴板清除时间，最长1小时。"
	} else {
		next := a.settings
		next.AutoLockSeconds = uint32(auto)
		next.ClipboardSeconds = uint32(clip)
		a.saveSecuritySettings(next)
	}
}

type durationOption struct{ name, seconds string }

func (a *application) durationSetting(c *ui.Context, title string, raw *string, custom *bool, options []durationOption) {
	selected := "自定义"
	names := []string{}
	for _, o := range options {
		names = append(names, o.name)
		if *raw == o.seconds && !*custom {
			selected = o.name
		}
	}
	names = append(names, "自定义")
	ui.Row(c).MinHeight(64).Gap(24).AlignItems(ui.Center).Children(func() {
		ui.Text(c, title).Grow(1)
		ui.Column(c).Width(220).Gap(8).AlignItems(ui.Stretch).Children(func() {
			if svSelect(c, &selected, names).Label(title).Changed() {
				*custom = selected == "自定义"
				for _, o := range options {
					if o.name == selected {
						*raw = o.seconds
						a.applySecuritySettings()
					}
				}
			}
			if selected == "自定义" {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					inp := svInput(c, raw).Label(title + "秒数").Grow(1).MinWidth(0)
					ui.Text(c, "秒").FontSize(12).TextColor(a.palette.muted)
					if inp.Submitted() || svCompactButton(c, "应用").Clicked() {
						a.applySecuritySettings()
					}
				})
			}
		})
	})
}
