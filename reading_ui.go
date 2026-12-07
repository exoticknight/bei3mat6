package main

import (
	"bei3mat6.mygo/internal/recordcodec"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func (a *application) revealed(name string) bool { return a.shown[name] }
func (a *application) toggleReveal(name string) {
	if a.shown == nil {
		a.shown = map[string]bool{}
	}
	a.shown[name] = !a.shown[name]
}
func (a *application) hideSecrets() {
	a.shown = nil
	a.secretValues = nil
	a.secretExpiry = nil
	a.pendingSecretCopy = ""
	a.entryAdvanced = false
	a.detailSerial++
	a.detailLoading = false
	a.detailError = ""
	a.otpCurrent = ""
	a.otpProfile = ""
	a.otpNext = ""
	a.otpEnd = 0
	a.otpLoading = false
	a.historyOpen = false
	a.historySecretKey = ""
	a.historySecretVal = ""
	a.historySecretExp = time.Time{}
	a.clearAttachmentPreview()
	a.clearQRState()
}

func (a *application) readValueRow(c *ui.Context, name, value string, secret bool, last bool) {
	a.readValueRowIndexed(c, name, value, secret, last, "")
}

func (a *application) readValueRowIndexed(c *ui.Context, name, value string, secret bool, last bool, indexTip string) {
	remote := false
	if e := a.current(); e != nil {
		remote = secret && e.keepSecrets&secretField(name) != 0 && a.worker != nil
	}
	if remote && a.revealed(name) {
		value = a.secretValues[name]
		if name == "电话号码" && a.current().Phone != nil {
			value = a.current().Phone.DialCode + " " + value
		}
	}
	if at, ok := a.secretExpiry[name]; ok && c.Now().After(at) {
		a.secretValues[name] = ""
		a.shown[name] = false
		delete(a.secretExpiry, name)
		value = ""
	}
	row := ui.Row(c.Key(name)).Label("字段:"+name).MinHeight(48).Padding(10, 0).Gap(12).AlignItems(ui.Center)
	if !last {
		row.Border(1, a.palette.line).BorderWidth(0, 0, 1, 0)
	}
	row.Children(func() {
		if indexTip != "" {
			ui.Row(c).Width(88).Gap(5).AlignItems(ui.Center).Shrink(0).Tooltip(indexTip).Cursor(ui.CursorHelp).Children(func() {
				ui.Text(c, name).FontSize(12).TextColor(a.palette.muted).SingleLine()
				svInfoTip(c, a.palette, indexTip)
			})
		} else {
			ui.Text(c, name).Width(88).FontSize(12).TextColor(a.palette.muted).Shrink(0)
		}
		shown := value
		if secret && !a.revealed(name) && (value != "" || remote) {
			shown = "••••••••••••"
		}
		if shown == "" {
			shown = "未填写"
		}
		valTxt := ui.Text(c, shown).Grow(1).MinWidth(0).FontSize(14)
		if shown != "未填写" && (!secret || a.revealed(name)) {
			valTxt.Selectable()
		} else if shown == "未填写" {
			valTxt.TextColor(a.palette.tertiary)
		}
		if secret {
			icon, lbl := "eye", "显示"+name
			if a.revealed(name) {
				icon, lbl = "eye-off", "隐藏"+name
			}
			if iconButton(c, icon, lbl).Clicked() {
				if remote && !a.revealed(name) {
					a.fetchSecret(a.current(), name, false)
				} else {
					a.toggleReveal(name)
					if remote {
						a.secretValues[name] = ""
					}
				}
			}
		}
		if name == "网站" && (strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "https://") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "http://")) {
			urlTarget := strings.TrimSpace(value)
			if iconButton(c, "globe", "在浏览器中打开").Clicked() {
				if a.win != nil {
					go func() { _ = mygo.Shell.OpenExternal(urlTarget) }()
				}
			}
		}
		if value != "" || remote {
			a.svCopyButton(c, "field-"+name, "复制"+name, func() {
				if remote {
					a.fetchSecret(a.current(), name, true)
				} else {
					a.copy(c, value)
				}
			})
		}
	})
}

func (a *application) readEntry(c *ui.Context, e *entry) {
	p := a.palette
	switch e.Kind {
	case "login":
		svFieldGroup(c, p, func() {
			a.readValueRowIndexed(c, "账号", e.Login.Username, false, false, "已建立索引：显示在列表摘要并支持快速搜索")
			a.readValueRow(c, "密码", e.Login.Password, true, false)
			a.readValueRowIndexed(c, "网站", e.Login.URL, false, true, "已建立索引：支持快速搜索，无账号时显示在列表摘要")
		})
		a.readURLRules(c, e)
	case "totp":
		a.totpCodeView(c, e)
		a.totpQRReadSection(c, e)
		svFieldGroup(c, p, func() {
			a.readValueRowIndexed(c, "服务", e.TOTP.Provider, false, false, "已建立索引：显示在列表摘要并支持快速搜索")
			a.readValueRowIndexed(c, "账号", e.TOTP.Account, false, true, "已建立索引：显示在列表摘要并支持快速搜索")
		})
	case "text":
		svFieldGroup(c, p, func() {
			ui.Column(c).Padding(14, 0).Gap(10).AlignItems(ui.Stretch).Children(func() {
				svSectionHeader(c, "file-text", "正文", func() {
					if e.Text.Body != "" {
						a.svCopyButton(c, "text-body-"+e.ID, "复制正文", func() { a.copy(c, e.Text.Body) })
					}
				})
				body := e.Text.Body
				if body == "" {
					ui.Text(c, "（空白正文）").FontSize(13).TextColor(p.tertiary)
				} else {
					ui.Text(c, body).FontSize(14).Selectable()
				}
			})
		})
		a.textExportActions(c, e)
	case "card":
		svFieldGroup(c, p, func() {
			a.readValueRowIndexed(c, "发卡行", e.Card.Issuer, false, false, "已建立索引：显示在列表摘要并支持快速搜索")
			a.readValueRow(c, "持卡人", e.Card.Holder, false, false)
			a.readValueRow(c, "卡号", e.Card.Number, true, false)
			a.readValueRow(c, "有效期", e.Card.Expiry, false, false)
			a.readValueRow(c, "安全码", e.Card.CVV, true, true)
		})
	case "phone":
		svFieldGroup(c, p, func() {
			a.readValueRow(c, "国家/地区", e.Phone.Country, false, false)
			a.readValueRow(c, "电话号码", e.Phone.DialCode+" "+e.Phone.Number, true, false)
			a.readValueRowIndexed(c, "运营商", e.Phone.Carrier, false, true, "已建立索引：显示在列表摘要并支持快速搜索")
		})
	}
	a.readExtensions(c, e)
	if e.Notes != "" {
		svFieldGroup(c, p, func() {
			ui.Column(c).Padding(12, 0).Gap(6).AlignItems(ui.Stretch).Children(func() {
				svSectionHeader(c, "file-text", "备注", func() {
					a.svCopyButton(c, "notes-"+e.ID, "复制备注", func() { a.copy(c, e.Notes) })
				})
				ui.Text(c, e.Notes).FontSize(13).TextColor(p.muted).Selectable()
			})
		})
	}
	if len(e.Links) > 0 {
		ui.Column(c).Gap(8).AlignItems(ui.Stretch).Children(func() {
			svSectionHeader(c, "link", "关联资料", nil)
			ui.Row(c).Gap(8).Wrap().Children(func() {
				for _, id := range e.Links {
					for _, other := range a.entries {
						if other.ID == id {
							target := other.ID
							b := ui.ButtonBase(c.Key("link-"+target)).Padding(6, 12).Gap(6).Radius(999).Background(p.accentSoft).Border(1, p.infoBorder).TextColor(p.accent).Label("打开关联 " + other.Title).Cursor(ui.CursorPointer)
							b.Children(func() {
								nativeIcon(c, kindIcon(other.Kind), 13)
								ui.Text(c, other.Title+" →").FontSize(12).Bold()
							})
							if b.Clicked() {
								a.navigate("related:" + target)
							}
						}
					}
				}
			})
		})
	}
	a.readAttachments(c, e)
	a.readHistory(c, e)
}
func duplicateEntry(e *entry) *entry {
	v := *e
	v.Links = append([]string(nil), e.Links...)
	v.Attachments = append([]string(nil), e.Attachments...)
	v.CustomFields = append([]recordcodec.CustomField(nil), e.CustomFields...)
	v.Tags = append([]string(nil), e.Tags...)
	v.URLs = append([]recordcodec.URLRule(nil), e.URLs...)
	v.History = append([]recordcodec.HistorySnapshot(nil), e.History...)
	if e.Login != nil {
		x := *e.Login
		v.Login = &x
	}
	if e.Text != nil {
		x := *e.Text
		v.Text = &x
	}
	if e.TOTP != nil {
		x := *e.TOTP
		v.TOTP = &x
	}
	if e.Card != nil {
		x := *e.Card
		v.Card = &x
	}
	if e.Phone != nil {
		x := *e.Phone
		v.Phone = &x
	}
	return &v
}
func (a *application) beginEditing(e *entry) {
	if a.blockWritesDuringSummaryScan() {
		return
	}
	if e.TrashedAt > 0 {
		a.status = "回收站中的资料请先还原再编辑"
		return
	}
	if e.summaryOnly {
		a.ensureCurrentView()
		return
	}
	e.EnsureCustomFieldIDs()
	a.editOriginal = duplicateEntry(e)
	a.newEditing = false
	a.editing = true
	a.hideSecrets()
}

func (a *application) recomputeDirty() {
	a.dirty = len(a.deleted) > 0 || len(a.draftIDs) > 0
	for _, e := range a.entries {
		a.dirty = a.dirty || e.changed
	}
}
func (a *application) cancelEditing() {
	if a.draftSaving {
		a.waitForDraft(func() { a.cancelEditing() })
		return
	}
	e := a.current()
	if e == nil {
		return
	}
	for i, x := range a.entries {
		if x.ID == e.ID {
			if a.newEditing {
				a.entries = append(a.entries[:i], a.entries[i+1:]...)
				a.selected, a.focusDetail = "", false
			} else if a.editOriginal != nil {
				a.entries[i] = a.editOriginal
			}
			break
		}
	}
	a.editOriginal = nil
	a.editing = false
	a.newEditing = false
	a.hideSecrets()
	a.editLinks = false
	a.recomputeDirty()
	if len(a.draftIDs) > 0 && a.worker != nil {
		a.saveDraft(false)
	}
	a.notify(statusInfo, "已取消编辑")
}
func (a *application) navigate(action string) {
	if (action == "settings" || action == "tools" || action == "import" || action == "backup" || action == "transfer") && a.blockWritesDuringSummaryScan() {
		return
	}
	if a.toolsPage && a.toolCode != "" && !a.recoveryConsent {
		a.status = "请先离线保存恢复码"
		return
	}
	if action == "backup" && a.dirty {
		a.pending = "ui:backup"
		return
	}
	if a.editing && a.current() != nil && a.current().changed {
		a.pending = "ui:" + action
		return
	}
	a.performNavigation(action)
}
func (a *application) performNavigation(action string) {
	a.evictSavedViews()
	if a.toolsPage {
		a.closeTools()
	}
	a.editing, a.newEditing, a.editOriginal = false, false, nil
	a.hideSecrets()
	a.confirmDelete = false
	a.confirmEmptyTrash = false
	a.confirmRestoreHistory = false
	a.editLinks = false
	if action != "audit" {
		a.audit.open = false
	}
	if !strings.HasPrefix(action, "related:") {
		a.audit.returnBanner = false
	}
	switch {
	case action == "import-done":
		a.toolsPage = true
		a.toolCompleted = true
		a.completedAction = "import"
		a.completedPath = ""
	case strings.HasPrefix(action, "select:") || strings.HasPrefix(action, "related:"):
		target := strings.TrimPrefix(strings.TrimPrefix(action, "related:"), "select:")
		if strings.HasPrefix(action, "related:") {
			for _, e := range a.entries {
				if e.ID == target && !a.matches(e) {
					a.query = ""
					if e.TrashedAt > 0 {
						a.filter = "回收站"
					} else if e.Archived {
						a.filter = "归档"
					} else {
						a.filter = "全部条目"
					}
					break
				}
			}
		}
		a.selected = target
		a.focusDetail = true
		for i, id := range a.recent {
			if id == a.selected {
				a.recent = append(a.recent[:i], a.recent[i+1:]...)
				break
			}
		}
		a.recent = append([]string{a.selected}, a.recent...)
		if len(a.recent) > 50 {
			a.recent = a.recent[:50]
		}
	case strings.HasPrefix(action, "query:"):
		a.query = strings.TrimPrefix(action, "query:")
		if cur := a.current(); cur == nil || !a.matches(cur) {
			a.selected = ""
			a.focusDetail = false
			a.evictSavedViews()
			a.hideSecrets()
		}
	case strings.HasPrefix(action, "filter:"):
		a.filter = strings.TrimPrefix(action, "filter:")
		a.selected, a.focusDetail = "", false
	case action == "list":
		a.selected, a.focusDetail = "", false
	case action == "cancel-edit":
		// Already cancelled or saved before performNavigation.
	case action == "settings":
		a.openSettings()
	case action == "audit":
		a.audit.open = true
		a.settingsPage = false
		a.toolsPage = false
		if !a.audit.running && (!a.audit.done || a.audit.revision != a.state.Revision) {
			a.startAudit()
		}
	case action == "tools" || action == "import" || action == "backup" || action == "transfer":
		a.audit.open = false
		a.toolsPage = true
		a.settingsPage = false
		a.toolSection = action
	}
}
