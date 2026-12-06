package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/vaultworker"
	wire "bei3mat6.mygo/internal/workerwire"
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
			if a.busy {
				if !a.lockAfterDraft {
					a.finish("lock")
					a.status = "已自动锁定；被中断的操作请重开后核对"
				}
			} else if a.draftSaving {
				a.lockAfterDraft = true
				a.busy = true
			} else if a.dirty {
				a.saveDraft(true)
			} else {
				a.finish("lock")
				a.status = "已自动锁定"
			}
		} else if a.dirty && !a.busy && !a.draftSaving && !a.draftPrompt && a.draftEdit != a.draftAttemptedEdit && now.Sub(a.lastEdit) >= 2*time.Second {
			a.saveDraft(false)
		}
	}
	ui.Column(c).Fill().ObserveInput(func(ev ui.InputEvent) { a.lastActivity = ev.Time }).Children(func() { a.content(c) })
}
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
					ui.Text(c, "秒").FontSize(12).TextColor(muted)
					if inp.Submitted() || svCompactButton(c, "应用").Clicked() {
						a.applySecuritySettings()
					}
				})
			}
		})
	})
}
func (a *application) linksEditor(c *ui.Context, e *entry) {
	p := a.palette
	title := "关联资料"
	if len(e.Links) > 0 {
		title = fmt.Sprintf("关联资料 (%d)", len(e.Links))
	}
	toggleText := "选择关联"
	if a.editLinks {
		toggleText = "完成选择"
	}
	svFormSection(c, p, "link", title, func() {
		if svCompactButton(c, toggleText).Clicked() {
			a.editLinks = !a.editLinks
		}
	}, func() {
		if !a.editLinks {
			if len(e.Links) == 0 {
				ui.Text(c, "暂未关联其他资料，可点击右上角「选择关联」建立跳转关系。").FontSize(12).TextColor(p.tertiary)
				return
			}
			removeIdx := -1
			ui.Row(c).Gap(8).Wrap().Children(func() {
				for i, id := range e.Links {
					titleText := "资料已不存在"
					kind := "text"
					for _, candidate := range a.entries {
						if candidate.ID == id {
							titleText = candidate.Title
							kind = candidate.Kind
							break
						}
					}
					idx := i
					b := ui.ButtonBase(c.Key("edit-link-"+id)).Padding(5, 10).Gap(6).Radius(999).Background(p.accentSoft).Border(1, p.infoBorder).TextColor(p.accent).Label("解除关联 " + titleText).Cursor(ui.CursorPointer)
					b.Children(func() {
						nativeIcon(c, kindIcon(kind), 12)
						ui.Text(c, titleText).FontSize(12).Bold()
						nativeIcon(c, "close", 12)
					})
					if b.Clicked() {
						removeIdx = idx
					}
				}
			})
			if removeIdx >= 0 {
				e.Links = append(e.Links[:removeIdx], e.Links[removeIdx+1:]...)
				a.touch(e)
			}
			return
		}
		svInput(c, &a.linkQuery).Placeholder("按标题搜索可关联的资料").Label("搜索关联条目")
		ui.Scroll(c).Height(180).Children(func() {
			ui.Column(c).Gap(6).AlignItems(ui.Stretch).Children(func() {
				count := 0
				for _, other := range a.entries {
					if other.ID == e.ID || !strings.Contains(strings.ToLower(other.Title), strings.ToLower(a.linkQuery)) {
						continue
					}
					found := -1
					for i, id := range e.Links {
						if id == other.ID {
							found = i
							break
						}
					}
					if other.TrashedAt > 0 && found < 0 {
						continue
					}
					if count >= 50 {
						ui.Text(c, "请继续搜索缩小范围").FontSize(12).TextColor(p.muted)
						break
					}
					count++
					checked := found >= 0
					ui.Row(c.Key("pick-link-"+other.ID)).Gap(8).AlignItems(ui.Center).Children(func() {
						if svCheckbox(c.Key(other.ID), &checked, other.Title).Grow(1).Changed() {
							if checked {
								e.Links = append(e.Links, other.ID)
							} else {
								e.Links = append(e.Links[:found], e.Links[found+1:]...)
							}
							a.touch(e)
						}
						svBadge(c, kindName(other.Kind), p.muted, p.surface, p.line)
					})
				}
				if count == 0 {
					ui.Text(c, "没有可匹配的资料").FontSize(12).TextColor(p.tertiary)
				}
			})
		})
	})
}
func (a *application) removeIncomingLinks(id string) {
	for _, e := range a.entries {
		for i := 0; i < len(e.Links); {
			if e.Links[i] == id {
				e.Links = append(e.Links[:i], e.Links[i+1:]...)
				a.touch(e)
			} else {
				i++
			}
		}
	}
}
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
			if a.saveQueued {
				after := a.afterDraftSave
				a.saveQueued = false
				a.saveThen(after)
			}
		})
	}()
}
func (a *application) draftView(c *ui.Context) {
	if a.summariesLoading || a.summariesIncomplete {
		a.taskScreen(c, "未完成的编辑", func() {
			if a.summariesIncomplete {
				ui.Text(c, "目录读取未完成。请锁定后重新打开，草稿仍保留。")
			} else {
				ui.Text(c, fmt.Sprintf("正在读取资料目录 · %d/%d", len(a.known), a.state.Counts.Entries))
			}
		}, func() {
			if ui.Button(c, "锁定密码库").Clicked() {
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
				ui.Text(c, fmt.Sprintf("检测到 %d 条未保存草稿的来源资料已变更，无法恢复；确认后将丢弃失效草稿并继续恢复其余 %d 条。", len(invalid), remain)).TextColor(c.Theme().Warning)
			} else {
				ui.Text(c, fmt.Sprintf("检测到 %d 条未保存草稿的来源资料已变更，无法恢复；确认后将丢弃这些未保存草稿。", len(invalid))).TextColor(c.Theme().Warning)
			}
			for i, d := range invalid {
				if i >= 5 {
					break
				}
				if d.Value.Entry.Title != "" {
					ui.Text(c, d.Value.Entry.Title).TextColor(muted)
				}
			}
		}, func() {
			if ui.Button(c, "返回").Clicked() {
				a.confirmStaleDrafts = false
			}
			confirmLabel := "确认丢弃失效草稿"
			if remain > 0 {
				confirmLabel = "丢弃失效草稿并继续"
			}
			if ui.PrimaryButton(c, confirmLabel).Clicked() {
				a.discardInvalidDrafts()
			}
		})
		return
	}

	a.taskScreen(c, "未完成的编辑", func() {
		ui.Text(c, fmt.Sprintf("%d 条资料", len(a.recoveredDrafts))).FontSize(18)
		if ui.Button(c, "恢复为副本").Label("作为新条目恢复（不执行草稿中的删除）").Clicked() {
			a.restoreDraftCopies()
		}
	}, func() {
		if ui.Button(c, "丢弃").Label("丢弃草稿").TextColor(c.Theme().Danger).Clicked() {
			a.discardChanges("drafts")
		}
		if ui.PrimaryButton(c, "恢复编辑").Label("恢复草稿").Clicked() {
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

	if a.draftSaving {
		a.status = "正在暂存草稿，请稍后重试"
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
