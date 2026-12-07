package main

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

var fieldKinds = []string{"文本", "秘密", "网址", "布尔"}

func (a *application) addTagFromDraft(e *entry, quiet bool) bool {
	tag := strings.TrimSpace(e.tagDraft)
	if tag == "" {
		return false
	}
	if len(tag) > 64 {
		if !quiet {
			a.notify(statusWarn, "标签无效：请输入 1–64 字节的标签")
		}
		return false
	}
	if slices.Contains(e.Tags, tag) {
		e.tagDraft = ""
		if !quiet {
			a.notify(statusInfo, "这个标签已添加")
		}
		return false
	}
	e.Tags = append(e.Tags, tag)
	e.tagDraft = ""
	a.touch(e)
	return true
}
var fieldCodes = []string{"text", "secret", "url", "boolean"}

func (a *application) extensionsEditor(c *ui.Context, e *entry) {
	p := a.palette
	cfTitle := "自定义字段"
	if len(e.CustomFields) > 0 {
		cfTitle = fmt.Sprintf("自定义字段 (%d)", len(e.CustomFields))
	}
	svFormSection(c, p, "grid", cfTitle, nil, func() {
		var action int
		index := -1
		for i := range e.CustomFields {
			cf := &e.CustomFields[i]
			slot := strconv.Itoa(i + 1)
			kindIdx := max(0, slices.Index(fieldCodes, cf.Kind))
			ui.Column(c.Key(cf.ID)).Gap(8).Padding(10, 12).Border(1, p.line).Background(p.surface).Radius(svRadiusControl).AlignItems(ui.Stretch).Children(func() {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					svBadge(c, fieldKinds[kindIdx], p.muted, p.alternate, p.line)
					if svInput(c, &cf.Name).Placeholder("字段名称").Label("字段 " + slot + " 名称").Grow(1).MinWidth(0).Changed() {
						a.touch(e)
					}
					if svCompactButton(c, "↑").Padding(0, 8).Label("上移字段 " + slot).Disabled(i == 0).Clicked() {
						index, action = i, -1
					}
					if svCompactButton(c, "↓").Padding(0, 8).Label("下移字段 " + slot).Disabled(i == len(e.CustomFields)-1).Clicked() {
						index, action = i, 1
					}
					if iconButton(c, "trash-2", "删除字段 "+slot).TextColor(p.danger).Clicked() {
						index, action = i, 2
					}
				})
				switch cf.Kind {
				case "secret":
					a.customSecretEditor(c, e, cf, slot)
				case "boolean":
					checked := cf.Value == "true"
					if svCheckbox(c, &checked, "已启用").Label("字段 " + slot + " 已启用").Changed() {
						// The checkbox also receives native clicks between frames.
						// Derive the new value from the persisted form state.
						cf.Value = strconv.FormatBool(cf.Value != "true")
						a.touch(e)
					}
				case "url":
					if svInput(c, &cf.Value).Placeholder("https://example.com").Label("字段 " + slot + " 的值").Changed() {
						a.touch(e)
					}
				default:
					if svInput(c, &cf.Value).Placeholder("输入字段内容").Label("字段 " + slot + " 的值").Changed() {
						a.touch(e)
					}
				}
			})
		}
		if index >= 0 {
			if action == 2 {
				a.forgetCustomSecret(e.CustomFields[index].ID)
				e.CustomFields = slices.Delete(e.CustomFields, index, index+1)
			} else {
				next := index + action
				e.CustomFields[index], e.CustomFields[next] = e.CustomFields[next], e.CustomFields[index]
			}
			a.customChanged(e)
		}
		if e.customKind == "" {
			e.customKind = fieldKinds[0]
		}
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			svSelect(c, &e.customKind, fieldKinds).Label("新字段类型").Width(124)
			if svButton(c, "添加字段").Disabled(len(e.CustomFields) >= 64).Clicked() {
				id, err := randomID()
				if err != nil {
					a.status = "无法生成字段标识"
					return
				}
				kind := max(0, slices.Index(fieldKinds, e.customKind))
				cf := r.CustomField{ID: fmt.Sprintf("%x", id), Kind: fieldCodes[kind]}
				if cf.Kind == "boolean" {
					cf.Value = "false"
				}
				e.CustomFields = append(e.CustomFields, cf)
				a.customChanged(e)
			}
		})
	})

	tagTitle := "标签"
	if len(e.Tags) > 0 {
		tagTitle = fmt.Sprintf("标签 (%d)", len(e.Tags))
	}
	svFormSection(c, p, "tag", tagTitle, nil, func() {
		if len(e.Tags) > 0 {
			removeTagIdx := -1
			ui.Row(c).Gap(6).Wrap().Children(func() {
				for i, tag := range e.Tags {
					idx := i
					tName := tag
					b := ui.ButtonBase(c.Key("edit-tag-"+tName)).Padding(4, 10).Gap(5).Radius(999).Background(p.accentSoft).Border(1, p.infoBorder).TextColor(p.accent).Label("移除标签 " + tName).Cursor(ui.CursorPointer)
					b.Children(func() {
						ui.Text(c, "#"+tName).FontSize(12).Bold()
						nativeIcon(c, "close", 11)
					})
					if b.Clicked() {
						removeTagIdx = idx
					}
				}
			})
			if removeTagIdx >= 0 {
				e.Tags = slices.Delete(e.Tags, removeTagIdx, removeTagIdx+1)
				a.touch(e)
			}
		}
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			tagInput := svInput(c, &e.tagDraft).Label("新标签").Placeholder("输入标签后按回车添加").MinWidth(0).Grow(1)
			addClicked := svButton(c, "添加标签").Disabled(len(e.Tags) >= 64).Clicked()
			if (tagInput.Submitted() || addClicked) && len(e.Tags) < 64 {
				if strings.TrimSpace(e.tagDraft) == "" {
					if addClicked {
						a.notify(statusWarn, "标签无效：请输入 1–64 字节的标签")
					}
				} else {
					a.addTagFromDraft(e, false)
				}
			}
		})
	})
}

func (a *application) readExtensions(c *ui.Context, e *entry) {
	p := a.palette
	if len(e.Tags) > 0 {
		ui.Column(c.Key("ext-tags")).Gap(8).AlignItems(ui.Stretch).Children(func() {
			svSectionHeader(c, "tag", "标签", func() {
				ui.Row(c).Gap(4).AlignItems(ui.Center).Tooltip("已建立索引：支持按标签筛选与搜索，无副标题时显示在列表").Cursor(ui.CursorHelp).Children(func() {
					svInfoTip(c, p, "已建立索引：支持按标签筛选与搜索，无副标题时显示在列表")
					ui.Text(c, "列表索引").FontSize(11).TextColor(p.tertiary)
				})
			})
			ui.Row(c).Gap(6).Wrap().Children(func() {
				for _, tag := range e.Tags {
					tName := tag
					b := ui.ButtonBase(c.Key("pill-"+tName)).Padding(4, 10).Gap(5).Radius(999).Background(p.accentSoft).Border(1, p.infoBorder).TextColor(p.accent).Label("按标签筛选 " + tName).Cursor(ui.CursorPointer)
					b.Children(func() {
						ui.Text(c, "#"+tName).FontSize(12).Bold()
					})
					if b.Clicked() {
						a.activeTag = tName
						a.tagsExpanded = true
						if a.filter == "回收站" || a.filter == "归档" {
							a.filter = "全部条目"
						}
						a.notify(statusInfo, "已按标签 #"+tName+" 筛选")
					}
				}
			})
		})
	}
	if len(e.CustomFields) == 0 {
		return
	}
	ui.Column(c.Key("ext-custom")).Gap(8).AlignItems(ui.Stretch).Children(func() {
		svSectionHeader(c, "grid", "自定义字段", nil)
		svFieldGroup(c, p, func() {
			for i := range e.CustomFields {
				f := &e.CustomFields[i]
				slot := strconv.Itoa(i + 1)
				last := i == len(e.CustomFields)-1
				row := ui.Row(c.Key(f.ID)).Label("自定义字段:"+slot).MinHeight(48).Padding(10, 0).Gap(12).AlignItems(ui.Center)
				if !last {
					row.Border(1, p.line).BorderWidth(0, 0, 1, 0)
				}
				row.Children(func() {
					ui.Text(c, f.Name).Width(88).FontSize(12).TextColor(p.muted).SingleLine()
					if f.Kind == "secret" {
						key := customSecretKey(f.ID)
						present := f.Preserve || f.Value != ""
						shown := a.revealed(key)
						display := "未填写"
						if present {
							display = "••••••••••••"
						}
						if shown {
							display = a.secretValues[key]
						}
						txt := ui.Text(c, display).Grow(1).MinWidth(0).FontSize(14)
						if shown {
							txt.Selectable()
						} else if !present {
							txt.TextColor(p.tertiary)
						}
						icon, toggle := "eye", "显示"
						if shown {
							icon, toggle = "eye-off", "隐藏"
						}
						if iconButton(c, icon, toggle+"秘密字段 "+slot).Disabled(!present).Clicked() {
							if shown {
								a.forgetCustomSecret(f.ID)
							} else if f.Preserve {
								a.fetchCustomSecret(e, f.ID, false)
							} else {
								a.showCustomSecret(key, f.Value, c.Now())
							}
						}
						if present {
							a.svCopyButton(c, "cf-sec-"+f.ID, "复制秘密字段 "+slot, func() {
								if f.Preserve {
									a.fetchCustomSecret(e, f.ID, true)
								} else {
									a.copy(c, f.Value)
								}
							})
						}
						return
					}
					if f.Kind == "boolean" {
						if f.Value == "true" {
							svBadge(c, "已开启", p.success, p.successBG, p.successBorder)
						} else {
							svBadge(c, "已关闭", p.muted, p.surface, p.line)
						}
						ui.Box(c).Grow(1)
						return
					}
					value := f.Value
					copyable := f.Value != ""
					if value == "" {
						value = "未填写"
					}
					txt := ui.Text(c, value).Grow(1).MinWidth(0).FontSize(14)
					if copyable {
						txt.Selectable()
					} else {
						txt.TextColor(p.tertiary)
					}
					if f.Kind == "url" && isHTTPURL(f.Value) {
						urlTarget := strings.TrimSpace(f.Value)
						if iconButton(c, "globe", "在浏览器中打开").Clicked() {
							if a.win != nil {
								go func() { _ = mygo.Shell.OpenExternal(urlTarget) }()
							}
						}
					}
					if copyable {
						a.svCopyButton(c, "cf-"+f.ID, "复制字段 "+slot, func() { a.copy(c, f.Value) })
					}
				})
			}
		})
	})
}

func (a *application) customChanged(e *entry) {
	if e.KeepsCustomSecrets() {
		e.keepSecrets |= w.SecretCustom
	} else {
		e.keepSecrets &^= w.SecretCustom
	}
	if e.keepSecrets == 0 {
		e.secretSource, e.sourceUpdated, e.sourceStamp = "", 0, ""
		e.draftCustomID, e.draftCustomVersion = f.ID{}, f.ID{}
	}
	a.touch(e)
}

func customSecretKey(id string) string { return "custom:" + id }
func (a *application) forgetCustomSecret(id string) {
	k := customSecretKey(id)
	delete(a.shown, k)
	delete(a.secretExpiry, k)
	delete(a.secretValues, k)
}
func (a *application) showCustomSecret(key, value string, now time.Time) {
	if a.shown == nil {
		a.shown = map[string]bool{}
	}
	if a.secretValues == nil {
		a.secretValues = map[string]string{}
	}
	if a.secretExpiry == nil {
		a.secretExpiry = map[string]time.Time{}
	}
	a.shown[key], a.secretValues[key], a.secretExpiry[key] = true, value, now.Add(15*time.Second)
}

func (a *application) customSecretEditor(c *ui.Context, e *entry, f *r.CustomField, slot string) {
	key := customSecretKey(f.ID)
	shown := a.revealed(key)
	present := f.Preserve || f.Value != ""
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		bound := &f.Value
		temporary := ""
		if f.Preserve && shown {
			temporary = a.secretValues[key]
			bound = &temporary
		}
		placeholder := "输入秘密值"
		if f.Preserve {
			placeholder = "保留原值；输入以替换"
		}
		input := svInput(c.Key("secret-val-"+f.ID), bound).Placeholder(placeholder).Label("字段 " + slot + " 的秘密").Grow(1).MinWidth(0)
		input.OnCopy(func(s string) bool {
			a.pendingSecretCopy = s
			return true
		})
		if !shown {
			input.Password()
		}
		if input.Changed() {
			if bound != &f.Value {
				f.Value = *bound
			}
			f.Preserve = false
			if shown {
				a.showCustomSecret(key, f.Value, c.Now())
			} else {
				a.forgetCustomSecret(f.ID)
			}
			a.customChanged(e)
		}
		if present && iconButton(c, "close", "清空秘密字段 "+slot).Clicked() {
			f.Preserve, f.Value = false, ""
			a.forgetCustomSecret(f.ID)
			a.customChanged(e)
		}
		icon, toggle := "eye", "显示"
		if shown {
			icon, toggle = "eye-off", "隐藏"
		}
		if iconButton(c, icon, toggle+"秘密字段 "+slot).Disabled(!present).Clicked() {
			if shown {
				a.forgetCustomSecret(f.ID)
			} else if f.Preserve {
				a.fetchCustomSecret(e, f.ID, false)
			} else {
				a.showCustomSecret(key, f.Value, c.Now())
			}
		}
		if present {
			a.svCopyButton(c, "edit-cf-sec-"+f.ID, "复制秘密字段 "+slot, func() {
				if f.Preserve {
					a.fetchCustomSecret(e, f.ID, true)
				} else {
					a.copy(c, f.Value)
				}
			})
		}
	})
}

func (a *application) fetchCustomSecret(e *entry, fieldID string, copyValue bool) {
	if a.worker == nil {
		return
	}
	id, check, err := entrySecretLocation(e)
	if err != nil {
		return
	}
	field, err := entryID(fieldID)
	if err != nil {
		return
	}
	c, g, serial, rev := a.worker, a.generation, a.detailSerial, a.state.Revision
	draft, stamp := e.draftCustomID, e.draftCustomVersion
	sourceStamp := e.sourceStamp
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var b []byte
		var err error
		if draft != (f.ID{}) {
			b, err = c.DraftProjection(ctx, draft, rev, stamp, w.ProjectDraftSecret, field[:])
		} else {
			if sourceStamp != "" {
				got, e := c.ObjectVersion(ctx, id, rev, f.EntryRecord)
				if e != nil || fmt.Sprintf("%x", got) != sourceStamp {
					err = fmt.Errorf("秘密字段来源已变化")
				}
			}
			if err == nil {
				b, err = c.ReadCustomSecret(ctx, id, field, rev, check)
			}
		}
		defer clear(b)
		if len(b) > 65536 {
			err = fmt.Errorf("字段超出上限")
		}
		value := ""
		if err == nil {
			value = string(b)
		}
		a.post(func() {
			if !a.accept(g, c) || serial != a.detailSerial || a.state.Revision != rev || a.current() != e {
				return
			}
			if !slices.ContainsFunc(e.CustomFields, func(f r.CustomField) bool { return f.ID == fieldID && f.Preserve }) {
				return
			}
			if err != nil {
				a.status = "读取秘密字段失败：" + err.Error()
				return
			}
			if copyValue {
				a.pendingSecretCopy = value
			} else {
				a.showCustomSecret(customSecretKey(fieldID), value, time.Now())
			}
		})
	}()
}
