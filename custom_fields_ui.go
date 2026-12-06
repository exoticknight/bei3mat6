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
	divider(c)
	ui.Column(c).Gap(10).AlignItems(ui.Stretch).Children(func() {
		label(c, "自定义字段")
		var action int
		index := -1
		for i := range e.CustomFields {
			f := &e.CustomFields[i]
			slot := strconv.Itoa(i + 1)
			ui.Column(c.Key(f.ID)).Gap(7).Padding(10).Border(1, a.palette.line).Radius(6).AlignItems(ui.Stretch).Children(func() {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					label(c, fieldKinds[slices.Index(fieldCodes, f.Kind)])
					if svInput(c, &f.Name).Placeholder("字段名称").Label("字段 " + slot + " 名称").Grow(1).MinWidth(0).Changed() {
						a.touch(e)
					}
					if svCompactButton(c, "↑").Label("上移字段 " + slot).Disabled(i == 0).Clicked() {
						index, action = i, -1
					}
					if svCompactButton(c, "↓").Label("下移字段 " + slot).Disabled(i == len(e.CustomFields)-1).Clicked() {
						index, action = i, 1
					}
					if svCompactButton(c, "移除").Label("删除字段 " + slot).Clicked() {
						index, action = i, 2
					}
				})
				switch f.Kind {
				case "secret":
					a.customSecretEditor(c, e, f, slot)
				case "boolean":
					checked := f.Value == "true"
					label := "字段 " + slot + " 已启用"
					if ui.Checkbox(c, &checked, label).Label(label).Changed() {
						// The checkbox also receives native clicks between frames.
						// Derive the new value from the persisted form state.
						f.Value = strconv.FormatBool(f.Value != "true")
						a.touch(e)
					}
				default:
					if svInput(c, &f.Value).Label("字段 " + slot + " 的值").Changed() {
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
				f := r.CustomField{ID: fmt.Sprintf("%x", id), Name: fieldKinds[kind], Kind: fieldCodes[kind]}
				if f.Kind == "boolean" {
					f.Value = "false"
				}
				e.CustomFields = append(e.CustomFields, f)
				a.customChanged(e)
			}
		})
		divider(c)
		label(c, "标签")
		for i, tag := range e.Tags {
			ui.Row(c.Key(tag)).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, tag).Grow(1)
				if iconButton(c, "close", "移除标签 "+tag).Clicked() {
					e.Tags = slices.Delete(e.Tags, i, i+1)
					a.touch(e)
				}
			})
			// Widgets invoke callbacks during traversal. Stop after changing the slice.
			if i >= len(e.Tags) || e.Tags[i] != tag {
				break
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
			svSectionHeader(c, "tag", "标签", nil)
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
						a.filter = "全部条目"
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
					ui.Text(c, f.Name).Width(96).FontSize(12).TextColor(p.muted).SingleLine()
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
		input := ui.TextInput(c.Key("secret-val-"+f.ID), bound).Placeholder(placeholder).Label("字段 "+slot+" 的秘密").Grow(1).MinWidth(0).Padding(10, 12)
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
		if iconButton(c, "copy", "复制秘密字段 "+slot).Disabled(!present).Clicked() {
			if f.Preserve {
				a.fetchCustomSecret(e, f.ID, true)
			} else {
				a.copy(c, f.Value)
			}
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
