package main

import (
	"context"
	"fmt"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

type historySecretSpec struct {
	field uint16
	label string
}

func historySecretFieldsForKind(kind string) []historySecretSpec {
	switch kind {
	case "login":
		return []historySecretSpec{{wire.SecretPassword, "旧密码"}}
	case "card":
		return []historySecretSpec{{wire.SecretCardNumber, "旧卡号"}, {wire.SecretCVV, "旧安全码"}}
	case "phone":
		return []historySecretSpec{{wire.SecretPhone, "旧号码"}}
	case "totp":
		return []historySecretSpec{{wire.SecretTOTP, "旧密钥"}}
	default:
		return nil
	}
}

func (a *application) fetchHistorySecret(e *entry, index int, field uint16, copyAfter bool) {
	if a.worker == nil || e == nil {
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g, rev, serial := a.worker, a.generation, a.state.Revision, a.detailSerial
	key := fmt.Sprintf("%s#%d#%d", e.ID, index, field)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	go func() {
		defer cancel()
		raw, err := c.ReadHistorySecret(ctx, id, rev, index, field)
		val := string(raw)
		clear(raw)
		a.post(func() {
			if !a.accept(g, c) || a.detailSerial != serial || a.selected != e.ID {
				return
			}
			if !a.historyOpen && !copyAfter {
				return
			}
			if err != nil {
				a.status = "读取历史秘密失败：" + err.Error()
				return
			}
			if copyAfter {
				a.pendingSecretCopy = val
			} else {
				a.historySecretKey = key
				a.historySecretVal = val
				a.historySecretExp = time.Now().Add(15 * time.Second)
			}
			if a.win != nil {
				a.win.Invalidate()
			}
		})
	}()
}

func (a *application) readHistory(c *ui.Context, e *entry) {
	if len(e.History) == 0 {
		return
	}
	p := a.palette
	if a.historySecretKey != "" && !a.historySecretExp.IsZero() && c.Now().After(a.historySecretExp) {
		a.historySecretKey = ""
		a.historySecretVal = ""
		a.historySecretExp = time.Time{}
	}
	ui.Column(c.Key("entry-history")).Gap(10).AlignItems(ui.Stretch).Children(func() {
		toggleText := "展开历史"
		if a.historyOpen {
			toggleText = "收起历史"
		}
		svSectionHeader(c, "history", fmt.Sprintf("历史版本 (%d)", len(e.History)), func() {
			if svCompactButton(c, toggleText).Clicked() {
				a.historyOpen = !a.historyOpen
				if !a.historyOpen {
					a.historySecretKey = ""
					a.historySecretVal = ""
					a.historySecretExp = time.Time{}
				}
			}
		})
		if !a.historyOpen {
			return
		}
		specs := historySecretFieldsForKind(e.Kind)
		for i := range e.History {
			idx := i
			snap := e.History[idx]
			ui.Column(c.Key(fmt.Sprintf("hist-%d", idx))).Padding(12, 14).Gap(8).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Stretch).Children(func() {
				ts := time.UnixMilli(snap.SavedAt).Local().Format("2006-01-02 15:04")
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					svBadge(c, fmt.Sprintf("#%d", idx+1), p.muted, p.surface, p.line)
					ui.Text(c, snap.Title).FontSize(13).Bold().Grow(1).SingleLine()
					ui.Text(c, ts).FontSize(11).TextColor(p.tertiary).SingleLine()
					if e.TrashedAt == 0 && !e.changed && svCompactButton(c.Key(fmt.Sprintf("restore-hist-%d", idx)), "回滚到此版本").Clicked() {
						a.confirmRestoreHistory = true
						a.confirmRestoreHistoryIdx = idx
					}
				})
				summary := historySummaryText(e.Kind, snap)
				if summary != "" {
					ui.Text(c, summary).FontSize(12).TextColor(p.muted)
				}
				if a.worker != nil && len(specs) > 0 {
					divider(c)
					for _, spec := range specs {
						sp := spec
						key := fmt.Sprintf("%s#%d#%d", e.ID, idx, sp.field)
						shown := a.historySecretKey == key
						ui.Row(c.Key(fmt.Sprintf("hist-sec-%d-%d", idx, sp.field))).Gap(10).AlignItems(ui.Center).Children(func() {
							ui.Text(c, sp.label).Width(72).FontSize(12).TextColor(p.muted).Shrink(0)
							valText := "••••••••••••"
							if shown {
								if a.historySecretVal == "" {
									valText = "（空）"
								} else {
									valText = a.historySecretVal
								}
							}
							t := ui.Text(c, valText).FontSize(13).Grow(1).MinWidth(0)
							if shown && a.historySecretVal != "" {
								t.Selectable()
							} else if shown {
								t.TextColor(p.tertiary)
							}
							eyeIcon, eyeLabel := "eye", "查看"+sp.label
							if shown {
								eyeIcon, eyeLabel = "eye-off", "隐藏"+sp.label
							}
							if iconButton(c, eyeIcon, eyeLabel).Key(fmt.Sprintf("reveal-hist-%d-%d", idx, sp.field)).Clicked() {
								if shown {
									a.historySecretKey = ""
									a.historySecretVal = ""
									a.historySecretExp = time.Time{}
								} else {
									a.fetchHistorySecret(e, idx, sp.field, false)
								}
							}
							a.svCopyButton(c, fmt.Sprintf("hist-copy-%d-%d", idx, sp.field), "复制"+sp.label, func() {
								a.fetchHistorySecret(e, idx, sp.field, true)
							})
						})
					}
				}
			})
		}
	})
}

func historySummaryText(kind string, snap r.HistorySnapshot) string {
	switch kind {
	case "login":
		if snap.Login != nil {
			return fmt.Sprintf("账号：%s · 网站：%s", snap.Login.Username, snap.Login.URL)
		}
	case "text":
		if snap.Text != nil {
			runes := []rune(snap.Text.Body)
			if len(runes) > 36 {
				return "正文：" + string(runes[:36]) + "…"
			}
			return "正文：" + snap.Text.Body
		}
	case "totp":
		if snap.TOTP != nil {
			return fmt.Sprintf("服务：%s · 账号：%s", snap.TOTP.Provider, snap.TOTP.Account)
		}
	case "card":
		if snap.Card != nil {
			return fmt.Sprintf("发卡行：%s · 持卡人：%s · 有效期：%s", snap.Card.Issuer, snap.Card.Holder, snap.Card.Expiry)
		}
	case "phone":
		if snap.Phone != nil {
			return fmt.Sprintf("区号：%s · 运营商：%s", snap.Phone.DialCode, snap.Phone.Carrier)
		}
	}
	return ""
}
