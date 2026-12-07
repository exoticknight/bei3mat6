package main

import (
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func isRevisionConflict(err error) bool {
	return err != nil && (errors.Is(err, s.ErrConflict) || strings.Contains(err.Error(), "revision conflict"))
}

func secretField(name string) uint16 {
	switch name {
	case "密码":
		return w.SecretPassword
	case "卡号":
		return w.SecretCardNumber
	case "安全码":
		return w.SecretCVV
	case "电话号码", "手机号码":
		return w.SecretPhone
	case "密钥":
		return w.SecretTOTP
	}
	return 0
}

func (a *application) evictSavedViews() {
	if a.worker == nil {
		return
	}
	for i, e := range a.entries {
		if !e.changed && !e.summaryOnly {
			s := &entry{summaryOnly: true, summaryDamaged: e.summaryDamaged, summarySubtitle: e.summarySubtitle, summaryKeywords: e.summaryKeywords}
			s.ID, s.Kind, s.Title, s.Favorite, s.Archived, s.Created, s.Updated, s.Used, s.Tags = e.ID, e.Kind, e.Title, e.Favorite, e.Archived, e.Created, e.Updated, e.Used, e.Tags
			if e.TrashedAt > 0 {
				s.TrashedAt = 1
			}
			if s.summaryDamaged {
				s.Title = "摘要损坏 · 可尝试打开详情"
			}
			initVariant(s)
			a.entries[i] = s
		}
	}
}
func (a *application) ensureCurrentView() {
	e := a.current()
	if e == nil || !e.summaryOnly || a.worker == nil || a.detailLoading || a.detailError != "" || a.draftSaving {
		return
	}
	a.detailLoading = true
	c, g, serial := a.worker, a.generation, a.detailSerial
	revision := a.state.Revision
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		v, err := readView(ctx, c, e, revision)
		a.post(func() {
			if !a.accept(g, c) || serial != a.detailSerial {
				return
			}
			a.detailLoading = false
			if err != nil {
				if isRevisionConflict(err) && (a.state.Revision != revision || a.draftSaving) {
					if a.win != nil {
						a.win.Invalidate()
					}
					return
				}
				a.status = "读取失败：" + err.Error()
				a.detailError = "暂时无法读取资料"
				return
			}
			if a.selected != e.ID {
				return
			}
			for i, item := range a.entries {
				if item.ID == e.ID {
					a.entries[i] = v
					break
				}
			}
		})
	}()
}
func (a *application) fetchSecret(e *entry, name string, copyValue bool) {
	if e == nil || a.worker == nil {
		return
	}
	if a.draftSaving {
		a.waitForDraft(func() { a.fetchSecret(e, name, copyValue) })
		return
	}
	id, check, err := entrySecretLocation(e)
	if err != nil {
		return
	}
	c, g, serial, revision := a.worker, a.generation, a.detailSerial, a.state.Revision
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		b, err := c.ProjectEntry(ctx, id, revision, w.ProjectSecret, secretField(name), check)
		defer clear(b)
		value := ""
		if err == nil && len(b) <= 65536 {
			value = string(b)
		} else if err == nil {
			err = fmt.Errorf("字段超出上限")
		}
		a.post(func() {
			if !a.accept(g, c) || serial != a.detailSerial || a.selected != e.ID {
				return
			}
			if err != nil {
				if isRevisionConflict(err) && a.state.Revision != revision {
					a.fetchSecret(e, name, copyValue)
					return
				}
				a.status = "读取失败：" + err.Error()
				return
			}
			if copyValue {
				if name == "电话号码" && e.Phone != nil {
					value = e.Phone.DialCode + " " + value
				}
				a.pendingSecretCopy = value
				return
			}
			if a.secretValues == nil {
				a.secretValues = map[string]string{}
				a.secretExpiry = map[string]time.Time{}
			}
			if a.shown == nil {
				a.shown = map[string]bool{}
			}
			a.secretValues[name] = value
			a.secretExpiry[name] = time.Now().Add(15 * time.Second)
			a.shown[name] = true
		})
	}()
}
func (a *application) ensureOTP(e *entry, now time.Time) {
	profile := e.digits + "/" + e.period + "/" + e.TOTP.Algorithm
	if profile != a.otpProfile {
		a.otpEnd = 0
		a.otpProfile = profile
	}
	if a.otpEnd > now.Unix() || a.otpLoading || a.worker == nil || a.draftSaving {
		return
	}
	id, check, err := entrySecretLocation(e)
	if err != nil {
		return
	}
	a.otpLoading = true
	c, g, serial, revision := a.worker, a.generation, a.detailSerial, a.state.Revision
	digits, _ := strconv.ParseUint(e.digits, 10, 32)
	period, _ := strconv.ParseUint(e.period, 10, 32)
	algorithm := e.TOTP.Algorithm
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if check != 0 {
			summary, err := c.SummaryByID(ctx, revision, id)
			if err != nil || summary.Damaged || uint64(summary.Updated) != check-1 {
				a.post(func() {
					if a.accept(g, c) && serial == a.detailSerial {
						a.otpLoading = false
						a.status = "草稿源已变化，无法显示动态码"
					}
				})
				return
			}
		}
		b, err := c.PreviewTOTP(ctx, id, revision, uint32(digits), uint32(period), algorithm, uint64(now.Unix()))
		defer clear(b)
		var current, next string
		var remaining uint32
		if err == nil {
			d := w.Decoder{Data: b}
			current, next = string(d.Bytes(8)), string(d.Bytes(8))
			remaining = d.U32()
			_ = d.U32()
			err = d.Done()
		}
		a.post(func() {
			if !a.accept(g, c) || serial != a.detailSerial || a.selected != e.ID {
				return
			}
			a.otpLoading = false
			if profile != a.otpProfile {
				return
			}
			if err != nil {
				if isRevisionConflict(err) && (a.state.Revision != revision || a.draftSaving) {
					if a.win != nil {
						a.win.Invalidate()
					}
					return
				}
				a.status = "读取动态口令失败"
				return
			}
			a.otpCurrent, a.otpNext, a.otpEnd = current, next, now.Unix()+int64(remaining)
		})
	}()
}

func entrySecretLocation(e *entry) (f.ID, uint64, error) {
	source, check := e.ID, uint64(0)
	if e.secretSource != "" {
		source, check = e.secretSource, uint64(e.sourceUpdated)+1
	}
	id, err := entryID(source)
	return id, check, err
}
