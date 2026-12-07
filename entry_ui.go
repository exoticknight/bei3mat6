package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"bei3mat6.mygo/internal/generator"
	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

var entryKinds = []string{"login", "text", "totp", "card", "phone"}

func kindName(kind string) string {
	return map[string]string{"login": "密码", "text": "文本", "totp": "动态口令", "card": "银行卡", "phone": "电话"}[kind]
}
func entryID(s string) (id f.ID, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return id, fmt.Errorf("无效条目 ID")
	}
	copy(id[:], b)
	return
}
func newEntry(kind string) (*entry, error) {
	var id f.ID
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	e := &entry{Entry: r.Entry{ID: hex.EncodeToString(id[:]), Kind: kind, Title: "新的" + kindName(kind), Created: now, Updated: now}, digits: "6", period: "30", changed: true}
	switch kind {
	case "login":
		e.Login = &r.Login{}
	case "text":
		e.Text = &r.Text{}
	case "totp":
		e.TOTP = &r.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}
	case "card":
		e.Card = &r.Card{}
	case "phone":
		e.Phone = &r.Phone{}
	default:
		return nil, fmt.Errorf("未知条目类型")
	}
	return e, nil
}
func entrySummaryIndex(e *entry) (subtitle, keywords string) {
	if e.summaryOnly {
		return e.summarySubtitle, e.summaryKeywords
	}
	return r.SummaryIndex(e.Entry)
}

func entrySubtitle(e *entry) string {
	if sub, _ := entrySummaryIndex(e); sub != "" {
		return sub
	}
	if len(e.Tags) > 0 {
		limit := min(2, len(e.Tags))
		parts := make([]string, limit)
		for i := 0; i < limit; i++ {
			parts[i] = "#" + e.Tags[i]
		}
		return strings.Join(parts, " ")
	}
	return ""
}
func entrySearch(e *entry) string {
	switch e.Kind {
	case "login":
		return e.Login.URL
	case "text":
		return e.Text.Body
	case "totp":
		return e.TOTP.Provider + " " + e.TOTP.URL
	case "card":
		return e.Card.Holder
	case "phone":
		return e.Phone.Country + " " + e.Phone.Number
	default:
		return ""
	}
}

func normalizeTOTPSecret(raw string) string {
	cleaned := strings.Join(strings.Fields(raw), "")
	cleaned = strings.ToUpper(cleaned)
	return strings.TrimRight(cleaned, "=")
}

// prepareEntry copies variant data before asynchronous work, preserving raw
// form values and the dirty state when validation fails.
func prepareEntry(e *entry) (r.Entry, []byte, error) {
	if e.summaryOnly {
		return e.Entry, nil, fmt.Errorf("请先读取当前资料再编辑")
	}
	v := e.Entry
	if e.Login != nil {
		x := *e.Login
		v.Login = &x
	}
	if e.Text != nil {
		x := *e.Text
		v.Text = &x
	}
	if e.Card != nil {
		x := *e.Card
		v.Card = &x
	}
	if e.Phone != nil {
		x := *e.Phone
		v.Phone = &x
	}
	v.Links = append([]string(nil), e.Links...)
	v.Attachments = append([]string(nil), e.Attachments...)
	v.CustomFields = append([]r.CustomField(nil), e.CustomFields...)
	v.Tags = append([]string(nil), e.Tags...)
	v.URLs = append([]r.URLRule(nil), e.URLs...)
	v.History = append([]r.HistorySnapshot(nil), e.History...)
	if e.TOTP != nil {
		x := *e.TOTP
		v.TOTP = &x
		digits, err := strconv.ParseUint(e.digits, 10, 32)
		if err != nil || (digits != 6 && digits != 8) {
			return v, nil, fmt.Errorf("验证码位数须为 6 或 8")
		}
		period, err := strconv.ParseUint(e.period, 10, 32)
		if err != nil || period < 1 || period > 86400 {
			return v, nil, fmt.Errorf("验证码周期须为 1–86400 秒")
		}
		x.Digits, x.Period = uint32(digits), uint32(period)
	}
	id, err := entryID(e.ID)
	if err != nil {
		return v, nil, err
	}
	for i, cf := range v.CustomFields {
		if strings.TrimSpace(cf.Name) == "" || len(cf.Name) > 128 {
			return v, nil, fmt.Errorf("自定义字段 %d 名称不能为空且不超过 128 字节", i+1)
		}
		if len(cf.Value) > 65536 {
			return v, nil, fmt.Errorf("自定义字段 %d 内容不能超过 64 KiB", i+1)
		}
	}
	if len(v.URLs) > 32 {
		return v, nil, fmt.Errorf("匹配网址不能超过 32 条")
	}
	for i, u := range v.URLs {
		if strings.TrimSpace(u.Value) == "" || len(u.Value) > 2048 {
			return v, nil, fmt.Errorf("匹配网址 %d 不能为空且不超过 2048 字节", i+1)
		}
	}
	if v.TOTP != nil && e.keepSecrets&wire.SecretTOTP == 0 {
		t := v.TOTP
		t.Secret = normalizeTOTPSecret(t.Secret)
		_, b32Err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(t.Secret)
		if (t.Algorithm != "SHA1" && t.Algorithm != "SHA256" && t.Algorithm != "SHA512") || len(t.Secret) == 0 || len(t.Secret) > 4096 || b32Err != nil {
			return v, nil, fmt.Errorf("字段格式或长度无效；验证码请检查 Base32 密钥和算法")
		}
	}
	if e.needsEntryMerge() {
		b, err := r.EncodePatch(v)
		if err != nil {
			return v, nil, fmt.Errorf("字段格式或长度无效；请检查标题、备注与字段长度")
		}
		return v, b, nil
	}
	if err = v.Validate(id); err != nil {
		return v, nil, fmt.Errorf("字段格式或长度无效；验证码请检查 Base32 密钥和算法")
	}
	b, err := r.Encode(v)
	return v, b, err
}
func (a *application) area(c *ui.Context, e *entry, name string, value *string) {
	label(c, name)
	if svTextArea(c.Key(name), value).Label("编辑" + name).Changed() {
		a.touch(e)
	}
}
func (a *application) editor(c *ui.Context, e *entry) {
	p := a.palette
	if e.Kind == "totp" {
		a.totpCodeView(c, e)
	}
	var baseTrailing func()
	if e.Kind == "totp" {
		baseTrailing = func() { a.totpImportMenu(c, e) }
	}
	svFormSection(c, p, kindIcon(e.Kind), "基础信息", baseTrailing, func() {
		if e.Kind == "totp" {
			a.totpImportPanel(c, e)
		}
		ui.Column(c).Gap(7).AlignItems(ui.Stretch).Children(func() {
			label(c, "标题")
			if svInput(c, &e.Title).Label("编辑标题").Changed() {
				a.touch(e)
			}
		})
		switch e.Kind {
		case "login":
			a.fieldHint(c, e, "账号", "显示在列表摘要", &e.Login.Username, false)
			a.field(c, e, "密码", &e.Login.Password, true)
			a.svPasswordStrength(c, e.Login.Password, 12)
			ui.Row(c).Gap(8).Children(func() {
				if svCompactButton(c, "快速填入密码").Label("生成密码").Tooltip("按当前规则生成并填入随机密码").Clicked() {
					opt, err := a.currentPasswordOptions()
					if err != nil {
						a.status = "随机生成失败：" + err.Error()
						return
					}
					val, err := generator.GeneratePassword(opt)
					if err != nil {
						a.status = "随机生成失败：" + err.Error()
						return
					}
					a.recordGenerated("密码", val)
					e.Login.Password = val
					e.keepSecrets &^= wire.SecretPassword
					a.touch(e)
				}
				if svCompactButton(c, "密码生成器").Label("生成器设置").Clicked() {
					a.ensureGeneratorInit()
					a.gen.lastKind, a.gen.lastValue, a.gen.status = "", "", ""
					a.gen.open = true
				}
			})
			if a.gen.open {
				a.generatorPanel(c, e)
			}
			a.fieldHint(c, e, "网站", "可搜索 · 无账号时显示", &e.Login.URL, false)
		case "text":
			a.area(c, e, "正文", &e.Text.Body)
		case "totp":
			a.fieldHint(c, e, "服务", "显示在列表摘要", &e.TOTP.Provider, false)
			a.fieldHint(c, e, "账号", "显示在列表摘要", &e.TOTP.Account, false)
			a.field(c, e, "密钥", &e.TOTP.Secret, true)
			ui.Collapsible(c, "高级参数（算法、位数、周期与网址）", &a.entryAdvanced, func() {
				ui.Column(c).Gap(10).Padding(8, 0).AlignItems(ui.Stretch).Children(func() {
					label(c, "算法")
					if svSelect(c, &e.TOTP.Algorithm, []string{"SHA1", "SHA256", "SHA512"}).Label("算法").Changed() {
						a.touch(e)
					}
					ui.Row(c).Gap(12).AlignItems(ui.Start).Children(func() {
						ui.Column(c).Grow(1).MinWidth(0).AlignItems(ui.Stretch).Children(func() {
							a.field(c, e, "位数", &e.digits, false)
						})
						ui.Column(c).Grow(1).MinWidth(0).AlignItems(ui.Stretch).Children(func() {
							a.field(c, e, "周期（秒）", &e.period, false)
						})
					})
					a.field(c, e, "服务网址", &e.TOTP.URL, false)
					a.field(c, e, "图标网址", &e.TOTP.IconURL, false)
				})
			})
		case "card":
			a.fieldHint(c, e, "发卡行", "显示在列表摘要", &e.Card.Issuer, false)
			a.field(c, e, "持卡人", &e.Card.Holder, false)
			a.field(c, e, "卡号", &e.Card.Number, true)
			ui.Row(c).Gap(12).AlignItems(ui.Start).Children(func() {
				ui.Column(c).Grow(1).MinWidth(0).AlignItems(ui.Stretch).Children(func() {
					a.field(c, e, "有效期", &e.Card.Expiry, false)
				})
				ui.Column(c).Grow(1).MinWidth(0).AlignItems(ui.Stretch).Children(func() {
					a.field(c, e, "安全码", &e.Card.CVV, true)
				})
			})
		case "phone":
			a.field(c, e, "国家/地区", &e.Phone.Country, false)
			ui.Row(c).Gap(12).AlignItems(ui.Start).Children(func() {
				ui.Column(c).Width(140).Shrink(0).AlignItems(ui.Stretch).Children(func() {
					a.field(c, e, "国际区号", &e.Phone.DialCode, false)
				})
				ui.Column(c).Grow(1).MinWidth(0).AlignItems(ui.Stretch).Children(func() {
					a.field(c, e, "电话号码", &e.Phone.Number, true)
				})
			})
			a.fieldHint(c, e, "运营商", "显示在列表摘要", &e.Phone.Carrier, false)
		}
	})
	if e.Kind == "login" {
		a.urlRulesEditor(c, e)
	}
	a.extensionsEditor(c, e)
	a.linksEditor(c, e)
	svFormSection(c, p, "file-text", "备注", nil, func() {
		if svTextArea(c.Key("备注"), &e.Notes).Placeholder("添加补充说明或恢复提示…").Label("编辑备注").Changed() {
			a.touch(e)
		}
	})
	if len(e.Attachments) > 0 {
		svFormSection(c, p, "paperclip", fmt.Sprintf("附件 (%d)", len(e.Attachments)), nil, func() {
			ui.Column(c).Gap(6).AlignItems(ui.Stretch).Children(func() {
				for _, hexID := range e.Attachments {
					name := displayAttachmentName(e.AttachmentNames[hexID])
					if name == "" {
						name = "附件 " + shortID(hexID)
					}
					sizeText := ""
					if sz, ok := a.attach.sizes[hexID]; ok {
						sizeText = " · " + formatBytes(sz)
					}
					ui.Row(c.Key("edit-att-"+hexID)).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.Box(c).TextColor(p.muted).Children(func() { nativeIcon(c, "paperclip", 13) })
						ui.Text(c, name+sizeText).FontSize(13).TextColor(p.ink).Grow(1).SingleLine()
					})
				}
				ui.Text(c, "保存或退出编辑后，可在详情页添加、预览或移除附件。").FontSize(12).TextColor(p.tertiary)
			})
		})
	}
}

func (a *application) totpCodeView(c *ui.Context, e *entry) {
	p := a.palette
	v := *e.TOTP
	digits, err1 := strconv.ParseUint(e.digits, 10, 32)
	period, err2 := strconv.ParseUint(e.period, 10, 32)
	if err1 != nil || err2 != nil {
		ui.Column(c).Padding(16, 18).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Stretch).Children(func() {
			ui.Text(c, "填好密钥、位数和周期后，此处将实时显示动态码。").FontSize(13).TextColor(p.muted)
		})
		return
	}
	v.Digits, v.Period = uint32(digits), uint32(period)
	if e.keepSecrets&wire.SecretTOTP == 0 {
		v.Secret = normalizeTOTPSecret(v.Secret)
		if v.Secret == "" {
			ui.Column(c).Padding(16, 18).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Stretch).Children(func() {
				ui.Text(c, "填写 Base32 密钥（支持空格或小写）或扫描二维码后，此处将实时显示动态码。").FontSize(13).TextColor(p.muted)
			})
			return
		}
	}
	var code, nextCode string
	var remaining uint32
	var err error
	if e.keepSecrets&wire.SecretTOTP != 0 && a.worker != nil {
		a.ensureOTP(e, c.Now())
		if a.otpEnd <= c.Now().Unix() {
			ui.Row(c).Padding(18, 20).Gap(10).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Center).Children(func() {
				ui.Spinner(c).Size(20, 20)
				ui.Text(c, "正在隔离进程中计算动态口令…").FontSize(13).TextColor(p.muted)
			})
			return
		}
		code, nextCode = a.otpCurrent, a.otpNext
		remaining = uint32(a.otpEnd - c.Now().Unix())
	} else {
		code, remaining, err = otpservice.Code(v, c.Now())
	}
	if err != nil {
		a.svBanner(c, statusError, "验证码参数无效，请检查 Base32 密钥、算法、位数和周期。", "", nil)
		return
	}

	urgent := remaining <= 5
	tone := p.ink
	if urgent {
		tone = p.warning
	}
	ui.Column(c).Label("动态口令卡").Padding(18, 20).Gap(8).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Stretch).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			label(c, "当前口令")
			if urgent {
				svBadge(c, "即将更新", p.warning, p.warningBG, p.warningBorder)
			}
			ui.Box(c).Grow(1)
			svBadge(c, fmt.Sprintf("%s · %d位 · %d秒", v.Algorithm, v.Digits, v.Period), p.muted, p.surface, p.line)
		})
		ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Text(c, formatCode(code)).FontSize(36).Bold().TextColor(tone)
			a.svCopyButton(c, "totp-now-"+e.ID, "复制动态码", func() { a.copy(c, code) })
			ui.Box(c).Grow(1)
			ui.Box(c).Size(56, 56).Label(fmt.Sprintf("%d 秒后更新", remaining)).Draw(func(painter *ui.Painter, r ui.Rect) {
				painter.Stroke(ui.Rect{X: r.X + 3, Y: r.Y + 3, W: r.W - 6, H: r.H - 6}, p.line, 25, 3)
				var path ui.Path
				for i := 0; i <= 72; i++ {
					angle := -math.Pi/2 + 2*math.Pi*float64(remaining)/float64(v.Period)*float64(i)/72
					x := r.X + r.W/2 + float32(math.Cos(angle))*25
					y := r.Y + r.H/2 + float32(math.Sin(angle))*25
					if i == 0 {
						path.MoveTo(x, y)
					} else {
						path.LineTo(x, y)
					}
				}
				ring := p.accent
				if urgent {
					ring = p.warning
				}
				painter.StrokePath(&path, 3, ring)
			}).Children(func() {
				ui.Column(c).Fill().AlignItems(ui.Center).Justify(ui.Center).Children(func() {
					ui.Text(c, fmt.Sprint(remaining)).FontSize(16).Bold().TextColor(tone)
					ui.Text(c, "秒").FontSize(10).TextColor(p.muted)
				})
			})
		})
		divider(c)
		ui.Row(c).Height(32).Gap(10).AlignItems(ui.Center).Children(func() {
			if urgent {
				next := nextCode
				var err error
				if next == "" {
					next, _, err = otpservice.Code(v, c.Now().Add(time.Duration(remaining)*time.Second))
				}
				if err == nil {
					ui.Text(c, "下一组").FontSize(12).TextColor(p.muted)
					ui.Text(c, formatCode(next)).FontSize(15).Bold().TextColor(p.muted)
					ui.Text(c, fmt.Sprintf("%d 秒后可用", remaining)).FontSize(11).TextColor(p.tertiary)
					a.svCopyButton(c, "totp-next-"+e.ID, "复制下一组口令", func() {
						a.copy(c, next)
						a.notify(statusSuccess, fmt.Sprintf("已复制下一组，%d 秒后可用", remaining))
					})
				}
			} else {
				ui.Text(c, fmt.Sprintf("下一组将在 %d 秒后生成", remaining)).FontSize(12).TextColor(p.tertiary)
			}
		})
	})
}
func formatCode(code string) string {
	if len(code) > 4 {
		mid := len(code) / 2
		return code[:mid] + " " + code[mid:]
	}
	return code
}

func (e *entry) needsEntryMerge() bool {
	return e.keepSecrets != 0 || e.savedStamp != ""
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
