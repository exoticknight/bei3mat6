package main

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bei3mat6.mygo/internal/qrotp"
	r "bei3mat6.mygo/internal/recordcodec"
	"bei3mat6.mygo/internal/sandbox"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

type qrState struct {
	entryID string
	bitmap  *ui.Bitmap
	expiry  time.Time
	loading bool
	err     string

	decoded      *r.TOTP
	decodeExpiry time.Time
	decoding     bool
	decodeCancel context.CancelFunc
	decodeErr    string
	uriInputOpen bool
	uriDraft     string
}

func (a *application) clearQRState() {
	a.qr.entryID = ""
	a.qr.bitmap = nil
	a.qr.expiry = time.Time{}
	a.qr.loading = false
	a.qr.err = ""
	a.resetQRDecode()
	a.qr.decoding = false
	if a.qr.decodeCancel != nil {
		a.qr.decodeCancel()
		a.qr.decodeCancel = nil
	}
}

// A new acquisition invalidates the previous result before any source read.
func (a *application) resetQRDecode() {
	if a.qr.decoded != nil {
		*a.qr.decoded = r.TOTP{}
		a.qr.decoded = nil
	}
	a.qr.decodeExpiry = time.Time{}
	a.qr.decodeErr = ""
	a.qr.uriInputOpen = false
	a.qr.uriDraft = ""
}

func (a *application) showTOTPQR(e *entry) {
	if !a.ready || e == nil || e.TOTP == nil || a.qr.loading {
		return
	}
	if a.waitForDraft(func() { a.showTOTPQR(e) }) {
		return
	}
	a.clearQRState()
	a.qr.entryID = e.ID
	if e.keepSecrets&wire.SecretTOTP == 0 || a.worker == nil {
		a.renderTOTPQRFromValue(e.ID, *e.TOTP)
		return
	}
	id, err := entryID(e.ID)
	if err != nil {
		a.qr.err = err.Error()
		return
	}
	a.qr.loading = true
	base := *e.TOTP
	c, g, rev, serial := a.worker, a.generation, a.state.Revision, a.detailSerial
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	go func() {
		defer cancel()
		raw, err := c.ProjectEntry(ctx, id, rev, wire.ProjectSecret, wire.SecretTOTP, 0)
		secret := string(raw)
		clear(raw)
		a.post(func() {
			if !a.accept(g, c) || a.detailSerial != serial || a.selected != e.ID {
				return
			}
			a.qr.loading = false
			if err != nil {
				a.qr.err = "读取 TOTP 密钥失败：" + err.Error()
				return
			}
			base.Secret = secret
			a.renderTOTPQRFromValue(e.ID, base)
			if a.win != nil {
				a.win.Invalidate()
			}
		})
	}()
}

func (a *application) renderTOTPQRFromValue(entryHex string, t r.TOTP) {
	uri, err := qrotp.BuildOTPAuthURI(t)
	if err != nil {
		a.qr.err = err.Error()
		return
	}
	img, err := qrotp.EncodeQRImage(uri, 220)
	if err != nil {
		a.qr.err = "生成二维码失败：" + err.Error()
		return
	}
	a.qr.entryID = entryHex
	a.qr.bitmap = ui.NewBitmap(img)
	a.qr.expiry = time.Now().Add(30 * time.Second)
	a.qr.err = ""
	a.notify(statusInfo, "已生成动态口令二维码（30 秒后自动隐藏）")
}

func (a *application) pickQRImageForTOTP(e *entry) {
	a.pickQRImageWithOptions(e, "", "")
}

func (a *application) pickQRImageWithOptions(e *entry, fixture, button string) {
	if a.busy || a.dialogOpen || a.qr.decoding || !a.ready || e == nil || e.Kind != "totp" {
		return
	}
	a.resetQRDecode()
	a.qr.entryID = e.ID
	g := a.generation
	targetID := e.ID
	a.dialogOpen = true
	a.status = "请选择包含动态口令二维码的图片…"
	go func() {
		options := mygo.OpenDialogOptions{Parent: a.win, Title: "选择 TOTP 二维码图片", ButtonLabel: button}
		if fixture != "" {
			options.DefaultPath = filepath.Dir(fixture)
		}
		paths, err := mygo.Dialog.Open(options)
		var raw []byte
		var readErr error
		var cancelled bool
		if err == nil {
			if len(paths) == 0 || paths[0] == "" {
				cancelled = true
			} else {
				absPath, absErr := filepath.Abs(paths[0])
				if absErr != nil || strings.HasPrefix(absPath, `\\`) {
					readErr = fmt.Errorf("请选择本地普通图片文件")
				} else if info, stErr := os.Lstat(absPath); stErr != nil || !info.Mode().IsRegular() {
					readErr = fmt.Errorf("只支持本地普通图片文件")
				} else if f, openErr := os.Open(absPath); openErr != nil {
					readErr = fmt.Errorf("无法打开图片：%w", openErr)
				} else {
					raw, readErr = io.ReadAll(io.LimitReader(f, (16<<20)+1))
					f.Close()
					if readErr == nil && (len(raw) == 0 || len(raw) > 16<<20) {
						clear(raw)
						raw = nil
						readErr = fmt.Errorf("图片大小须在 1 字节至 16 MiB 之间")
					}
				}
			}
		}
		a.post(func() {
			if g != a.generation || !a.ready {
				clear(raw)
				return
			}
			a.dialogOpen = false
			if err != nil {
				clear(raw)
				a.status = "选择图片失败：" + err.Error()
				return
			}
			if cancelled {
				a.status = "已取消选择二维码图片"
				return
			}
			if readErr != nil {
				clear(raw)
				a.qr.decodeErr = readErr.Error()
				a.status = readErr.Error()
				return
			}
			cur := a.current()
			if cur == nil || cur.ID != targetID {
				clear(raw)
				return
			}
			a.decodeQRBytesForTOTP(cur, raw)
		})
	}()
}

func (a *application) decodeClipboardQRForTOTP(e *entry, readImage func() ([]byte, error)) {
	if a.busy || a.dialogOpen || a.qr.decoding || !a.ready || e == nil || e.Kind != "totp" {
		return
	}
	a.resetQRDecode()
	a.qr.entryID = e.ID
	encodedImage, err := readImage()
	if err != nil {
		a.qr.decodeErr = err.Error()
		a.status = err.Error()
		return
	}
	a.decodeQRBytesForTOTP(e, encodedImage)
}

func (a *application) decodeQRBytesForTOTP(e *entry, encodedImage []byte) {
	if !a.ready || e == nil || e.Kind != "totp" || a.qr.decoding {
		clear(encodedImage)
		return
	}
	a.qr.entryID = e.ID
	a.qr.decoding = true
	a.resetQRDecode()
	c, g, serial := a.worker, a.generation, a.detailSerial
	parser := parserFor(a.workerPath)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	a.qr.decodeCancel = cancel
	go func() {
		defer cancel()
		defer clear(encodedImage)
		parsed, err := decodeTOTPImage(ctx, parser, encodedImage)
		deliver := func() {
			if !a.accept(g, c) || a.detailSerial != serial || a.selected != e.ID {
				parsed = r.TOTP{}
				return
			}
			a.qr.decoding = false
			a.qr.decodeCancel = nil
			if err != nil {
				parsed = r.TOTP{}
				if errors.Is(err, sandbox.ErrRejected) {
					a.qr.decodeErr = "未识别到有效的动态口令二维码，请检查所选图片"
				} else {
					a.qr.decodeErr = "二维码识别失败：" + err.Error()
				}
				a.status = a.qr.decodeErr
				return
			}
			a.qr.entryID = e.ID
			a.qr.decoded = &parsed
			a.qr.decodeExpiry = time.Now().Add(60 * time.Second)
			a.status = "已在无钥隔离沙箱识别二维码，请确认后采纳（60 秒后自动清除）"
			if a.win != nil {
				a.win.Invalidate()
			}
		}
		a.post(deliver)
	}()
}

func decodeTOTPImage(ctx context.Context, parser sandbox.Parser, encodedImage []byte) (r.TOTP, error) {
	out, err := parser.Convert(ctx, "import-qr-otpauth", nil, encodedImage)
	defer clear(out)
	var parsed r.TOTP
	if err == nil {
		err = json.Unmarshal(out, &parsed)
	}
	return parsed, err
}

func (a *application) renderDecodedTOTPPreview(c *ui.Context, d *r.TOTP, remainingSec int, actions func()) {
	p := a.palette
	ui.Column(c).Padding(12, 14).Gap(10).Radius(svRadiusControl).Border(1, p.infoBorder).Background(p.surface).AlignItems(ui.Stretch).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).TextColor(p.success).Children(func() { nativeIcon(c, "shield-check", 15) })
			ui.Text(c, "已识别动态口令").FontSize(13).Bold().Grow(1)
			svBadge(c, fmt.Sprintf("%s · %d位 · %d秒", d.Algorithm, d.Digits, d.Period), p.muted, p.alternate, p.line)
			if remainingSec > 0 {
				svBadge(c, fmt.Sprintf("%d 秒后清除", remainingSec), p.warning, p.warningBG, p.warningBorder)
			}
		})
		ui.Row(c).Gap(16).Wrap().Children(func() {
			provider := d.Provider
			if provider == "" {
				provider = "未填写"
			}
			account := d.Account
			if account == "" {
				account = "未填写"
			}
			ui.Text(c, "服务："+provider).FontSize(12).TextColor(p.muted)
			ui.Text(c, "账号："+account).FontSize(12).TextColor(p.muted)
		})
		if actions != nil {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(actions)
		}
	})
}

func (a *application) totpQRReadSection(c *ui.Context, e *entry) {
	if e == nil || e.Kind != "totp" || e.TOTP == nil {
		return
	}
	p := a.palette
	showing := a.qr.entryID == e.ID && a.qr.bitmap != nil
	svFormSection(c.Key("totp-qr-read"), p, "qr-code", "二维码迁移", func() {
		if showing {
			if svCompactButton(c, "隐藏二维码").Clicked() {
				a.clearQRState()
			}
		} else {
			if svCompactButton(c, "显示二维码").Disabled(a.qr.loading).Clicked() {
				a.showTOTPQR(e)
			}
		}
	}, func() {
		if a.qr.entryID != e.ID {
			ui.Text(c, "可临时生成二维码供其他认证器扫码导入，30 秒或锁库后自动清除。").FontSize(12).TextColor(p.tertiary)
			return
		}
		if a.qr.loading {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Spinner(c).Size(16, 16)
				ui.Text(c, "正在生成二维码…").FontSize(12).TextColor(p.muted)
			})
		} else if a.qr.err != "" {
			a.svBanner(c, statusError, a.qr.err, "重试", func() {
				a.showTOTPQR(e)
			})
		} else if a.qr.bitmap != nil {
			rem := max(1, int(time.Until(a.qr.expiry).Seconds()+0.9))
			ui.Column(c).Gap(10).AlignItems(ui.Start).Children(func() {
				// White quiet zone ensures reliable mobile QR scanning in dark mode.
				ui.Box(c).Padding(12).Radius(svRadiusControl).Background(ui.Hex("#FFFFFF")).Border(1, p.line).Children(func() {
					ui.Image(c, a.qr.bitmap).MaxWidth(220).MaxHeight(220)
				})
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					svBadge(c, fmt.Sprintf("%d 秒后自动隐藏", rem), p.warning, p.warningBG, p.warningBorder)
					ui.Text(c, "请勿在公共场合展示，锁库后立即清除。").FontSize(12).TextColor(p.muted)
				})
			})
		}
	})
}

func (a *application) adoptTOTPQR(e *entry) {
	d := a.qr.decoded
	if !a.ready || !a.editing || e == nil || e.TOTP == nil || e.ID != a.selected || e.ID != a.qr.entryID || d == nil {
		return
	}
	if !time.Now().Before(a.qr.decodeExpiry) {
		a.clearQRState()
		a.notify(statusWarn, "二维码识别结果已过期，请重新识别")
		return
	}
	if d.Provider != "" {
		e.TOTP.Provider = d.Provider
	}
	if d.Account != "" {
		e.TOTP.Account = d.Account
	}
	e.TOTP.Secret, e.TOTP.Algorithm = d.Secret, d.Algorithm
	e.TOTP.Digits, e.TOTP.Period = d.Digits, d.Period
	e.digits, e.period = fmt.Sprint(d.Digits), fmt.Sprint(d.Period)
	e.keepSecrets &^= wire.SecretTOTP
	a.touch(e)
	a.clearQRState()
	a.notify(statusSuccess, "已采纳动态口令参数")
}

// extractOTPAuthURI locates an otpauth://totp/... URI inside arbitrary text.
func extractOTPAuthURI(text string) string {
	lower := strings.ToLower(text)
	idx := strings.Index(lower, "otpauth://totp/")
	if idx < 0 {
		return ""
	}
	rest := text[idx:]
	end := strings.IndexAny(rest, " \t\r\n\"'<>()[]")
	if end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimRight(rest, ".,;")
}

func (a *application) openOTPAuthURIInput(e *entry) {
	if a.busy || a.dialogOpen || a.qr.decoding || !a.ready || e == nil || e.Kind != "totp" {
		return
	}
	a.resetQRDecode()
	a.qr.entryID = e.ID
	a.qr.uriInputOpen = true
}

func (a *application) decodeClipboardOTPAuthForTOTP(e *entry, readText func() string) {
	if a.busy || a.dialogOpen || a.qr.decoding || !a.ready || e == nil || e.Kind != "totp" {
		return
	}
	raw := ""
	if readText != nil {
		raw = readText()
	}
	a.decodeOTPAuthURIForTOTP(e, raw, true)
}

func (a *application) decodeOTPAuthURIForTOTP(e *entry, raw string, fromClipboard bool) {
	if a.busy || a.dialogOpen || a.qr.decoding || !a.ready || e == nil || e.Kind != "totp" {
		return
	}
	a.resetQRDecode()
	a.qr.entryID = e.ID
	uri := extractOTPAuthURI(raw)
	if uri == "" {
		if fromClipboard {
			a.qr.decodeErr = "剪贴板中未找到有效的 otpauth://totp/ 链接"
		} else {
			a.qr.decodeErr = "未找到有效的 otpauth://totp/ 链接，请检查输入"
		}
		a.notify(statusWarn, a.qr.decodeErr)
		return
	}
	parsed, err := qrotp.ParseOTPAuthURI(uri)
	if err != nil {
		a.qr.decodeErr = "动态口令链接格式无效，仅支持标准 TOTP 链接"
		a.notify(statusError, a.qr.decodeErr)
		return
	}
	a.qr.decoded = &parsed
	a.qr.decodeExpiry = time.Now().Add(time.Minute)
	a.notify(statusInfo, "已解析动态口令链接，请核对后采纳")
}

func (a *application) totpImportMenu(c *ui.Context, e *entry) {
	if e == nil || e.Kind != "totp" || e.TOTP == nil {
		return
	}
	svMenuButton(c.Key("totp-import-menu"), "导入", func(m *ui.Menu) {
		if m.Item("截图识别二维码").Chosen() {
			a.startScreenCapture(e)
		}
		if m.Item("从图片文件识别…").Chosen() {
			a.pickQRImageForTOTP(e)
		}
		if m.Item("从剪贴板图片识别").Chosen() {
			a.decodeClipboardQRForTOTP(e, readClipboardImage)
		}
		m.Separator()
		if m.Item("从剪贴板提取链接").Chosen() {
			a.decodeClipboardOTPAuthForTOTP(e, mygo.Clipboard.ReadText)
		}
		if m.Item("手动输入链接…").Chosen() {
			a.openOTPAuthURIInput(e)
		}
	}).Disabled(a.qr.decoding)
}

func (a *application) totpImportPanel(c *ui.Context, e *entry) {
	if e == nil || e.Kind != "totp" || e.TOTP == nil || a.qr.entryID != e.ID {
		return
	}
	if !a.qr.uriInputOpen && !a.qr.decoding && a.qr.decodeErr == "" && a.qr.decoded == nil {
		return
	}
	p := a.palette
	ui.Column(c.Key("totp-import-panel")).Gap(8).AlignItems(ui.Stretch).Children(func() {
		if a.qr.uriInputOpen {
			ui.Column(c.Key("totp-uri-input-card")).Padding(12, 14).Gap(8).Radius(svRadiusControl).Border(1, p.line).Background(p.alternate).AlignItems(ui.Stretch).Children(func() {
				ui.Text(c, "粘贴或输入 otpauth://totp/ 链接（解析后需确认才会写入表单）").FontSize(12).TextColor(p.muted)
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					svInput(c.Key("totp-uri-draft"), &a.qr.uriDraft).Placeholder("otpauth://totp/…").Label("动态口令链接").Grow(1).MinWidth(0)
					if svCompactPrimaryButton(c, "解析").Disabled(strings.TrimSpace(a.qr.uriDraft) == "").Clicked() {
						draft := a.qr.uriDraft
						a.decodeOTPAuthURIForTOTP(e, draft, false)
					}
					if svCompactButton(c, "取消").Clicked() {
						a.resetQRDecode()
					}
				})
			})
		}
		if a.qr.decoding {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Spinner(c).Size(16, 16)
				ui.Text(c, "正在无钥隔离沙箱中识别二维码…").FontSize(12).TextColor(p.muted)
			})
		}
		if a.qr.decodeErr != "" {
			a.svBanner(c, statusError, a.qr.decodeErr, "清除", func() {
				a.resetQRDecode()
			})
		}
		if d := a.qr.decoded; d != nil {
			rem := max(1, int(time.Until(a.qr.decodeExpiry).Seconds()+0.9))
			a.renderDecodedTOTPPreview(c, d, rem, func() {
				if svCompactPrimaryButton(c, "采纳到当前动态口令").Clicked() {
					a.adoptTOTPQR(e)
				}
				if svCompactButton(c, "忽略").Clicked() {
					a.clearQRState()
				}
			})
		}
	})
}
