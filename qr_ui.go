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
}

func (a *application) showTOTPQR(e *entry) {
	if !a.ready || e == nil || e.TOTP == nil || a.qr.loading {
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
	a.status = "已生成动态口令二维码（30 秒后自动隐藏）"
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

func (a *application) totpQRReadSection(c *ui.Context, e *entry) {
	if e == nil || e.Kind != "totp" || e.TOTP == nil {
		return
	}
	ui.Column(c.Key("totp-qr-read")).Gap(8).AlignItems(ui.Stretch).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			if a.qr.entryID == e.ID && a.qr.bitmap != nil {
				if ui.Button(c, "隐藏二维码").FontSize(12).Clicked() {
					a.clearQRState()
				}
			} else if ui.Button(c, "显示二维码").FontSize(12).Clicked() {
				a.showTOTPQR(e)
			}
		})
		if a.qr.entryID != e.ID {
			return
		}
		if a.qr.loading {
			ui.Text(c, "正在生成二维码…").FontSize(12).TextColor(muted)
		} else if a.qr.err != "" {
			ui.Text(c, a.qr.err).FontSize(12).TextColor(a.palette.danger)
		} else if a.qr.bitmap != nil {
			ui.Image(c, a.qr.bitmap).MaxWidth(240).MaxHeight(240)
			ui.Text(c, "请勿在公共场合展示；30 秒或锁库后自动清除。").FontSize(11).TextColor(a.palette.warning)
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
		a.status = "二维码识别结果已过期，请重新识别"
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
	a.status = "已采纳二维码中的动态口令参数"
}

func (a *application) totpQREditSection(c *ui.Context, e *entry) {
	if e == nil || e.Kind != "totp" || e.TOTP == nil {
		return
	}
	ui.Column(c.Key("totp-qr-edit")).Gap(8).AlignItems(ui.Stretch).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			if ui.Button(c, "从图片导入二维码").FontSize(12).Clicked() {
				a.pickQRImageForTOTP(e)
			}
			if ui.Button(c, "从剪贴板识别二维码").FontSize(12).Clicked() {
				a.decodeClipboardQRForTOTP(e, readClipboardImage)
			}
			if ui.Button(c, "截图识别二维码").FontSize(12).Clicked() {
				a.startScreenCapture(e)
			}
		})
		if a.qr.entryID == e.ID {
			if a.qr.decoding {
				ui.Text(c, "正在无钥沙箱识别二维码…").FontSize(12).TextColor(muted)
			}
			if a.qr.decodeErr != "" {
				ui.Text(c, a.qr.decodeErr).FontSize(12).TextColor(a.palette.danger)
			}
			if d := a.qr.decoded; d != nil {
				ui.Column(c).Padding(10, 12).Gap(6).Radius(6).Border(1, a.palette.line).Background(a.palette.alternate).AlignItems(ui.Stretch).Children(func() {
					ui.Text(c, fmt.Sprintf("识别结果：服务=%s · 账号=%s · %s / %d位 / %d秒", d.Provider, d.Account, d.Algorithm, d.Digits, d.Period)).FontSize(12)
					ui.Row(c).Gap(8).Children(func() {
						if ui.PrimaryButton(c, "采纳到当前动态口令").FontSize(12).Clicked() {
							a.adoptTOTPQR(e)
						}
						if ui.Button(c, "忽略").FontSize(12).Clicked() {
							a.clearQRState()
						}
					})
				})
			}
		}
	})
}
