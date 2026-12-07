package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	"bei3mat6.mygo/internal/sandbox"
	"bei3mat6.mygo/internal/screencap"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"golang.org/x/image/draw"
)

type screenCaptureState struct {
	acceptanceDelivery func(func(), []byte, *image.RGBA)
	acceptancePath     func(string, error)
	acceptanceSaveName string
	run                uint64
	cancel             context.CancelFunc
	hidden             bool
	fromClipboard      bool
	working            bool
	target             string
	raw                []byte
	size               image.Point
	pixels             *image.RGBA
	preview            *ui.Bitmap
	decoded            *r.TOTP
	expiry             time.Time
	err                string
}

func (a *application) clearScreenCapture() {
	capture := &a.capture
	if capture.cancel != nil {
		capture.cancel()
	}
	clear(capture.raw)
	if capture.pixels != nil {
		clear(capture.pixels.Pix)
	}
	if capture.decoded != nil {
		*capture.decoded = r.TOTP{}
	}
	*capture = screenCaptureState{run: capture.run + 1, hidden: capture.hidden}
}

func (a *application) startScreenCapture(e *entry) {
	a.acquireScreenCapture(e, screencap.Capture)
}

func (a *application) acquireClipboardImage(e *entry, readImage func() ([]byte, error)) {
	if !a.ready || a.busy || a.dialogOpen || a.capture.cancel != nil || a.capture.hidden || a.capture.preview != nil || a.qr.decoding {
		return
	}
	rawInput, err := readImage()
	if err != nil {
		a.notify(statusWarn, err.Error())
		return
	}
	if len(rawInput) == 0 || len(rawInput) > screencap.MaxBytes {
		clear(rawInput)
		a.notify(statusWarn, "剪贴板图片大小须在 1 字节至 16 MiB 之间")
		return
	}
	a.clearScreenCapture()
	a.hideSecrets()
	a.capture.fromClipboard = true
	if e != nil {
		a.capture.target = e.ID
	}
	run, generation := a.capture.run, a.generation
	parser := parserFor(a.workerPath)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	a.capture.cancel = cancel
	go func() {
		defer cancel()
		defer clear(rawInput)
		pixels, decodeErr := parser.DecodeFirstFrame(ctx, bytes.NewReader(rawInput), uint64(len(rawInput)))
		var encodedPNG []byte
		var size image.Point
		var preview *image.RGBA
		err := decodeErr
		if err == nil {
			defer clear(pixels.Data)
			if pixels.Width == 0 || pixels.Height == 0 || len(pixels.Data) != int(pixels.Width)*int(pixels.Height)*4 {
				err = errors.New("无法解析剪贴板图片")
			} else {
				full := &image.RGBA{
					Pix:    pixels.Data,
					Stride: int(pixels.Width) * 4,
					Rect:   image.Rect(0, 0, int(pixels.Width), int(pixels.Height)),
				}
				var buf bytes.Buffer
				if encErr := png.Encode(&buf, full); encErr != nil {
					err = encErr
				} else {
					encodedPNG = buf.Bytes()
					size, preview, err = screenCapturePreview(encodedPNG)
				}
			}
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		a.post(func() {
			if a.capture.run != run || a.generation != generation || !a.ready {
				clear(encodedPNG)
				if preview != nil {
					clear(preview.Pix)
				}
				return
			}
			a.capture.cancel = nil
			if err != nil {
				clear(encodedPNG)
				if preview != nil {
					clear(preview.Pix)
				}
				a.clearScreenCapture()
				if errors.Is(err, screencap.ErrTooLarge) {
					a.notify(statusWarn, "剪贴板图片过大，请缩小后重试")
				} else {
					a.notify(statusError, "无法解析剪贴板图片，请确认剪贴板中包含有效图片")
				}
				return
			}
			a.capture.raw, a.capture.size, a.capture.pixels = encodedPNG, size, preview
			a.capture.preview = ui.NewBitmap(preview)
			a.capture.expiry = time.Now().Add(2 * time.Minute)
			a.status, a.statusLevel = "", statusNone
		})
	}()
}

func (a *application) acquireScreenCapture(e *entry, take func(context.Context) ([]byte, error)) {
	if !a.ready || a.busy || a.dialogOpen || a.capture.cancel != nil || a.capture.hidden || a.capture.preview != nil || a.qr.decoding {
		return
	}
	a.clearScreenCapture()
	a.hideSecrets()
	a.status, a.statusLevel = "拖动鼠标框选屏幕区域，按 Esc 取消", statusNone
	if e != nil {
		a.capture.target = e.ID
	}
	if a.win != nil && a.win.IsVisible() {
		a.capture.hidden = true
		a.win.Hide()
	}

	run, generation := a.capture.run, a.generation
	timeout := 2 * time.Minute
	if seconds := a.settings.AutoLockSeconds; seconds > 0 && !a.lastActivity.IsZero() {
		timeout = min(timeout, time.Until(a.lastActivity.Add(time.Duration(seconds)*time.Second)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	a.capture.cancel = cancel
	go func() {
		defer cancel()
		raw, err := take(ctx)
		var size image.Point
		var preview *image.RGBA
		if err == nil {
			size, preview, err = screenCapturePreview(raw)
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		a.post(func() {
			deliver := func() { a.completeScreenCapture(run, generation, raw, size, preview, err) }
			if hold := a.capture.acceptanceDelivery; hold != nil {
				hold(deliver, raw, preview)
				return
			}
			deliver()
		})
	}()
}

func (a *application) completeScreenCapture(run, generation uint64, raw []byte, size image.Point, preview *image.RGBA, err error) {
	if a.capture.run != run || a.generation != generation || !a.ready {
		clear(raw)
		if preview != nil {
			clear(preview.Pix)
		}
		return
	}
	a.capture.cancel = nil
	if errors.Is(err, context.DeadlineExceeded) && a.settings.AutoLockSeconds > 0 &&
		!time.Now().Before(a.lastActivity.Add(time.Duration(a.settings.AutoLockSeconds)*time.Second)) {
		clear(raw)
		if preview != nil {
			clear(preview.Pix)
		}
		a.handleSystemLockEvent("截图期间达到自动锁库时限")
		return
	}
	hidden := a.capture.hidden
	a.capture.hidden = false
	if err != nil {
		clear(raw)
		if preview != nil {
			clear(preview.Pix)
		}
		a.clearScreenCapture()
		switch {
		case errors.Is(err, screencap.ErrCanceled), errors.Is(err, context.Canceled):
			a.notify(statusInfo, "已取消截图")
		case errors.Is(err, context.DeadlineExceeded):
			a.notify(statusWarn, "截图选择已超时")
		case errors.Is(err, screencap.ErrUnavailable):
			a.notify(statusWarn, "当前桌面不支持区域截图")
		case errors.Is(err, screencap.ErrDenied):
			a.notify(statusError, "未获屏幕录制权限，请在系统设置中允许截图并重启应用后重试")
		case errors.Is(err, screencap.ErrTooLarge):
			a.notify(statusWarn, "截图区域过大，请缩小范围后重试")
		default:
			a.notify(statusError, "截图失败，请重试")
		}
	} else {
		a.capture.raw, a.capture.size, a.capture.pixels = raw, size, preview
		a.capture.preview = ui.NewBitmap(preview)
		a.capture.expiry = time.Now().Add(2 * time.Minute)
		a.status, a.statusLevel = "", statusNone
	}
	if hidden && a.win != nil {
		a.win.Show()
	}
}

func screenCapturePreview(raw []byte) (image.Point, *image.RGBA, error) {
	if len(raw) > screencap.MaxBytes {
		return image.Point{}, nil, screencap.ErrTooLarge
	}
	img, err := screencap.Decode(bytes.NewReader(raw))
	if err != nil {
		return image.Point{}, nil, err
	}
	size := img.Bounds().Size()
	previewSize := size
	if edge := max(size.X, size.Y); edge > 720 {
		previewSize = image.Pt(max(1, size.X*720/edge), max(1, size.Y*720/edge))
	}
	preview := image.NewRGBA(image.Rectangle{Max: previewSize})
	draw.ApproxBiLinear.Scale(preview, preview.Bounds(), img, img.Bounds(), draw.Src, nil)
	return size, preview, nil
}

func (a *application) screenCaptureView(c *ui.Context) {
	p := a.palette
	rem := max(1, int(time.Until(a.capture.expiry).Seconds()+0.9))
	title := "截图预览"
	if a.capture.fromClipboard {
		title = "剪贴板图片预览"
	}
	a.taskScreen(c, title, func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			svBadge(c, fmt.Sprintf("%d × %d 像素 · PNG", a.capture.size.X, a.capture.size.Y), p.muted, p.alternate, p.line)
			svBadge(c, fmt.Sprintf("%d 秒后自动清除", rem), p.warning, p.warningBG, p.warningBorder)
		})
		ui.Box(c).Padding(8).Radius(svRadiusControl).Border(1, p.line).Background(p.alternate).Children(func() {
			ui.Image(c, a.capture.preview).MaxWidth(540).MaxHeight(370)
		})
		if a.capture.working {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Spinner(c).Size(16, 16)
				ui.Text(c, "正在无钥隔离沙箱中识别二维码…").FontSize(12).TextColor(p.muted)
			})
		}
		if a.capture.err != "" {
			a.svBanner(c, statusError, a.capture.err, "清除", func() {
				a.capture.err = ""
			})
		}
		if d := a.capture.decoded; d != nil {
			a.renderDecodedTOTPPreview(c, d, 0, func() {
				if svCompactPrimaryButton(c, "新建动态口令").Clicked() {
					a.useCapturedTOTP()
				}
				if svCompactButton(c, "清除结果").Clicked() {
					*a.capture.decoded = r.TOTP{}
					a.capture.decoded = nil
				}
			})
		}
	}, func() {
		if svButton(c, "取消").Label("取消截图预览").Clicked() {
			a.clearScreenCapture()
			a.notify(statusInfo, "已丢弃截图")
			return
		}
		if a.capture.working {
			ui.Spinner(c).Size(18, 18)
			return
		}
		if svButton(c, "另存 PNG").Clicked() {
			a.pickScreenCapturePath()
		}
		e := a.current()
		if a.canAttachScreenCapture(e) && svButton(c, "添加为附件").Clicked() {
			a.attachScreenCapture(e, a.capture.run)
		}
		if a.capture.decoded == nil && (!a.editing || (e != nil && e.Kind == "totp")) && svPrimaryButton(c, "识别动态口令").Clicked() {
			a.scanScreenCapture(e)
		}
	})
}

func (a *application) canAttachScreenCapture(e *entry) bool {
	return a.ready && !a.editing && e != nil && a.capture.target == e.ID && a.selected == e.ID &&
		!e.summaryOnly && !e.changed && e.TrashedAt == 0
}

func (a *application) pickScreenCapturePath() {
	if !a.ready || a.dialogOpen || a.busy || len(a.capture.raw) == 0 {
		return
	}
	a.dialogOpen = true
	run, generation := a.capture.run, a.generation
	win := a.win
	options := mygo.SaveDialogOptions{Parent: win, Title: "将截图另存为 PNG", DefaultPath: "截图.png",
		Filters: []mygo.FileFilter{{Name: "PNG 图片", Extensions: []string{"png"}}}}
	go func() {
		path, err := mygo.Dialog.Save(options)
		a.post(func() {
			a.completeScreenCapturePath(generation, run, path, err)
		})
	}()
}

func (a *application) completeScreenCapturePath(generation, run uint64, path string, err error) {
	// Only the session that opened this dialog can release its modal state.
	if generation != a.generation || !a.ready {
		return
	}
	a.dialogOpen = false
	if run != a.capture.run {
		return
	}
	if !time.Now().Before(a.capture.expiry) {
		a.clearScreenCapture()
		a.notify(statusWarn, "截图预览已过期")
		return
	}
	if err != nil {
		a.capture.err = "无法选择截图保存路径"
		return
	}
	if path == "" {
		return
	}
	a.saveScreenCapture(path)
}

func (a *application) saveScreenCapture(path string) {
	if !a.ready || a.busy || a.dialogOpen || len(a.capture.raw) == 0 || !time.Now().Before(a.capture.expiry) {
		return
	}
	if filepath.Ext(path) == "" {
		path += ".png"
	}
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".png") {
		a.capture.err = "请选择本地 PNG 文件路径"
		return
	}
	raw := bytes.Clone(a.capture.raw)
	g, run := a.generation, a.capture.run
	ctx := a.begin("正在保存 PNG 截图…")
	go func() {
		defer clear(raw)
		err := writeScreenCapturePNG(ctx, path, raw)
		a.post(func() {
			if g != a.generation || !a.ready {
				return
			}
			a.endTask()
			if run != a.capture.run {
				return
			}
			if err != nil {
				a.capture.err = "无法保存截图：" + err.Error()
				return
			}
			a.clearScreenCapture()
			a.notify(statusSuccess, "截图已保存为 PNG")
		})
	}()
}

func writeScreenCapturePNG(ctx context.Context, path string, raw []byte) error {
	source := bytes.NewReader(raw)
	return writeAttachmentExport(ctx, path, markExportedAttachmentUntrusted, func(dst []byte, offset uint64) (int, error) {
		return source.ReadAt(dst, int64(offset))
	})
}

func (a *application) attachScreenCapture(e *entry, run uint64) {
	if run != a.capture.run || !a.canAttachScreenCapture(e) || len(a.capture.raw) == 0 {
		return
	}
	prefix := "截图-"
	if a.capture.fromClipboard {
		prefix = "剪贴板-"
	}
	a.attachSource(e, prefix+time.Now().Format("20060102-150405")+".png", func() (io.ReadCloser, uint64, error) {
		if run != a.capture.run || len(a.capture.raw) == 0 {
			return nil, 0, screencap.ErrCanceled
		}
		raw := a.capture.raw
		a.capture.raw = nil
		a.clearScreenCapture()
		return &captureReader{reader: bytes.NewReader(raw), raw: raw}, uint64(len(raw)), nil
	})
}

// PutBlob may close a source on another goroutine while a read is in progress.
type captureReader struct {
	mu     sync.Mutex
	reader *bytes.Reader
	raw    []byte
}

func (src *captureReader) Read(dst []byte) (int, error) {
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.reader == nil {
		return 0, io.ErrClosedPipe
	}
	return src.reader.Read(dst)
}

func (src *captureReader) Close() error {
	src.mu.Lock()
	defer src.mu.Unlock()
	clear(src.raw)
	src.raw, src.reader = nil, nil
	return nil
}

func (a *application) scanScreenCapture(e *entry) {
	if !a.ready || a.busy || a.dialogOpen || a.capture.working || len(a.capture.raw) == 0 {
		return
	}
	if a.editing {
		if e == nil || e.Kind != "totp" || e.ID != a.capture.target || e.ID != a.selected {
			return
		}
		raw := a.capture.raw
		a.capture.raw = nil
		a.clearScreenCapture()
		a.decodeQRBytesForTOTP(e, raw)
		return
	}
	if a.blockWritesDuringSummaryScan() {
		a.capture.err = a.status
		return
	}
	run, generation := a.capture.run, a.generation
	raw := bytes.Clone(a.capture.raw)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	a.capture.cancel, a.capture.working = cancel, true
	a.capture.err = ""
	parser := parserFor(a.workerPath)
	go func() {
		defer cancel()
		defer clear(raw)
		decoded, err := decodeTOTPImage(ctx, parser, raw)
		a.post(func() {
			if run != a.capture.run || generation != a.generation || !a.ready {
				return
			}
			a.capture.cancel, a.capture.working = nil, false
			if err != nil {
				a.capture.err = "无法识别动态口令二维码"
				if errors.Is(err, sandbox.ErrRejected) {
					a.capture.err = "截图中未识别到有效的动态口令二维码"
				}
				return
			}
			a.capture.decoded = &decoded
		})
	}()
}

func (a *application) useCapturedTOTP() {
	if !a.ready || a.editing || a.busy || a.dialogOpen || a.capture.decoded == nil {
		return
	}
	if a.dirty || a.draftSaving {
		a.capture.err = "请先处理未保存的资料，再从二维码新建动态口令"
		return
	}
	if a.blockWritesDuringSummaryScan() {
		a.capture.err = a.status
		return
	}
	before := a.selected
	decoded := *a.capture.decoded
	a.add("totp")
	e := a.current()
	if e == nil || e.ID == before || e.Kind != "totp" || !a.newEditing {
		return
	}
	a.clearScreenCapture()
	a.qr.entryID = e.ID
	a.qr.decoded = &decoded
	a.qr.decodeExpiry = time.Now().Add(time.Minute)
	a.adoptTOTPQR(e)
}
