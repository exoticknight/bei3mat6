package main

import (
	"context"
	"fmt"
	"image"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	w "bei3mat6.mygo/internal/vaultworker"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

type attachmentState struct {
	previewID      string
	previewWidth   uint32
	previewHeight  uint32
	previewData    []byte
	previewBitmap  *ui.Bitmap
	previewError   string
	previewLoading bool
	previewRun     uint64
	previewDelays  []uint32
	previewPlays   uint32
	previewFrame   int
	previewStarted time.Time
	previewPaused  bool
	sizes          map[string]uint64
	exportConfirm  string
	removeConfirm  string
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func (a *application) clearAttachmentPreview() {
	a.attach.previewRun++
	a.attach.previewDelays = nil
	a.attach.previewPlays = 0
	a.attach.previewFrame = 0
	a.attach.previewStarted = time.Time{}
	a.attach.previewPaused = false
	clear(a.attach.previewData)
	a.attach.previewData = nil
	a.attach.previewBitmap = nil
	a.attach.previewID = ""
	a.attach.previewWidth = 0
	a.attach.previewHeight = 0
	a.attach.previewError = ""
	a.attach.previewLoading = false
	a.attach.exportConfirm = ""
	a.attach.removeConfirm = ""
}

func (a *application) clearAttachmentState() {
	a.clearAttachmentPreview()
	a.attach.sizes = nil
}

func (a *application) pickAttachmentFile(e *entry) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || e == nil || e.summaryOnly || e.TrashedAt > 0 || e.changed {
		return
	}
	g := a.generation
	targetID := e.ID
	a.dialogOpen = true
	a.status = "请选择要添加的附件…"
	options := mygo.OpenDialogOptions{Parent: a.win, Title: "选择附件文件"}
	go func() {
		paths, err := mygo.Dialog.Open(options)
		a.post(func() {
			if g != a.generation || !a.ready {
				return
			}
			a.dialogOpen = false
			if err != nil {
				a.status = "选择附件失败：" + err.Error()
				return
			}
			if len(paths) == 0 || paths[0] == "" {
				a.status = "已取消选择附件"
				return
			}
			cur := a.current()
			if cur == nil || cur.ID != targetID {
				return
			}
			a.attachFile(cur, paths[0])
		})
	}()
}

func (a *application) attachFile(e *entry, srcPath string) {
	a.attachSource(e, filepath.Base(srcPath), func() (io.ReadCloser, uint64, error) {
		info, err := os.Stat(srcPath)
		if err != nil || !info.Mode().IsRegular() {
			return nil, 0, fmt.Errorf("只支持普通附件文件")
		}
		file, err := openAttachmentInput(srcPath)
		if err != nil {
			return nil, 0, fmt.Errorf("无法打开附件文件：%w", err)
		}
		info, err = file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, 0, fmt.Errorf("无法读取附件文件")
		}
		return file, uint64(info.Size()), nil
	})
}

func (a *application) attachSource(e *entry, name string, open func() (io.ReadCloser, uint64, error)) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || e == nil || e.summaryOnly || e.TrashedAt > 0 || a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(func() { a.attachSource(e, name, open) }) {
		return
	}
	if e.changed {
		a.status = "请先保存当前资料再添加附件"
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.attachSource(e, name, open) }) {
		return
	}
	if len(e.Attachments) >= 1024 {
		a.status = "单条资料最多包含 1024 个附件"
		return
	}
	file, size, err := open()
	if err != nil {
		a.status = err.Error()
		return
	}
	if size == 0 || size > 64<<30 {
		file.Close()
		a.status = "附件大小须在 1 字节至 64 GiB 之间"
		return
	}
	blobID, err := randomID()
	if err != nil {
		file.Close()
		a.status = err.Error()
		return
	}
	opBlob, err := randomID()
	if err != nil {
		file.Close()
		a.status = err.Error()
		return
	}
	opEntry, err := randomID()
	if err != nil {
		file.Close()
		a.status = err.Error()
		return
	}
	opRollback, err := randomID()
	if err != nil {
		file.Close()
		a.status = err.Error()
		return
	}
	blobHex := fmt.Sprintf("%x", blobID)
	v := duplicateEntry(e)
	v.Attachments = append(v.Attachments, blobHex)
	v.AttachmentNames = maps.Clone(v.AttachmentNames)
	if v.AttachmentNames == nil {
		v.AttachmentNames = map[string]string{}
	}
	v.AttachmentNames[blobHex] = name
	v.Updated = max(v.Created, time.Now().UnixMilli())
	v.changed = true
	_, entryPayload, err := prepareEntry(v)
	if err != nil {
		file.Close()
		a.status = err.Error()
		return
	}
	eid, err := entryID(e.ID)
	if err != nil {
		file.Close()
		clear(entryPayload)
		a.status = err.Error()
		return
	}
	entryKeep := v.keepSecrets
	entryMerge := v.needsEntryMerge()

	c, g, rev, targetID := a.worker, a.generation, a.state.Revision, e.ID
	ctx := a.begin("正在加密写入附件…")
	a.savingInline = true
	go func() {
		defer clear(entryPayload)
		blobState, err := c.PutBlob(ctx, blobID, file, size, rev, opBlob)
		committedState := blobState
		hasCommitted := err == nil
		var deltas []w.EntryDelta
		var view *entry
		var refreshErr error
		if err == nil {
			entryState, saveErr := c.SaveEntries(ctx, []w.EntryChange{{ID: eid, Payload: entryPayload, KeepSecrets: entryKeep, Merge: entryMerge}}, blobState.Revision, opEntry)
			if saveErr != nil {
				err = saveErr
				// Best-effort rollback of the orphan blob so disk stays clean and state stays synced.
				if delState, delErr := c.Delete(ctx, blobID, blobState.Revision, opRollback); delErr == nil {
					committedState = delState
				}
			} else {
				committedState = entryState
				deltas, refreshErr = c.EntryDeltas(ctx, entryState.Revision)
				if refreshErr == nil {
					view, refreshErr = changedView(ctx, c, entryState.Revision, targetID, deltas)
				}
			}
		}
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			if hasCommitted {
				a.state = committedState
			}
			if err != nil {
				a.status = "添加附件失败：" + err.Error()
				return
			}
			if a.attach.sizes == nil {
				a.attach.sizes = map[string]uint64{}
			}
			a.attach.sizes[blobHex] = size
			if refreshErr != nil {
				a.finish("lock")
				a.status = "附件已写入，请重新解锁读取资料"
				return
			}
			a.mergeCommitted(deltas, view, targetID, false)
			a.notify(statusSuccess, fmt.Sprintf("已添加附件（%s）", formatBytes(size)))
		})
	}()
}

func (a *application) previewAttachment(blobHex string) {
	if a.worker == nil || !a.ready || a.attach.previewLoading {
		return
	}
	id, err := entryID(blobHex)
	if err != nil {
		a.attach.previewError = "无效附件标识"
		return
	}
	a.clearAttachmentPreview()
	a.attach.previewID = blobHex
	a.attach.previewLoading = true
	c, g, serial, run := a.worker, a.generation, a.detailSerial, a.attach.previewRun
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	go func() {
		defer cancel()
		pixels, err := c.PreviewImage(ctx, id)
		a.post(func() {
			if !a.accept(g, c) || a.detailSerial != serial || a.attach.previewRun != run {
				clear(pixels.Data)
				return
			}
			a.attach.previewLoading = false
			if err != nil {
				clear(pixels.Data)
				a.attach.previewError = "图像格式无效、不支持，或超过内建预览预算"
				return
			}
			a.attach.previewWidth = pixels.Width
			a.attach.previewHeight = pixels.Height
			a.attach.previewData = pixels.Data
			a.attach.previewDelays = pixels.FrameDelayMS
			a.attach.previewPlays = pixels.PlayCount
			a.setPreviewFrame(0)
			a.status = fmt.Sprintf("已在隔离沙箱完成图像预览解码（%dx%d）", pixels.Width, pixels.Height)
			if a.win != nil {
				a.win.Invalidate()
			}
		})
	}()
}

func (a *application) setPreviewFrame(frame int) {
	width, height := int(a.attach.previewWidth), int(a.attach.previewHeight)
	n := width * height * 4
	a.attach.previewFrame = frame
	a.attach.previewBitmap = ui.NewBitmap(&image.NRGBA{
		Pix: a.attach.previewData[frame*n : (frame+1)*n], Stride: width * 4, Rect: image.Rect(0, 0, width, height),
	})
}

func (a *application) tickPreview(c *ui.Context) {
	if len(a.attach.previewDelays) < 2 || a.attach.previewPaused {
		return
	}
	now := c.Now()
	if a.attach.previewStarted.IsZero() {
		a.attach.previewStarted = now
	}
	var cycle time.Duration
	for _, ms := range a.attach.previewDelays {
		cycle += time.Duration(ms) * time.Millisecond
	}
	elapsed := max(0, now.Sub(a.attach.previewStarted))
	if a.attach.previewPlays > 0 && uint64(elapsed/cycle) >= uint64(a.attach.previewPlays) {
		last := len(a.attach.previewDelays) - 1
		if a.attach.previewFrame != last {
			a.setPreviewFrame(last)
		}
		return
	}
	elapsed %= cycle
	for i, ms := range a.attach.previewDelays {
		duration := time.Duration(ms) * time.Millisecond
		if elapsed < duration {
			if a.attach.previewFrame != i {
				a.setPreviewFrame(i)
			}
			c.After(duration - elapsed)
			break
		}
		elapsed -= duration
	}
}

func safeExportFilename(raw string) string {
	clean := strings.TrimSpace(displayAttachmentName(raw))
	clean = strings.ReplaceAll(clean, "\\", "/")
	clean = filepath.Base(clean)
	if clean == "" || clean == "." || clean == ".." || strings.ContainsRune(clean, 0) {
		return ""
	}
	return clean
}

func (a *application) pickAttachmentExportPath(blobHex, defaultName string) {
	if a.busy || a.dialogOpen || !a.ready {
		return
	}
	g := a.generation
	a.dialogOpen = true
	a.status = "请选择导出附件的目标路径…"
	options := mygo.SaveDialogOptions{
		Parent:      a.win,
		Title:       "导出附件（明文保存）",
		DefaultPath: safeExportFilename(defaultName),
	}
	go func() {
		dst, err := mygo.Dialog.Save(options)
		a.post(func() {
			if g != a.generation || !a.ready {
				return
			}
			a.dialogOpen = false
			if err != nil {
				a.status = "选择导出路径失败：" + err.Error()
				return
			}
			if dst == "" {
				a.status = "已取消导出附件"
				return
			}
			a.exportAttachmentTo(blobHex, dst)
		})
	}()
}

func (a *application) exportAttachmentTo(blobHex, dstPath string) {
	if a.busy || a.dialogOpen || !a.ready || a.worker == nil {
		return
	}
	id, err := entryID(blobHex)
	if err != nil {
		a.status = err.Error()
		return
	}
	c, g := a.worker, a.generation
	ctx := a.begin("正在导出附件到选定位置…")
	a.savingInline = true
	go func() {
		err := writeAttachmentExport(ctx, dstPath, markExportedAttachmentUntrusted, func(buf []byte, offset uint64) (int, error) {
			return c.ReadBlobAt(ctx, id, buf, offset)
		})
		a.post(func() {
			if !a.accept(g, c) {
				return
			}
			a.endTask()
			a.attach.exportConfirm = ""
			if err != nil {
				a.status = "导出附件失败：" + err.Error()
				return
			}
			a.notify(statusSuccess, "附件已安全导出（未自动打开；请妥善保管明文文件）")
		})
	}()
}

func writeAttachmentExport(ctx context.Context, dstPath string, mark func(string) error, read func([]byte, uint64) (int, error)) error {
	if _, err := os.Lstat(dstPath); err == nil {
		return fmt.Errorf("目标已存在，请选择新文件名")
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, ".b3export-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpPath)
	}()
	if err := mark(tmpPath); err != nil {
		return fmt.Errorf("无法写入安全区域标记；附件未导出，请选择支持标记的位置：%w", err)
	}
	buf := make([]byte, 512<<10)
	defer clear(buf)
	var offset uint64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := read(buf, offset)
		if n > 0 {
			if _, err = tmp.Write(buf[:n]); err != nil {
				return err
			}
			offset += uint64(n)
		}
		clear(buf[:n])
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return publishAttachment(tmpPath, dstPath)
}

func (a *application) removeAttachment(e *entry, blobHex string) {
	if a.busy || a.dialogOpen || a.editing || !a.ready || e == nil || e.summaryOnly || e.TrashedAt > 0 || a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(func() { a.removeAttachment(e, blobHex) }) {
		return
	}
	if e.changed {
		a.status = "请先保存当前资料再移除附件"
		return
	}
	if a.confirmDiscardDependents(e.ID, func() { a.removeAttachment(e, blobHex) }) {
		return
	}
	a.mutateEntry(e, func(v *entry) {
		v.Attachments = slices.DeleteFunc(v.Attachments, func(x string) bool { return x == blobHex })
		v.AttachmentNames = maps.Clone(v.AttachmentNames)
		delete(v.AttachmentNames, blobHex)
	}, nil, "已移除附件引用", func() {
		if a.attach.removeConfirm == blobHex {
			a.attach.removeConfirm = ""
		}
		if a.attach.previewID == blobHex {
			a.clearAttachmentPreview()
		}
	})
}

func (a *application) readAttachments(c *ui.Context, e *entry) {
	p := a.palette
	title := "附件"
	if len(e.Attachments) > 0 {
		title = fmt.Sprintf("附件 (%d)", len(e.Attachments))
	}
	ui.Column(c.Key("entry-attachments")).Gap(10).AlignItems(ui.Stretch).Children(func() {
		svSectionHeader(c, "paperclip", title, func() {
			if e.TrashedAt == 0 && !a.editing && !e.changed {
				svMenuButton(c.Key("att-add-menu"), "添加附件", func(m *ui.Menu) {
					if m.Item("选择本地文件…").Chosen() {
						a.pickAttachmentFile(e)
					}
					if m.Item("区域截图…").Chosen() {
						a.startScreenCapture(e)
					}
					if m.Item("从剪贴板粘贴图片").Chosen() {
						a.acquireClipboardImage(e, readClipboardImage)
					}
				})
			}
		})
		if len(e.Attachments) == 0 {
			return
		}
		for _, hexID := range e.Attachments {
			a.attachmentRowView(c, e, hexID, p)
		}
	})
}

func (a *application) attachmentRowView(c *ui.Context, e *entry, id string, p visualPalette) {
	name := displayAttachmentName(e.AttachmentNames[id])
	if name == "" {
		name = "附件 " + shortID(id)
	}
	showingPreview := a.attach.previewID == id && (a.attach.previewBitmap != nil || a.attach.previewLoading || a.attach.previewError != "")
	ui.Column(c.Key("att-"+id)).Padding(12, 14).Gap(8).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Stretch).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).TextColor(p.muted).Children(func() { nativeIcon(c, "paperclip", 14) })
			ui.Text(c, name).FontSize(13).Bold().Grow(1).MinWidth(0).SingleLine()
			if sz, ok := a.attach.sizes[id]; ok {
				svBadge(c, formatBytes(sz), p.muted, p.surface, p.line)
			}
			prevLabel := "预览图片"
			if showingPreview {
				prevLabel = "收起预览"
			}
			if svCompactButton(c.Key("prev-"+id), prevLabel).Clicked() {
				if showingPreview {
					a.clearAttachmentPreview()
				} else {
					a.previewAttachment(id)
				}
			}
			if svCompactButton(c.Key("exp-"+id), "导出").Clicked() {
				a.attach.removeConfirm = ""
				if a.attach.exportConfirm == id {
					a.attach.exportConfirm = ""
				} else {
					a.attach.exportConfirm = id
				}
			}
			if e.TrashedAt == 0 && !a.editing && !e.changed {
				if svCompactButton(c.Key("rm-"+id), "移除").TextColor(p.danger).Clicked() {
					a.attach.exportConfirm = ""
					if a.attach.removeConfirm == id {
						a.attach.removeConfirm = ""
					} else {
						a.attach.removeConfirm = id
					}
				}
			}
		})
		if a.attach.exportConfirm == id {
			ui.Row(c).Padding(10, 12).Gap(8).Radius(svRadiusControl).Background(p.warningBG).Border(1, p.warningBorder).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "导出将以明文写入磁盘并附加系统安全隔离标记，本应用不会在外部程序中打开。").FontSize(12).TextColor(p.warning).Grow(1)
				if svCompactPrimaryButton(c.Key("exp-ok-"+id), "选择导出位置").Clicked() {
					a.pickAttachmentExportPath(id, e.AttachmentNames[id])
				}
				if svCompactButton(c.Key("exp-no-"+id), "取消").Clicked() {
					a.attach.exportConfirm = ""
				}
			})
		}
		if a.attach.removeConfirm == id {
			ui.Row(c).Padding(10, 12).Gap(8).Radius(svRadiusControl).Background(p.dangerBG).Border(1, p.dangerBorder).AlignItems(ui.Center).Children(func() {
				ui.Text(c, fmt.Sprintf("确定从当前资料移除附件「%s」？", name)).FontSize(12).TextColor(p.danger).Grow(1)
				if svCompactButton(c.Key("rm-ok-"+id), "确认移除").TextColor(p.danger).Clicked() {
					a.attach.removeConfirm = ""
					a.removeAttachment(e, id)
				}
				if svCompactButton(c.Key("rm-no-"+id), "取消").Clicked() {
					a.attach.removeConfirm = ""
				}
			})
		}
		if a.attach.previewID == id {
			a.attachmentPreviewView(c, id, p)
		}
	})
}

func (a *application) attachmentPreviewView(c *ui.Context, id string, p visualPalette) {
	if a.attach.previewLoading {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Spinner(c).Size(16, 16)
			ui.Text(c, "正在隔离沙箱中解码图像…").FontSize(12).TextColor(p.muted)
		})
		return
	}
	if a.attach.previewError != "" {
		a.svBanner(c, statusWarn, a.attach.previewError, "关闭", func() {
			a.clearAttachmentPreview()
		})
		return
	}
	if a.attach.previewBitmap == nil {
		return
	}
	ui.Column(c).Gap(8).Padding(10, 12).Radius(svRadiusControl).Background(p.surface).Border(1, p.line).AlignItems(ui.Stretch).Children(func() {
		a.tickPreview(c)
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			svBadge(c, fmt.Sprintf("%d × %d", a.attach.previewWidth, a.attach.previewHeight), p.info, p.infoBG, p.infoBorder)
			if n := len(a.attach.previewDelays); n > 1 {
				svBadge(c, fmt.Sprintf("动图 · %d 帧", n), p.muted, p.alternate, p.line)
			}
			ui.Box(c).Grow(1)
			if len(a.attach.previewDelays) > 1 {
				playLabel := "暂停"
				if a.attach.previewPaused {
					playLabel = "继续"
				}
				if svCompactButton(c.Key("pause-prev-"+id), playLabel).Clicked() {
					a.attach.previewPaused = !a.attach.previewPaused
					if !a.attach.previewPaused {
						a.attach.previewStarted = time.Time{}
					}
				}
				if svCompactButton(c.Key("replay-prev-"+id), "重播").Clicked() {
					a.attach.previewPaused = false
					a.attach.previewStarted = time.Time{}
					a.setPreviewFrame(0)
				}
			}
			if svCompactButton(c.Key("close-prev-"+id), "关闭预览").Clicked() {
				a.clearAttachmentPreview()
			}
		})
		if a.attach.previewBitmap != nil {
			ui.Image(c, a.attach.previewBitmap).MaxWidth(360).MaxHeight(240)
		}
	})
}

func displayAttachmentName(name string) string {
	if !utf8.ValidString(name) {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, name)
}

func formatBytes(n uint64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
