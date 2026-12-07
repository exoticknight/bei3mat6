package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	r "bei3mat6.mygo/internal/recordcodec"
	"bei3mat6.mygo/internal/vaultformat"
	"bei3mat6.mygo/internal/vaultstore"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

func summarizeImportCounts(entries []*entry) (badges []string, attachments, history, secrets int) {
	var logins, totps, texts, cards, phones, tags, fields, urlRules int
	for _, e := range entries {
		switch e.Kind {
		case "login":
			logins++
		case "totp":
			totps++
		case "text":
			texts++
		case "card":
			cards++
		case "phone":
			phones++
		}
		tags += len(e.Tags)
		fields += len(e.CustomFields)
		for _, field := range e.CustomFields {
			if field.Kind == "secret" {
				secrets++
			}
		}
		urlRules += len(e.URLs)
		attachments += len(e.Attachments)
		history += len(e.History)
	}
	add := func(label string, n int) {
		if n > 0 {
			badges = append(badges, fmt.Sprintf("%s %d", label, n))
		}
	}
	add("密码", logins)
	add("动态口令", totps)
	add("文本", texts)
	add("银行卡", cards)
	add("电话", phones)
	add("标签", tags)
	add("自定义字段", fields)
	add("附加网址", urlRules)
	add("附件", attachments)
	add("历史版本", history)
	add("受保护字段", secrets)
	return badges, attachments, history, secrets
}

func summarizeImportNotes(action string, history int) (sourceMissing, targetLimits string) {
	switch action {
	case "import-bitwarden":
		targetLimits = "不导入历史版本；文件夹将转为标签；不支持的网址匹配模式会原样保留但不参与匹配。"
	case "import-protonpass":
		targetLimits = "不导入通行密钥（Passkey）、历史版本、邮箱别名信息或附件。"
	case "import-browser-csv":
		targetLimits = "仅导入登录基础字段，其余列将合并到备注；不含历史版本与附件。"
	case "import-csv":
		targetLimits = "支持五类资料的基础字段，其余列将合并到备注；不含历史版本与附件。"
	case "import-kdbx":
		if history == 0 {
			sourceMissing = "源文件未包含历史版本"
		}
		targetLimits = "受保护字段保留为秘密，其余未知字段与分组将合并到备注；不导入自动填充脚本。"
	default:
		targetLimits = "附件原件请通过「完整加密备份」迁移。"
	}
	return sourceMissing, targetLimits
}

func isTransfer(action string) bool {
	return strings.HasPrefix(action, "import-") || strings.HasPrefix(action, "export-")
}

func clearTransferBlobs(blobs []wire.TransferBlob) {
	for _, b := range blobs {
		clear(b.Data)
	}
}

func (a *application) clearImportPreview() {
	clearTransferBlobs(a.importBlobs)
	a.importBlobs, a.importEntries, a.importChecked = nil, nil, false
	a.importDroppedLinks, a.importDroppedAttachments = 0, 0
	a.importUnavailableHistory = 0
	a.importOnePuxReport = wire.OnePuxReport{}
}
func (a *application) transferView(c *ui.Context) {
	p := a.palette
	importing := strings.HasPrefix(a.toolAction, "import-")
	if importing && a.importChecked {
		badges, _, history, _ := summarizeImportCounts(a.importEntries)
		sourceMissing, targetLimits := summarizeImportNotes(a.toolAction, history)
		if a.toolAction == "import-1pux" {
			rep := a.importOnePuxReport
			if rep.DeclaredFiles == 0 {
				sourceMissing = "源文件未包含附件"
			} else if rep.MissingFiles != 0 {
				sourceMissing = fmt.Sprintf("%d 处附件缺少原件，将跳过", rep.MissingFiles)
			}
			if rep.Unversioned != 0 {
				if sourceMissing != "" {
					sourceMissing += "；"
				}
				sourceMissing += "未标注 1PUX 格式版本"
			}
			limits := []string{"资料将合并到当前库（不保留来源分组）"}
			if rep.History != 0 {
				limits = append(limits, fmt.Sprintf("%d 条历史密码未导入", rep.History))
			}
			if rep.DowngradedItems != 0 {
				limits = append(limits, fmt.Sprintf("%d 条专用资料将按文本保存", rep.DowngradedItems))
			}
			if rep.Reformatted != 0 {
				limits = append(limits, fmt.Sprintf("%d 个字段按文本或秘密保存", rep.Reformatted))
			}
			if rep.Unsupported != 0 {
				limits = append(limits, fmt.Sprintf("%d 项不支持的字段或附件描述已跳过", rep.Unsupported))
			}
			targetLimits = strings.Join(limits, "；")
		}
		if a.importDroppedLinks != 0 || a.importDroppedAttachments != 0 {
			targetLimits += fmt.Sprintf("；已忽略 %d 条失效关联与 %d 处缺失原件的附件", a.importDroppedLinks, a.importDroppedAttachments)
		}
		if a.importUnavailableHistory != 0 {
			targetLimits += fmt.Sprintf("；%d 个历史版本因关联目标缺失，导入后不支持回滚", a.importUnavailableHistory)
		}

		svFormSection(c, p, "arrow-down-to-line", fmt.Sprintf("待导入 %d 条资料", len(a.importEntries)), nil, func() {
			ui.Text(c, "将以全新副本写入当前资料库，不会覆盖或修改已有资料。").FontSize(12).TextColor(p.muted)
			if len(badges) > 0 {
				ui.Row(c).Gap(6).Wrap().Children(func() {
					for _, b := range badges {
						svBadge(c, b, p.accent, p.accentSoft, p.infoBorder)
					}
				})
			}
			if sourceMissing != "" {
				ui.Text(c, sourceMissing).FontSize(12).TextColor(p.muted)
			}
		})
		srcWarn := "源文件仍保留在磁盘，导入完成后建议自行妥善清理。"
		if a.toolAction == "import-1pux" {
			srcWarn = "原始 1PUX 为明文文件且仍保留在磁盘，导入完成后建议及时删除。"
		}
		a.svBanner(c, statusWarn, srcWarn, "", nil)
		if targetLimits != "" {
			a.svBanner(c, statusInfo, "格式差异提示："+targetLimits, "", nil)
		}
		ui.Scroll(c.Key("import-preview-list")).MaxHeight(260).Border(1, p.line).Radius(svRadiusControl).Padding(8, 12).Children(func() {
			ui.Column(c).Gap(6).AlignItems(ui.Stretch).Children(func() {
				for i, e := range a.importEntries {
					if i >= 200 {
						ui.Text(c, fmt.Sprintf("另有 %d 条资料将一并导入…", len(a.importEntries)-200)).FontSize(12).TextColor(p.muted)
						break
					}
					ui.Row(c.Key(fmt.Sprintf("imp-%d", i))).Gap(8).AlignItems(ui.Center).Children(func() {
						svBadge(c, kindName(e.Kind), p.muted, p.surface, p.line)
						ui.Text(c, e.Title).FontSize(13).SingleLine().Grow(1)
					})
				}
			})
		})
		return
	}
	before := a.toolPath
	fileInput(c, "交换文件路径", "文件位置", &a.toolPath, func() { a.pickToolPath(importing) })
	if before != a.toolPath {
		a.clearImportPreview()
	}
	if strings.HasSuffix(a.toolAction, "kdbx") && importing {
		if a.formInput(c, "KDBX 导入密码", "文件密码", &a.toolPassword, true).Changed() {
			a.clearImportPreview()
		}
	}
	if !importing {
		a.formInput(c, "导出当前主密码", "当前主密码", &a.toolPassword, true)
		if strings.HasSuffix(a.toolAction, "kdbx") {
			a.formInput(c, "KDBX 导出密码", "导出文件密码", &a.toolNew, true)
			a.svPasswordStrength(c, a.toolNew, 12)
			if a.toolNew == "" {
				label(c, "建议 12 个字符以上")
			}
			a.formInput(c, "KDBX 确认密码", "确认密码", &a.toolConfirm, true)
		}
		scopeNote := fmt.Sprintf("共 %d 条资料 · 不包含附件原件", a.state.Counts.Entries)
		if a.toolAction == "export-bitwarden" {
			scopeNote = fmt.Sprintf("共 %d 条资料 · 保留登录、附加网址、银行卡、文本、自定义字段与关联动态口令；不含附件原件与历史版本", a.state.Counts.Entries)
		} else if a.toolAction == "export-kdbx" {
			scopeNote = fmt.Sprintf("共 %d 条资料 · 加密文件，包含当前与历史附件；不含标签、自定义字段与附加网址规则", a.state.Counts.Entries)
		} else if a.toolAction != "export-json" {
			scopeNote = fmt.Sprintf("共 %d 条资料 · 仅含基础字段，不包含附件、历史版本、标签、自定义字段与附加网址", a.state.Counts.Entries)
		}
		a.svBanner(c, statusInfo, scopeNote, "", nil)
		if a.state.Counts.Entries > wire.MaxTransferEntries {
			a.svBanner(c, statusWarn, "资料超过 65,536 条，无法单次交换，请改用「完整加密备份」。", "", nil)
		} else if !strings.HasSuffix(a.toolAction, "kdbx") {
			a.svBanner(c, statusError, "导出文件将以明文保存到磁盘，任何可读取该文件的人都能看到全部密码。", "", nil)
			svCheckbox(c, &a.recoveryConsent, "我了解风险，确认导出明文文件")
		} else {
			svCheckbox(c, &a.recoveryConsent, "已确认以上导出范围")
		}
	}
	if strings.HasSuffix(a.toolAction, "kdbx") {
		ui.Collapsible(c, "查看 KDBX 格式兼容性说明", &a.transferDetails, func() {
			ui.Box(c).Padding(8, 0).Children(func() {
				if importing {
					ui.Text(c, "保留历史版本、附件、回收站状态与受保护字段；分组及其余未知字段将合并到备注，不导入自动填充脚本。").FontSize(12).TextColor(p.muted)
				} else {
					ui.Text(c, "导出基础字段、关联关系、历史版本与附件；归档状态仅在 bei3mat6 往返导入时保留，不含标签、自定义字段与附加网址规则。").FontSize(12).TextColor(p.muted)
				}
			})
		})
	}
}
func (a *application) transferActions(c *ui.Context) {
	importing := strings.HasPrefix(a.toolAction, "import-")
	if importing && a.importChecked {
		if svPrimaryButton(c, fmt.Sprintf("导入 %d 条资料", len(a.importEntries))).Disabled(len(a.importEntries) == 0).Clicked() {
			a.confirmImport()
		}
	} else {
		text := "导出"
		if importing {
			text = "预览"
		}
		if svPrimaryButton(c, text).Disabled(!importing && a.state.Counts.Entries > wire.MaxTransferEntries).Clicked() {
			a.runTransfer()
		}
	}
}

// Import remains one explicitly confirmed transaction, with the preview kept
// until acknowledgement. A failed import must not become unrelated editor dirt.
func (a *application) confirmImport() {
	if a.busy || a.dialogOpen || a.draftSaving || !a.ready {
		return
	}
	if a.dirty {
		a.status = "请先保存当前编辑，再确认导入"
		return
	}
	if len(a.importEntries) == 0 {
		return
	}
	batch := &application{sessionState: sessionState{entries: a.importEntries}}
	changes, err := batch.snapshotChanges()
	if err != nil {
		a.status = "无法导入：" + err.Error()
		return
	}
	a.completedCount = len(a.importEntries)
	blobs := make([]wire.TransferBlob, len(a.importBlobs))
	for i, b := range a.importBlobs {
		blobs[i] = wire.TransferBlob{ID: b.ID, Data: bytes.Clone(b.Data)}
	}
	a.commitEntryChangesWithAttachments(changes, blobs, "", true, "ui:import-done")
}

func encodeEntryList(entries []*entry) ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('[')
	for i, e := range entries {
		_, b, err := prepareEntry(e)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			out.WriteByte(',')
		}
		out.Write(b)
		clear(b)
		if out.Len() > 64<<20 {
			return nil, fmt.Errorf("导出条目超过 64 MiB 预算")
		}
	}
	out.WriteByte(']')
	return out.Bytes(), nil
}
func remapImported(values []r.Entry, blobs []wire.TransferBlob, bundled bool) ([]*entry, []wire.TransferBlob, int, int, int, error) {
	var droppedLinks, droppedAttachments, unavailableHistory int
	mapping := map[string]string{}
	for _, v := range values {
		id, err := randomID()
		if err != nil {
			return nil, nil, 0, 0, 0, err
		}
		mapping[v.ID] = fmt.Sprintf("%x", id)
	}
	blobMap := make(map[string]int, len(blobs))
	converted := make([]wire.TransferBlob, len(blobs))
	used := make([]bool, len(blobs))
	for i, b := range blobs {
		id, err := randomID()
		if err != nil {
			return nil, nil, 0, 0, 0, err
		}
		blobMap[hex.EncodeToString(b.ID[:])] = i
		converted[i] = wire.TransferBlob{ID: wire.ID(id), Data: b.Data}
	}
	mapBlobs := func(ids []string, names map[string]string) ([]string, map[string]string) {
		var next []string
		var result map[string]string
		for _, id := range ids {
			if i, ok := blobMap[id]; ok {
				used[i] = true
				key := hex.EncodeToString(converted[i].ID[:])
				next = append(next, key)
				if name := names[id]; name != "" {
					if result == nil {
						result = map[string]string{}
					}
					result[key] = name
				}
			} else {
				droppedAttachments++
			}
		}
		return next, result
	}
	mapLinks := func(ids []string, self string) []string {
		var links []string
		for _, old := range ids {
			if id, ok := mapping[old]; ok && id != self {
				links = append(links, id)
			} else {
				droppedLinks++
			}
		}
		return links
	}
	out := make([]*entry, 0, len(values))
	for _, v := range values {
		v.ID = mapping[v.ID]
		v.Links = mapLinks(v.Links, v.ID)
		v.Attachments, v.AttachmentNames = mapBlobs(v.Attachments, v.AttachmentNames)
		for i := range v.History {
			h := &v.History[i]
			unavailable := false
			for i, old := range h.Links {
				if id, ok := mapping[old]; ok {
					h.Links[i] = id
				} else {
					// An absent historical target must still prevent a partial rollback.
					id, err := randomID()
					if err != nil {
						return nil, nil, 0, 0, 0, err
					}
					h.Links[i] = hex.EncodeToString(id[:])
					unavailable = true
				}
			}
			if unavailable {
				unavailableHistory++
			}
			h.Attachments, h.AttachmentNames = mapBlobs(h.Attachments, h.AttachmentNames)
		}
		e := &entry{Entry: v, changed: true}
		if v.TOTP != nil {
			e.digits = fmt.Sprint(v.TOTP.Digits)
			e.period = fmt.Sprint(v.TOTP.Period)
		}
		out = append(out, e)
	}
	if slices.Contains(used, false) || (bundled && droppedAttachments != 0) {
		return nil, nil, 0, 0, 0, wire.ErrProtocol
	}
	for i := range converted {
		converted[i].Data = bytes.Clone(converted[i].Data)
	}
	return out, converted, droppedLinks, droppedAttachments, unavailableHistory, nil
}
func (a *application) runTransfer() {
	a.toolCompleted = false
	if a.busy || a.draftSaving || a.dirty {
		a.status = "请先保存现有更改"
		return
	}
	action := a.toolAction
	if action == "export-kdbx" && (len(a.toolNew) == 0 || !utf8.ValidString(a.toolNew) || len(a.toolNew) > 4096) {
		a.status = "请输入有效的 KDBX 文件密码（非空、最多 4096 字节）"
		return
	}
	importing := strings.HasPrefix(action, "import-")
	if !importing && a.state.Counts.Entries > wire.MaxTransferEntries {
		a.status = "条目超过 65,536 条，无法单次交换；可使用完整加密备份"
		return
	}
	if !importing && !a.recoveryConsent {
		a.status = "请先确认导出风险"
		return
	}
	if !importing && (a.toolPassword == "" || len(a.toolPassword) > 4096 || !utf8.ValidString(a.toolPassword)) {
		a.status = "请输入有效的当前主密码"
		return
	}
	if !importing && strings.HasSuffix(action, "kdbx") && a.toolNew != a.toolConfirm {
		a.status = "KDBX 两次密码不一致"
		return
	}
	if a.toolPath == "" {
		a.status = "无法继续：请选择文件"
		return
	}
	path, err := filepath.Abs(a.toolPath)
	if err != nil {
		a.status = err.Error()
		return
	}
	if strings.HasPrefix(path, `\\`) {
		a.status = "请选择本地文件位置"
		return
	}
	if !a.ready || a.worker == nil {
		a.status = "无法继续：资料库未解锁"
		return
	}
	var input []byte
	password, newPassword := []byte(a.toolPassword), []byte(a.toolNew)
	a.toolPassword = ""
	a.toolNew = ""
	a.toolConfirm = ""
	client, generation := a.worker, a.generation
	parser := parserFor(a.workerPath)
	ctx := a.begin("正在无钥沙箱处理文件…")
	go func() {
		defer clear(password)
		defer clear(newPassword)
		defer func() { clear(input) }()
		var err error
		var imported []*entry
		var blobs []wire.TransferBlob
		var droppedLinks, droppedAttachments, unavailableHistory int
		var onePuxReport wire.OnePuxReport
		if importing {
			var file *os.File
			info, e := os.Lstat(path)
			if e != nil {
				err = e
			} else if !info.Mode().IsRegular() {
				err = fmt.Errorf("只支持普通本地文件")
			}
			if err == nil {
				file, err = os.Open(path)
			}
			if err == nil {
				stop := context.AfterFunc(ctx, func() { file.Close() })
				defer stop()
				input, err = io.ReadAll(io.LimitReader(file, (64<<20)+1))
				file.Close()
				if len(input) > 64<<20 {
					err = fmt.Errorf("导入文件超过 64 MiB")
				}
			}
		} else {
			err = client.ExportThirdParty(ctx, path, action, password, newPassword)
		}
		var output []byte
		if err == nil && importing {
			format := action
			if action == "import-kdbx" {
				format = "import-kdbx-bundle"
			} else if action == "import-1pux" {
				format = "import-1pux-bundle"
			}
			output, err = parser.Convert(ctx, format, password, input)
		}
		defer clear(output)
		if err == nil {
			if importing {
				entries := output
				var rawBlobs []wire.TransferBlob
				if action == "import-kdbx" {
					entries, rawBlobs, err = wire.UnpackTransferBundle(output)
				} else if action == "import-1pux" {
					entries, rawBlobs, onePuxReport, err = wire.UnpackOnePux(output)
				}
				var values []r.Entry
				if err == nil {
					values, err = r.DecodeEntryList(entries)
				}
				if err == nil {
					imported, blobs, droppedLinks, droppedAttachments, unavailableHistory, err = remapImported(values, rawBlobs, action == "import-kdbx" || action == "import-1pux")
				}
			}
		}
		a.post(func() {
			if !a.accept(generation, client) {
				clearTransferBlobs(blobs)
				return
			}
			a.endTask()
			if err != nil {
				if importing {
					a.status = "文件处理失败：" + err.Error()
				} else {
					a.status = transferExportFailure(err)
				}
				return
			}
			if importing {
				a.clearImportPreview()
				a.importEntries = imported
				a.importBlobs = blobs
				a.importOnePuxReport = onePuxReport
				a.importDroppedLinks, a.importDroppedAttachments, a.importUnavailableHistory = droppedLinks, droppedAttachments, unavailableHistory
				a.importChecked = true
				a.status = fmt.Sprintf("解析完成：%d 条，确认后才写入。源导出文件仍在磁盘。", len(imported))
			} else {
				a.status = "已导出到用户选择的位置：" + path
				a.toolCompleted = true
				a.completedAction = action
				a.completedPath = path
			}
		})
	}()
}

func transferExportFailure(err error) string {
	switch {
	case errors.Is(err, vaultformat.ErrAuth):
		return "导出失败：当前主密码不正确，请重新输入"
	case errors.Is(err, os.ErrExist):
		return "导出失败：目标文件已存在，请选择新文件名"
	case errors.Is(err, os.ErrNotExist):
		return "导出失败：目标文件夹不存在，请重新选择位置"
	case errors.Is(err, os.ErrPermission):
		return "无法写入所选位置，请检查权限或重新选择位置"
	case errors.Is(err, vaultstore.ErrExportDestination):
		return "无法创建输出文件，请重新选择位置"
	case errors.Is(err, vaultstore.ErrExportIncomplete):
		return "写入输出失败，已创建的文件可能不完整"
	default:
		return "导出失败：" + err.Error()
	}
}
