package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"bei3mat6.mygo/internal/vaultworker"
	"github.com/egoist/mygo/ui"
)

func isTextExport(action string) bool {
	return action == "export-text" || action == "export-text-age"
}

func (a *application) textExportActions(c *ui.Context, e *entry) {
	if !a.ready || e.changed || !a.persisted(e.ID) || e.TrashedAt != 0 {
		return
	}
	ui.Row(c).Padding(4, 0).Gap(8).Children(func() {
		if svCompactButton(c, "导出原始文本").Clicked() {
			a.openTextExport(e, "export-text")
		}
		if svCompactButton(c, "导出加密原始文本").Clicked() {
			a.openTextExport(e, "export-text-age")
		}
	})
}

func (a *application) openTextExport(e *entry, action string) {
	if a.busy || a.dialogOpen || a.draftSaving || !a.ready || a.worker == nil || a.editing || e.changed || e.TrashedAt != 0 || !a.persisted(e.ID) {
		return
	}
	a.performNavigation("transfer")
	a.chooseTool(action)
	a.textExportID = e.ID
}

func (a *application) textExportForm(c *ui.Context) {
	p := a.palette
	a.svBanner(c, statusInfo, "仅导出该资料已保存的正文，不包含标题、备注、附件与历史版本。", "", nil)
	fileInput(c, "文本输出路径", "文件位置", &a.toolPath, func() { a.pickToolPath(false) })
	a.formInput(c, "文本导出当前主密码", "当前主密码", &a.toolPassword, true)
	if a.toolAction == "export-text-age" {
		a.formInput(c, "文本导出文件密码", "独立导出密码", &a.toolNew, true)
		a.svPasswordStrength(c, a.toolNew, 12)
		a.formInput(c, "文本导出确认密码", "确认导出密码", &a.toolConfirm, true)
		ui.Text(c, "建议 12 个字符以上且与主密码不同，可使用 age 工具离线解密。").FontSize(12).TextColor(p.muted)
		svCheckbox(c, &a.recoveryConsent, "确认导出 age 加密文件")
	} else {
		a.svBanner(c, statusError, "正文将以未加密的明文 UTF-8 文本保存到磁盘。", "", nil)
		svCheckbox(c, &a.recoveryConsent, "确认导出明文")
	}
}

// textExportPath rejects network and device paths before any filesystem call.
// Both slash forms can start a Windows UNC path.
func textExportPath(path string) (string, bool) {
	if !filepath.IsAbs(path) || strings.HasPrefix(strings.ReplaceAll(path, `\`, "/"), "//") {
		return "", false
	}
	return filepath.Clean(path), true
}

func (a *application) runTextExport() {
	if a.busy || a.dialogOpen || a.draftSaving || !a.ready || a.worker == nil || !a.recoveryConsent || !isTextExport(a.toolAction) {
		return
	}
	action := a.toolAction
	if a.toolPassword == "" || len(a.toolPassword) > vaultworker.MaxTextExportPasswordBytes {
		a.status = "请输入有效的当前主密码"
		return
	}
	if action == "export-text-age" {
		switch {
		case len(a.toolNew) == 0 || !utf8.ValidString(a.toolNew) || len(a.toolNew) > vaultworker.MaxTextExportPasswordBytes:
			a.status = "请输入有效的导出密码（非空、最多 4096 字节）"
			return
		case a.toolNew != a.toolConfirm:
			a.status = "两次导出密码不一致"
			return
		case vaultworker.TextExportReusesCurrentPassword([]byte(a.toolPassword), []byte(a.toolNew)):
			a.status = "请输入与当前主密码不同的导出密码"
			return
		}
	}
	path, ok := textExportPath(a.toolPath)
	if !ok {
		a.status = "请输入本地文件的绝对路径"
		return
	}
	id, err := entryID(a.textExportID)
	if err != nil {
		a.status = "无法定位文本资料，请重新选择"
		return
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			a.status = "无法导出到已有文件，请选择新文件名"
		} else {
			a.status = "无法访问输出位置：" + err.Error()
		}
		return
	}
	current := []byte(a.toolPassword)
	var passphrase []byte
	if action == "export-text-age" {
		passphrase = []byte(a.toolNew)
	}
	a.toolPassword, a.toolNew, a.toolConfirm = "", "", ""
	client, generation, revision := a.worker, a.generation, a.state.Revision
	ctx := a.begin("正在导出已保存正文…")
	go func() {
		defer clear(current)
		defer clear(passphrase)
		data, err := client.ExportTextBody(ctx, id, revision, current, passphrase)
		defer clear(data)
		if err == nil {
			reader := bytes.NewReader(data)
			err = writeAttachmentExport(ctx, path, markExportedAttachmentUntrusted, func(buf []byte, offset uint64) (int, error) {
				return reader.ReadAt(buf, int64(offset))
			})
		}
		a.post(func() {
			if !a.accept(generation, client) {
				return
			}
			a.endTask()
			if err != nil {
				a.status = fmt.Sprintf("文本导出失败：%v", err)
				return
			}
			a.status = "已导出到用户选择的位置"
			a.toolCompleted = true
			a.completedAction = action
			a.completedPath = path
		})
	}()
}
