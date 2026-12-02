package main

import "strings"

var dataToolActions = []struct{ key, label string }{
	{"password", "更改主密码"}, {"recovery-on", "启用或重新生成恢复码"}, {"recovery-off", "关闭恢复码"},
	{"backup", "创建加密备份"}, {"restore", "恢复到新库"},
	{"import-kdbx", "导入 KDBX"}, {"import-1pux", "导入 1Password (.1pux)"}, {"import-bitwarden", "导入 Bitwarden (JSON/ZIP)"}, {"import-protonpass", "导入 Proton Pass (JSON/ZIP)"}, {"import-browser-csv", "导入浏览器密码 (CSV)"}, {"import-csv", "导入 CSV"}, {"import-json", "导入 JSON"},
	{"export-kdbx", "导出 KDBX"}, {"export-bitwarden", "导出 Bitwarden JSON"}, {"export-csv", "导出 CSV"}, {"export-json", "导出 JSON"},
}

func (a *application) toolsTitle() string {
	if a.toolAction == "restore" {
		switch a.toolStep {
		case 1:
			return "备份内容"
		case 2:
			return "设置新库"
		}
	}
	if a.toolAction == "recovery-on" {
		if a.state.Health.RecoveryEnabled {
			return "重新生成恢复码"
		}
		return "启用恢复码"
	}
	for _, it := range dataToolActions {
		if it.key == a.toolAction {
			return it.label
		}
	}
	switch a.toolAction {
	case "export-text":
		return "导出原始文本"
	case "export-text-age":
		return "导出加密原始文本"
	}
	switch a.toolSection {
	case "transfer":
		return "导入、导出与备份"
	case "import":
		return "导入资料"
	case "backup":
		return "备份与恢复"
	default:
		return "安全设置"
	}
}
func (a *application) showTool(action string) bool {
	switch a.toolSection {
	case "transfer":
		return action == "backup" || action == "restore" || isTransfer(action)
	case "import":
		return strings.HasPrefix(action, "import-")
	case "backup":
		return action == "backup" || action == "restore" || strings.HasPrefix(action, "export-")
	case "tools":
		return action == "password" || strings.HasPrefix(action, "recovery-")
	}
	return true
}
