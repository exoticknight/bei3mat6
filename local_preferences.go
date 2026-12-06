package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Local metadata only: no credentials or entry contents. It is intentionally
// independent of the vault's encrypted settings and revision.
type localPreferences struct {
	Appearance        string
	BackupDirectory   string
	Backups           map[string]time.Time
	RecentVaults      []string
	KeepSecretsOnBlur bool
}

func (a *application) loadLocalPreferences() {
	dir, err := os.UserConfigDir()
	if err != nil {
		return
	}
	a.preferencesPath = filepath.Join(dir, "bei3mat6", "preferences.json")
	b, err := os.ReadFile(a.preferencesPath)
	if err == nil && len(b) <= 1<<20 {
		_ = json.Unmarshal(b, &a.local)
	}
	a.appearance = a.local.Appearance
	if a.appearance != "dark" && a.appearance != "system" {
		a.appearance = "light"
	}
}
func (a *application) saveLocalPreferences() error {
	if a.preferencesPath == "" {
		return nil
	} // isolated synthetic applications
	b, err := json.Marshal(a.local)
	if err != nil {
		return err
	}
	dir := filepath.Dir(a.preferencesPath)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "preferences-*.tmp")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(b)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, a.preferencesPath)
}
func (a *application) setAppearance(theme string) {
	a.appearance, a.local.Appearance = theme, theme
	if err := a.saveLocalPreferences(); err != nil {
		a.notify(statusWarn, "外观已生效，本机偏好保存失败："+err.Error())
	}
}
func (a *application) setHideSecretsOnBlur(hide bool) {
	a.local.KeepSecretsOnBlur = !hide
	if err := a.saveLocalPreferences(); err != nil {
		a.notify(statusWarn, "设置已生效，本机偏好保存失败："+err.Error())
		return
	}
	if hide {
		a.notify(statusSuccess, "已开启：切换窗口时自动隐藏明文")
	} else {
		a.notify(statusInfo, "已关闭：切换窗口时保持明文显示（仍受自动隐藏计时保护）")
	}
}
func (a *application) backupKey() string {
	path, _ := filepath.Abs(a.path)
	return filepath.Clean(path)
}
func (a *application) backupDescription() string {
	t := a.local.Backups[a.backupKey()]
	if t.IsZero() {
		return "尚未记录备份"
	}
	text := "上次备份：" + t.Local().Format("2006-01-02 15:04")
	if time.Since(t) >= 30*24*time.Hour {
		text += " · 已超过30天，建议备份"
	}
	return text
}
func (a *application) recordRecentVault(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	abs, err := filepath.Abs(path)
	if err == nil {
		path = filepath.Clean(abs)
	}
	next := make([]string, 0, 8)
	next = append(next, path)
	for _, p := range a.local.RecentVaults {
		if strings.EqualFold(filepath.Clean(p), path) {
			continue
		}
		next = append(next, p)
		if len(next) >= 8 {
			break
		}
	}
	a.local.RecentVaults = next
	_ = a.saveLocalPreferences()
}
func (a *application) removeRecentVault(path string) {
	next := make([]string, 0, len(a.local.RecentVaults))
	for _, p := range a.local.RecentVaults {
		if !strings.EqualFold(filepath.Clean(p), filepath.Clean(path)) {
			next = append(next, p)
		}
	}
	a.local.RecentVaults = next
	_ = a.saveLocalPreferences()
}
func (a *application) recordBackup(path string) {
	if a.local.Backups == nil {
		a.local.Backups = map[string]time.Time{}
	}
	a.local.Backups[a.backupKey()] = time.Now()
	a.local.BackupDirectory = filepath.Dir(path)
	if err := a.saveLocalPreferences(); err != nil {
		a.status += "；本机备份记录保存失败：" + err.Error()
	}
}
func (a *application) suggestedOutput(action string) string {
	ext := "b3vault"
	if isTransfer(action) {
		switch action {
		case "export-bitwarden":
			ext = "json"
		case "export-text":
			ext = "txt"
		case "export-text-age":
			ext = "txt.age"
		default:
			parts := strings.Split(action, "-")
			ext = parts[len(parts)-1]
		}
	}
	name := strings.TrimSuffix(filepath.Base(a.path), filepath.Ext(a.path))
	if name == "" || name == "." {
		name = "我的资料库"
	}
	suffix := "备份"
	if action == "restore" {
		suffix = "恢复"
	} else if isTransfer(action) {
		suffix = "导出"
	}
	dir := a.local.BackupDirectory
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, "Documents")
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%s-%s.%s", name, suffix, time.Now().Format("20060102-150405"), ext))
}
