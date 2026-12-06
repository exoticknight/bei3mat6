package main

import "github.com/egoist/mygo/ui"

// handleShortcuts dispatches global Steel Vault keyboard shortcuts when unlocked.
func (a *application) handleShortcuts(c *ui.Context) {
	if a.busy || a.dialogOpen || !a.ready {
		return
	}
	if c.Shortcut(ui.Cmd, ui.KeyS) {
		if a.settingsPage {
			a.applySecuritySettings()
		} else if !a.toolsPage && !a.audit.open {
			a.save()
		}
		return
	}
	if c.Shortcut(ui.Cmd, ui.KeyL) {
		a.request("lock")
		return
	}
	if c.Shortcut(ui.Cmd, ui.KeyF) && !a.settingsPage && !a.toolsPage && !a.audit.open {
		a.focusSearch = true
		return
	}
	if c.Shortcut(ui.Cmd, ui.KeyE) && !a.editing && !a.settingsPage && !a.toolsPage && !a.audit.open {
		if e := a.current(); e != nil && !e.summaryOnly && e.TrashedAt == 0 {
			a.beginEditing(e)
		}
		return
	}
	if c.Shortcut(ui.Cmd, ui.KeyN) && !a.editing && !a.settingsPage && !a.toolsPage && !a.audit.open {
		kind := "login"
		for _, k := range entryKinds {
			if kindName(k) == a.filter {
				kind = k
				break
			}
		}
		a.add(kind)
		return
	}
	if !a.editing && !a.settingsPage && !a.toolsPage && !a.audit.open {
		if c.Shortcut(0, ui.KeyDown) {
			a.selectRelativeEntry(1)
			return
		}
		if c.Shortcut(0, ui.KeyUp) {
			a.selectRelativeEntry(-1)
			return
		}
	}
	if c.Shortcut(0, ui.KeyEscape) {
		switch {
		case a.confirmDelete:
			a.confirmDelete = false
		case a.confirmEmptyTrash:
			a.confirmEmptyTrash = false
		case a.confirmRestoreHistory:
			a.confirmRestoreHistory = false
		case a.vaultMenu:
			a.vaultMenu = false
		case a.moreMenu:
			a.moreMenu = false
		case a.choosingKind:
			a.choosingKind = false
		case a.gen.open:
			a.gen.open = false
		case a.editing:
			if cur := a.current(); cur != nil && cur.changed {
				a.pending = "ui:cancel-edit"
			} else {
				a.cancelEditing()
			}
		case a.query != "":
			a.navigate("query:")
		}
	}
}
