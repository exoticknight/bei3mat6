package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func (a *application) workspaceView(c *ui.Context) {
	p := a.palette
	width, _ := c.Size()
	narrow := width < 760
	compact := width >= 760 && width < 1120

	ui.Column(c).Fill().AlignItems(ui.Stretch).Background(p.surface).Children(func() {
		a.appbarView(c, narrow)
		ui.Row(c).Grow(1).MinHeight(0).AlignItems(ui.Stretch).Children(func() {
			if !narrow {
				a.sidebarView(c, compact)
			}
			if a.settingsPage {
				a.settingsView(c)
			} else if a.toolsPage {
				a.toolsView(c)
			} else if a.audit.open {
				a.auditView(c)
			} else {
				ui.Column(c).Grow(1).MinWidth(0).MinHeight(0).AlignItems(ui.Stretch).Children(func() {
					a.recoveredDeletionView(c)
					if a.systemLockUnavailable {
						ui.Box(c).Padding(8, 20, 0).Children(func() {
							a.svBanner(c, statusWarn, "系统锁屏不会自动锁库，请手动锁定", "", nil)
						})
					}
					if a.hasFailure() && !a.editing {
						ui.Box(c).Padding(8, 20, 0).Children(func() {
							a.svBanner(c, statusError, a.status, "关闭", func() { a.status, a.statusLevel = "", statusNone })
						})
					}
					// A scope never implicitly opens another entry.
					if e := a.current(); !a.editing && a.selected != "" && (e == nil || !a.matches(e)) {
						a.evictSavedViews()
						a.selected, a.focusDetail = "", false
						a.hideSecrets()
					}
					showDetail := a.focusDetail && a.selected != ""
					ui.Row(c).Grow(1).MinHeight(0).AlignItems(ui.Stretch).Children(func() {
						if !narrow || !showDetail {
							a.listView(c, narrow, compact)
						}
						if !narrow || showDetail {
							a.detailView(c, narrow)
						}
					})
				})
			}
		})
	})

	// Narrow sidebar drawer overlay.
	if narrow && a.drawerOpen {
		ui.Overlay(c, func() {
			ui.Row(c).Fill().Background(ui.RGBA(10, 18, 28, 0.45)).AlignItems(ui.Stretch).Children(func() {
				a.sidebarView(c, true)
				if ui.ButtonBase(c.Key("drawer-backdrop")).Grow(1).Label("关闭导航栏").Clicked() {
					a.drawerOpen = false
				}
			})
		})
	}

	// Destructive confirmation modals over workspace.
	if a.confirmDelete {
		if e := a.current(); e != nil && e.TrashedAt > 0 {
			a.renderModal(c, "彻底删除资料？", func() {
				ui.Text(c, fmt.Sprintf("「%s」将被立即彻底删除，无法恢复，且相关条目关联会一并解除。", e.Title)).FontSize(14).TextColor(p.muted)
			}, func() {
				if svButton(c, "取消").Clicked() {
					a.confirmDelete = false
				}
				if a.svDangerButton(c, "确认彻底删除").Clicked() {
					a.deleteEntry(e)
				}
			})
		}
	}
	if a.confirmEmptyTrash {
		trashedTotal := 0
		for _, x := range a.entries {
			if x.TrashedAt > 0 && a.known[x.ID] {
				trashedTotal++
			}
		}
		a.renderModal(c, "清空回收站？", func() {
			ui.Text(c, fmt.Sprintf("将彻底删除回收站中的 %d 条资料并解除相关关联，此操作无法撤销。", trashedTotal)).FontSize(14).TextColor(p.muted)
		}, func() {
			if svButton(c, "取消").Clicked() {
				a.confirmEmptyTrash = false
			}
			if a.svDangerButton(c, fmt.Sprintf("确认清空 (%d)", trashedTotal)).Clicked() {
				a.emptyTrash()
			}
		})
	}
	if a.confirmRestoreHistory {
		if e := a.current(); e != nil && a.confirmRestoreHistoryIdx >= 0 && a.confirmRestoreHistoryIdx < len(e.History) {
			idx := a.confirmRestoreHistoryIdx
			snap := e.History[idx]
			ts := time.UnixMilli(snap.SavedAt).Local().Format("2006-01-02 15:04:05")
			a.renderModal(c, "回滚到历史版本？", func() {
				ui.Text(c, fmt.Sprintf("将把「%s」恢复为 #%d（%s）的内容。当前版本会自动保留为一条新的历史记录。", e.Title, idx+1, ts)).FontSize(14).TextColor(p.muted)
			}, func() {
				if svButton(c, "取消").Clicked() {
					a.confirmRestoreHistory = false
				}
				if svPrimaryButton(c, "确认回滚").Clicked() {
					a.confirmRestoreHistory = false
					a.restoreHistorySnapshot(e, idx)
				}
			})
		} else {
			a.confirmRestoreHistory = false
		}
	}
}

func (a *application) appbarView(c *ui.Context, narrow bool) {
	p := a.palette
	ui.Row(c).Height(52).Padding(8, 16).Gap(10).AlignItems(ui.Center).Background(p.nav).Border(1, p.line).BorderWidth(0, 0, 1, 0).Children(func() {
		if narrow {
			if iconButton(c, "menu", "展开导航").Clicked() {
				a.drawerOpen = !a.drawerOpen
			}
		}
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).TextColor(p.accent).Children(func() { nativeIcon(c, "shield-check", 18) })
			if !narrow {
				ui.Text(c, "bei3mat6").FontSize(16).Bold()
			}
		})

		vaultName := "我的资料库"
		if strings.TrimSpace(a.path) != "" {
			if base := strings.TrimSuffix(filepath.Base(a.path), filepath.Ext(a.path)); base != "" && base != "." {
				vaultName = base
			}
		}
		svMenuButton(c.Key("vault-menu"), vaultName, func(m *ui.Menu) {
			m.Item(vaultName).Subtitle(fmt.Sprintf("Vault v1 · %d 条资料", len(a.entries))).Disabled(true)
			if a.synthetic && len(a.known) == 0 && a.dirty {
				m.Separator()
				if m.Item("保存合成样例").Chosen() {
					a.save()
				}
			}
			hasRecent := false
			for _, rp := range a.local.RecentVaults {
				if !strings.EqualFold(filepath.Clean(rp), filepath.Clean(a.path)) {
					hasRecent = true
					break
				}
			}
			if hasRecent {
				m.Separator()
				for _, rp := range a.local.RecentVaults {
					other := rp
					if strings.EqualFold(filepath.Clean(other), filepath.Clean(a.path)) {
						continue
					}
					otherName := strings.TrimSuffix(filepath.Base(other), filepath.Ext(other))
					if m.Item("切换："+otherName).Subtitle(other).Chosen() {
						a.request("switch:" + other)
					}
				}
			}
			m.Separator()
			if m.Item("锁定资料库").Shortcut(ui.Cmd, ui.KeyL).Chosen() {
				a.request("lock")
			}
		}).Label("资料库菜单")

		if a.synthetic {
			svBadge(c, "合成测试", p.warning, p.warningBG, p.warningBorder)
		}
		ui.Box(c).Grow(1)
		if a.savingInline {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Spinner(c).Size(14, 14)
				ui.Text(c, "保存中…").FontSize(12).TextColor(p.muted)
			})
		}
		if iconButton(c, "sparkles", "密码生成器").Clicked() {
			a.openGeneratorWindow()
		}
		a.appearanceButton(c)
		lockBtn := svCompactButton(c, "锁定").Label("锁定密码库").Tooltip("锁定资料库 (Cmd/Ctrl+L)")
		if lockBtn.Clicked() {
			a.request("lock")
		}
	})
}

func (a *application) sidebarView(c *ui.Context, compact bool) {
	p := a.palette
	w := float32(200)
	if compact {
		w = 180
	}
	// Collect unique tags and counts from active entries.
	tagCounts := map[string]int{}
	for _, e := range a.entries {
		if e.TrashedAt > 0 || e.Archived {
			continue
		}
		for _, tag := range e.Tags {
			tagCounts[tag]++
		}
	}
	tags := make([]string, 0, len(tagCounts))
	for tag := range tagCounts {
		tags = append(tags, tag)
	}
	slices.Sort(tags)

	ui.Column(c).Width(w).Shrink(0).Padding(12, 10, 10).Gap(2).Background(p.nav).Border(1, p.line).BorderWidth(0, 1, 0, 0).AlignItems(ui.Stretch).Children(func() {
		ui.Scroll(c.Key("sidebar-scroll")).Grow(1).MinHeight(0).Children(func() {
			ui.Column(c).Gap(2).AlignItems(ui.Stretch).Children(func() {
				scopes := []struct {
					key, icon string
					sepBefore bool
				}{
					{"全部条目", "grid", false},
					{"收藏", "star", false},
					{"最近使用", "clock", false},
					{"密码", "key-round", true},
					{"动态口令", "timer", false},
					{"文本", "file-text", false},
					{"银行卡", "credit-card", false},
					{"电话", "phone", false},
					{"归档", "archive", true},
					{"回收站", "trash-2", false},
				}
				for _, sc := range scopes {
					if sc.sepBefore {
						ui.Box(c).Height(6)
						divider(c)
						ui.Box(c).Height(6)
					}
					count := a.scopeCount(sc.key)
					active := !a.settingsPage && !a.toolsPage && !a.audit.open && a.filter == sc.key
					a.navRow(c, "nav-"+sc.key, sc.icon, displayScope(sc.key), count, active, func() {
						if sc.key == "回收站" || sc.key == "归档" {
							a.activeTag = ""
						}
						a.drawerOpen = false
						a.navigate("filter:" + sc.key)
					})
				}
				if len(tags) > 0 {
					ui.Box(c).Height(6)
					divider(c)
					ui.Box(c).Height(4)
					headerText := fmt.Sprintf("标签 (%d)", len(tags))
					if a.tagsExpanded {
						headerText = "▾ " + headerText
					} else {
						headerText = "▸ " + headerText
					}
					tb := ui.ButtonBase(c.Key("tags-hdr")).Height(28).Padding(4, 10).Gap(6).Radius(svRadiusControl).Label("标签筛选").Cursor(ui.CursorPointer)
					if tb.Hovered() {
						tb.Background(p.hover)
					}
					tb.Children(func() {
						nativeIcon(c, "tag", 14)
						ui.Text(c, headerText).FontSize(12).Bold().TextColor(p.muted).Grow(1)
					})
					if tb.Clicked() {
						a.tagsExpanded = !a.tagsExpanded
					}
					if a.tagsExpanded {
						for _, tag := range tags {
							tName := tag
							active := !a.settingsPage && !a.toolsPage && !a.audit.open && a.activeTag == tName
							a.navRow(c, "tag-"+tName, "tag", tName, tagCounts[tName], active, func() {
								if a.activeTag == tName {
									a.activeTag = ""
								} else {
									a.activeTag = tName
								}
								a.drawerOpen = false
								targetFilter := a.filter
								if targetFilter == "" || targetFilter == "回收站" || targetFilter == "归档" {
									targetFilter = "全部条目"
								}
								if a.settingsPage || a.toolsPage || a.audit.open || targetFilter != a.filter {
									a.navigate("filter:" + targetFilter)
								}
							})
						}
					}
				}
			})
		})

		ui.Box(c).Height(6)
		divider(c)
		ui.Box(c).Height(6)

		// Three non-overlapping unified centers.
		a.navRow(c, "center-audit", "shield", "安全中心", -1, a.audit.open, func() {
			a.drawerOpen = false
			a.navigate("audit")
		})
		a.navRow(c, "center-transfer", "arrow-down-to-line", "数据与迁移", -1, a.toolsPage, func() {
			a.drawerOpen = false
			a.dataTab = 0
			a.navigate("transfer")
		})
		a.navRow(c, "center-settings", "settings", "设置", -1, a.settingsPage, func() {
			a.drawerOpen = false
			a.navigate("settings")
		})
	})
}

func (a *application) navRow(c *ui.Context, key, icon, title string, count int, active bool, onClick func()) {
	p := a.palette
	b := ui.ButtonBase(c.Key(key)).Height(svCompactHeight).Padding(5, 10).Gap(10).Radius(svRadiusControl).Label(title).AccessSelected(active).Cursor(ui.CursorPointer)
	if active {
		b.Background(p.selected).TextColor(p.accent)
	} else if b.Hovered() {
		b.Background(p.hover)
	}
	b.Children(func() {
		nativeIcon(c, icon, 16)
		ui.Text(c, title).FontSize(13).Grow(1).SingleLine()
		if count >= 0 {
			ui.Text(c, fmt.Sprint(count)).FontSize(11).TextColor(p.tertiary)
		}
	})
	if b.Clicked() {
		onClick()
	}
}

func (a *application) scopeCount(f string) int {
	count := 0
	for _, e := range a.entries {
		switch f {
		case "回收站":
			if e.TrashedAt > 0 {
				count++
			}
		case "归档":
			if e.Archived && e.TrashedAt == 0 {
				count++
			}
		default:
			if e.TrashedAt > 0 || e.Archived {
				continue
			}
			if f == "全部条目" || (f == "收藏" && e.Favorite) || (f == "最近使用" && slices.Contains(a.recent, e.ID)) || kindName(e.Kind) == f {
				count++
			}
		}
	}
	return count
}

func displayScope(f string) string {
	if f == "全部条目" {
		return "全部资料"
	}
	return f
}

func (a *application) visibleEntries() ([]*entry, int) {
	if a.sortOrder == "" {
		a.sortOrder = "最近修改"
	}
	entries := append([]*entry(nil), a.entries...)
	slices.SortStableFunc(entries, func(x, y *entry) int {
		if a.filter == "最近使用" {
			return slices.Index(a.recent, x.ID) - slices.Index(a.recent, y.ID)
		}
		if a.sortOrder == "按标题" {
			return strings.Compare(x.Title, y.Title)
		}
		if x.Updated > y.Updated {
			return -1
		}
		if x.Updated < y.Updated {
			return 1
		}
		return 0
	})

	var matches []*entry
	damaged := 0
	for _, e := range entries {
		if a.matches(e) {
			matches = append(matches, e)
		}
		if e.summaryDamaged {
			damaged++
		}
	}
	return matches, damaged
}

func (a *application) selectRelativeEntry(delta int) {
	matches, _ := a.visibleEntries()
	if len(matches) == 0 {
		return
	}
	idx := -1
	for i, e := range matches {
		if e.ID == a.selected {
			idx = i
			break
		}
	}
	next := 0
	if idx < 0 {
		if delta < 0 {
			next = len(matches) - 1
		}
	} else {
		next = max(0, min(len(matches)-1, idx+delta))
	}
	if matches[next].ID != a.selected {
		a.navigate("select:" + matches[next].ID)
	}
}

func (a *application) listView(c *ui.Context, narrow, compact bool) {
	p := a.palette
	matches, damaged := a.visibleEntries()

	w := float32(304)
	if compact {
		w = 264
	}
	col := ui.Column(c).Width(w).Shrink(0).AlignItems(ui.Stretch).Background(p.surface).Border(1, p.line).BorderWidth(0, 1, 0, 0)
	if narrow {
		col.Grow(1).Width(0)
	}
	col.Children(func() {
		ui.Column(c).Padding(16, 14, 10).Gap(10).AlignItems(ui.Stretch).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, displayScope(a.filter)).FontSize(16).Bold().Grow(1).SingleLine()
				if a.filter == "回收站" {
					trashedTotal := 0
					for _, x := range a.entries {
						if x.TrashedAt > 0 && a.known[x.ID] {
							trashedTotal++
						}
					}
					if trashedTotal > 0 {
						if svCompactButton(c, "清空回收站").TextColor(p.danger).Clicked() {
							a.confirmEmptyTrash = true
						}
					}
				} else {
					svMenuButton(c.Key("new-entry-menu"), "+ 新建", func(m *ui.Menu) {
						for _, kind := range entryKinds {
							k := kind
							if m.Item("新建"+kindName(k)).Chosen() {
								if a.editing {
									a.notify(statusWarn, "请先保存或取消当前编辑")
								} else {
									a.add(k)
								}
							}
						}
					}).Label("+ 新建")
				}
			})

			if a.activeTag != "" && a.filter != "回收站" && a.filter != "归档" {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					pill := ui.ButtonBase(c.Key("clear-active-tag")).Padding(3, 10).Gap(5).Radius(999).Background(p.accentSoft).Border(1, p.infoBorder).TextColor(p.accent).Label("清除标签筛选").Cursor(ui.CursorPointer)
					pill.Children(func() {
						ui.Text(c, "#"+a.activeTag).FontSize(11).Bold()
						nativeIcon(c, "close", 11)
					})
					if pill.Clicked() {
						a.activeTag = ""
					}
				})
			}

			query := a.query
			sf := svSearchField(c.Key("entry-search"), &query).Placeholder("搜索标题、账号、网址、标签或类型").Label("搜索条目")
			if a.focusSearch {
				sf.Focus()
				a.focusSearch = false
			}
			if sf.Changed() {
				a.navigate("query:" + query)
			}

			ui.Row(c).AlignItems(ui.Center).Children(func() {
				labelText := fmt.Sprintf("%d 条资料", len(matches))
				if damaged > 0 {
					labelText = fmt.Sprintf("%s · %d 条摘要损坏", labelText, damaged)
				}
				if a.summariesLoading {
					labelText = fmt.Sprintf("读取摘要 %d/%d", len(a.known), a.state.Counts.Entries)
				}
				if a.summariesIncomplete {
					labelText = "搜索不完整 · 请重开资料库"
				}
				ui.Text(c, labelText).FontSize(11).TextColor(p.tertiary).Grow(1).SingleLine()
				svCompactSelect(c, &a.sortOrder, []string{"最近修改", "按标题"}).Label("列表排序").Width(96)
			})
		})

		divider(c)

		if len(matches) == 0 {
			if !a.summariesLoading && !a.summariesIncomplete && damaged == 0 {
				a.emptyListStateView(c)
			}
		} else {
			ui.List(c.Key("entry-list"), nil, len(matches)).Grow(1).MinHeight(0).Padding(6, 8).ItemKey(func(i int) any { return matches[i].ID }).Rows(func(row ui.ListRow) {
				c, e := row.Context, matches[row.Index]
				selected := a.selected == e.ID
				b := ui.ButtonBase(c.Key(e.ID)).Padding(8, 10).Gap(10).Radius(svRadiusControl).Height(58).Label("打开 " + e.Title).AccessSelected(selected).Cursor(ui.CursorPointer)
				if selected {
					b.Background(p.selected)
				} else if b.Hovered() {
					b.Background(p.hover)
				}
				b.ContextMenu(func(m *ui.Menu) {
					a.entryContextMenu(c, m, e)
				})
				b.Children(func() {
					tileBG := p.alternate
					tileFG := p.muted
					if selected {
						tileBG = p.accentSoft
						tileFG = p.accent
					}
					ui.Row(c).Size(32, 32).Radius(svRadiusControl).Background(tileBG).TextColor(tileFG).AlignItems(ui.Center).Justify(ui.Center).Shrink(0).Children(func() {
						nativeIcon(c, kindIcon(e.Kind), 16)
					})
					ui.Column(c).Grow(1).MinWidth(0).Gap(2).Justify(ui.Center).Children(func() {
						ui.Text(c, e.Title).FontSize(13).Bold().SingleLine()
						if sub := entrySubtitle(e); sub != "" {
							ui.Text(c, sub).FontSize(12).TextColor(p.muted).SingleLine()
						}
					})
					if len(e.Attachments) > 0 {
						ui.Box(c).TextColor(p.tertiary).Children(func() { nativeIcon(c, "paperclip", 12) })
					}
					if e.Favorite {
						ui.Box(c).TextColor(p.warning).Children(func() { nativeIcon(c, "star", 13) })
					}
				})
				if b.Clicked() {
					a.navigate("select:" + e.ID)
				}
			})
		}
	})
}

func (a *application) detailView(c *ui.Context, narrow bool) {
	p := a.palette
	ui.Column(c).Grow(1).MinWidth(0).AlignItems(ui.Stretch).Background(p.surface).Children(func() {
		e := a.current()
		if narrow && e != nil && a.focusDetail {
			ui.Row(c).Padding(8, 16).Border(1, p.line).BorderWidth(0, 0, 1, 0).Children(func() {
				if svCompactButton(c, "← 返回列表").Clicked() {
					a.navigate("list")
				}
			})
			if !a.focusDetail {
				return
			}
		}
		if e != nil && e.summaryOnly {
			if !a.focusDetail {
				a.emptyDetailPlaceholder(c, "选择一条资料查看详情")
				return
			}
			if a.detailError != "" {
				ui.Column(c).Fill().AlignItems(ui.Center).Justify(ui.Center).Gap(12).Padding(24).Children(func() {
					ui.Text(c, a.detailError).TextColor(p.danger)
					if svButton(c, "重试").Clicked() {
						a.detailError = ""
						a.ensureCurrentView()
					}
				})
				return
			}
			a.ensureCurrentView()
			ui.Column(c).Fill().AlignItems(ui.Center).Justify(ui.Center).Children(func() {
				ui.Spinner(c).Size(24, 24)
			})
			return
		}
		if e == nil {
			if strings.TrimSpace(a.query) != "" {
				a.emptyDetailPlaceholder(c, "在左侧选择搜索结果查看详情")
				return
			}
			if len(a.known) > 0 || a.summariesLoading {
				a.emptyDetailPlaceholder(c, "选择一条资料查看详情")
				return
			}
			ui.Column(c).Fill().AlignItems(ui.Center).Justify(ui.Center).Gap(14).Padding(24).Children(func() {
				ui.Box(c).TextColor(p.accent).Children(func() { nativeIcon(c, "key-round", 32) })
				ui.Text(c, "添加第一条资料").FontSize(22).Bold()
				ui.Text(c, "所有密码、动态口令、卡片与加密附件都将保存在本地 v1 加密库中。").FontSize(13).TextColor(p.muted)
				ui.Row(c).Gap(10).Children(func() {
					if svPrimaryButton(c, "添加密码").Clicked() {
						a.add("login")
					}
					if a.synthetic && len(a.known) == 0 && a.dirty && svButton(c, "保存合成样例").Label("保存全部更改").Clicked() {
						a.save()
					}
				})
				if !a.state.Health.RecoveryEnabled {
					ui.Box(c).MaxWidth(460).Padding(8, 0, 0).Children(func() {
						a.svBanner(c, statusInfo, "建议前往「设置 → 主密码与恢复码」生成离线恢复码，防止忘记主密码无法找回。", "前往设置", func() {
							a.settingsTab = 2
							a.navigate("settings")
						})
					})
				}
			})
			return
		}

		// Sticky detail top toolbar.
		ui.Row(c).Height(52).Padding(8, 28).Gap(8).AlignItems(ui.Center).Border(1, p.line).BorderWidth(0, 0, 1, 0).Children(func() {
			svBadge(c, kindName(e.Kind), p.accent, p.accentSoft, p.infoBorder)
			if a.editing && e.changed {
				svBadge(c, "未保存", p.warning, p.warningBG, p.warningBorder)
			}
			ui.Box(c).Grow(1)
			if a.editing {
				if svCompactButton(c, "取消").Clicked() {
					a.cancelEditing()
				}
				if svCompactPrimaryButton(c, "保存").Label("保存当前资料").Clicked() {
					a.save()
				}
			} else {
				if e.TrashedAt == 0 {
					favLabel := "收藏"
					if e.Favorite {
						favLabel = "取消收藏"
					}
					favBtn := iconButton(c, "star", favLabel)
					if e.Favorite {
						favBtn.TextColor(p.warning)
					}
					if favBtn.Clicked() {
						a.toggleFavorite(e)
					}
					if svCompactButton(c, "编辑").Label("编辑").Clicked() {
						a.beginEditing(e)
					}
				}
				svMenuButton(c.Key("entry-more-"+e.ID), "···", func(m *ui.Menu) {
					if e.TrashedAt == 0 {
						archLabel := "归档"
						if e.Archived {
							archLabel = "取消归档"
						}
						if m.Item(archLabel).Chosen() {
							a.toggleArchive(e)
						}
						m.Separator()
						if m.Item("移入回收站").Danger().Chosen() {
							a.trashEntry(e)
						}
					} else {
						if m.Item("还原资料").Chosen() {
							a.restoreTrashedEntry(e)
						}
						m.Separator()
						if m.Item("彻底删除").Danger().Chosen() {
							a.confirmDelete = true
						}
					}
				}).Label("更多操作")
				if a.synthetic && len(a.known) == 0 && a.dirty && svCompactPrimaryButton(c, "保存合成样例").Label("保存全部更改").Clicked() {
					a.save()
				}
			}
		})

		ui.Scroll(c.Key("detail-" + e.ID)).Grow(1).MinHeight(0).Children(func() {
			ui.Column(c).Padding(20, 28, 32).AlignItems(ui.Stretch).Children(func() {
				ui.Column(c).MaxWidth(740).AlignItems(ui.Stretch).Gap(16).Children(func() {
					if a.audit.returnBanner {
						a.svBanner(c, statusInfo, "来自安全中心 · 修复并保存后可一键返回复查。", "返回安全中心", func() {
							a.audit.returnBanner = false
							a.navigate("audit")
						})
					}
					if e.summaryDamaged {
						a.svBanner(c, statusWarn, "摘要损坏，此条暂不参与搜索。", "重建摘要", func() {
							if !a.editing && !e.changed {
								a.repairEntrySummary(e)
							}
						})
					}
					if e.TrashedAt > 0 {
						ui.Row(c).Padding(10, 14).Gap(8).Radius(svRadiusControl).Background(p.warningBG).Border(1, p.warningBorder).AlignItems(ui.Center).Children(func() {
							ui.Text(c, "此资料在回收站中，不参与常规搜索。").FontSize(13).TextColor(p.warning).Grow(1)
							if !a.editing && svCompactButton(c, "还原").Clicked() {
								a.restoreTrashedEntry(e)
							}
							if !a.editing && svCompactButton(c, "彻底删除").TextColor(p.danger).Clicked() {
								a.confirmDelete = true
							}
						})
					} else if e.Archived {
						a.svBanner(c, statusInfo, "此资料已归档，默认不出现在主列表中。", "取消归档", func() {
							if !a.editing {
								a.toggleArchive(e)
							}
						})
					}

					if a.editing {
						heading := "编辑" + kindName(e.Kind)
						if a.newEditing {
							heading = "新建" + kindName(e.Kind)
						}
						ui.Text(c, heading).FontSize(22).Bold()
					} else {
						ui.Column(c).Gap(4).Children(func() {
							ui.Text(c, e.Title).FontSize(24).Bold()
							ui.Text(c, "修改于 "+time.UnixMilli(e.Updated).Local().Format("2006-01-02 15:04")).FontSize(12).TextColor(p.tertiary)
						})
					}

					ui.Column(c.Key(e.ID)).Gap(16).AlignItems(ui.Stretch).Children(func() {
						if a.editing {
							a.editor(c, e)
						} else {
							a.readEntry(c, e)
						}
					})
				})
			})
		})
	})
}

func (a *application) entryContextMenu(c *ui.Context, m *ui.Menu, e *entry) {
	if e.TrashedAt > 0 {
		if m.Item("还原资料").Chosen() {
			a.restoreTrashedEntry(e)
		}
		return
	}
	account := ""
	if !e.summaryOnly && e.Login != nil {
		account = e.Login.Username
	} else if !e.summaryOnly && e.TOTP != nil {
		account = e.TOTP.Account
	} else if e.Kind == "login" && e.summarySubtitle != "" && e.summarySubtitle != strings.TrimPrefix(strings.TrimPrefix(e.summaryKeywords, "https://"), "http://") {
		account = e.summarySubtitle
	}
	if (e.Kind == "login" || e.Kind == "totp") && account != "" {
		if m.Item("复制账号").Chosen() {
			a.copy(c, account)
		}
	}
	switch e.Kind {
	case "login":
		if m.Item("复制密码").Chosen() {
			a.copyEntrySecret(c, e, "密码", func(cur *entry) string {
				if cur.Login != nil {
					return cur.Login.Password
				}
				return ""
			})
		}
		if !e.summaryOnly && e.Login != nil {
			urlTarget := strings.TrimSpace(e.Login.URL)
			if isHTTPURL(urlTarget) && m.Item("在浏览器中打开").Chosen() {
				if a.win != nil {
					go func() { _ = mygo.Shell.OpenExternal(urlTarget) }()
				}
			}
		}
	case "card":
		if m.Item("复制卡号").Chosen() {
			a.copyEntrySecret(c, e, "卡号", func(cur *entry) string {
				if cur.Card != nil {
					return cur.Card.Number
				}
				return ""
			})
		}
	case "phone":
		if m.Item("复制电话号码").Chosen() {
			a.copyEntrySecret(c, e, "电话号码", func(cur *entry) string {
				if cur.Phone != nil {
					return strings.TrimSpace(cur.Phone.DialCode + " " + cur.Phone.Number)
				}
				return ""
			})
		}
	case "text":
		if !e.summaryOnly && e.Text != nil && e.Text.Body != "" {
			if m.Item("复制正文").Chosen() {
				a.copy(c, e.Text.Body)
			}
		}
	}
	m.Separator()
	if m.Item("编辑").Chosen() {
		a.navigate("select:" + e.ID)
		if cur := a.current(); cur != nil && !cur.summaryOnly {
			a.beginEditing(cur)
		}
	}
	favLabel := "收藏"
	if e.Favorite {
		favLabel = "取消收藏"
	}
	if m.Item(favLabel).Chosen() {
		a.toggleFavorite(e)
	}
	archLabel := "归档"
	if e.Archived {
		archLabel = "取消归档"
	}
	if m.Item(archLabel).Chosen() {
		a.toggleArchive(e)
	}
	m.Separator()
	if m.Item("移入回收站").Danger().Chosen() {
		a.trashEntry(e)
	}
}

func (a *application) copyEntrySecret(c *ui.Context, e *entry, fieldName string, plain func(*entry) string) {
	a.navigate("select:" + e.ID)
	cur := a.current()
	if cur == nil || cur.ID != e.ID {
		return
	}
	if v := plain(cur); v != "" && cur.keepSecrets&secretField(fieldName) == 0 {
		a.copy(c, v)
		return
	}
	a.fetchSecret(cur, fieldName, true)
}

func isHTTPURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")
}

func (a *application) emptyListStateView(c *ui.Context) {
	p := a.palette
	icon, msg, actionLabel := "grid", "暂无资料", ""
	var onAction func()
	switch {
	case strings.TrimSpace(a.query) != "" && a.activeTag != "":
		icon, msg, actionLabel = "search", fmt.Sprintf("没有同时匹配「%s」与 #%s 的资料", strings.TrimSpace(a.query), a.activeTag), "重置筛选"
		onAction = func() {
			a.activeTag = ""
			a.navigate("query:")
		}
	case strings.TrimSpace(a.query) != "":
		icon, msg, actionLabel = "search", "没有匹配「"+strings.TrimSpace(a.query)+"」的资料", "清除搜索"
		onAction = func() { a.navigate("query:") }
	case a.activeTag != "":
		icon, msg, actionLabel = "tag", "标签 #"+a.activeTag+" 下暂无资料", "清除标签筛选"
		onAction = func() { a.activeTag = "" }
	case a.filter == "回收站":
		icon, msg = "trash-2", "回收站为空"
	case a.filter == "归档":
		icon, msg = "archive", "暂无归档资料"
	case a.filter == "收藏":
		icon, msg = "star", "暂无收藏资料"
	case a.filter == "最近使用":
		icon, msg = "clock", "本次会话尚未查看资料"
	default:
		for _, k := range entryKinds {
			if kindName(k) == a.filter {
				kind := k
				icon, msg, actionLabel = kindIcon(kind), "暂无"+a.filter+"资料", "+ 新建"+a.filter
				onAction = func() { a.add(kind) }
				break
			}
		}
	}
	ui.Column(c).Grow(1).AlignItems(ui.Center).Justify(ui.Center).Padding(24).Gap(10).Children(func() {
		ui.Box(c).TextColor(p.tertiary).Children(func() { nativeIcon(c, icon, 24) })
		ui.Text(c, msg).FontSize(13).TextColor(p.muted)
		if actionLabel != "" && onAction != nil {
			if svCompactButton(c, actionLabel).Clicked() {
				onAction()
			}
		}
	})
}

func (a *application) emptyDetailPlaceholder(c *ui.Context, msg string) {
	p := a.palette
	ui.Column(c).Fill().AlignItems(ui.Center).Justify(ui.Center).Gap(10).Children(func() {
		ui.Box(c).TextColor(p.tertiary).Children(func() { nativeIcon(c, "lock-keyhole", 28) })
		ui.Text(c, msg).FontSize(15).TextColor(p.muted)
	})
}
