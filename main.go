package main

import (
	f "bei3mat6.mygo/internal/vaultformat"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/recordcodec"
	"bei3mat6.mygo/internal/securemem"
	"bei3mat6.mygo/internal/sessionhost"
	"bei3mat6.mygo/internal/vaultworker"
	wire "bei3mat6.mygo/internal/workerwire"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

type entry struct {
	summaryDamaged                bool
	searchAccount, searchProvider string
	recordcodec.Entry
	digits, period                    string
	changed                           bool
	encodedSize                       int // cached serialized size, not a persistence marker
	summaryOnly                       bool
	keepSecrets                       uint16
	secretSource                      string
	sourceUpdated                     int64
	savedStamp, sourceStamp           string
	draftCustomID, draftCustomVersion f.ID
	customKind, tagDraft              string
	urlRuleMode, urlPreview           string
	urlRowKeys                        []uint64
	urlNextKey                        uint64
}
type application struct {
	summariesLoading, summariesIncomplete                          bool
	cancelSummaryScan                                              context.CancelFunc
	restoreSerial                                                  uint64
	draftOrigins                                                   map[string]string
	local                                                          localPreferences
	preferencesPath                                                string
	dialogOpen, focusVaultPicker, savingInline                     bool
	restoreClient                                                  *vaultworker.Client
	restoreState                                                   vaultworker.State
	restoreSource                                                  string
	restoring                                                      bool
	afterDraftAction                                               func()
	sealingDraftCopies                                             bool
	confirmDiscardTarget, discardDependentsConfirmed               string
	confirmDiscardNext                                             func()
	confirmStaleDrafts, staleDraftFork                             bool
	toolStep                                                       int
	entryAdvanced                                                  bool
	textExportID                                                   string
	transferDetails                                                bool
	completedCount                                                 int
	customAuto, customClip                                         bool
	failureDetails, importChecked, toolCompleted, recoveryAdvanced bool
	completedAction, completedPath                                 string

	editing, newEditing, focusDetail, moreMenu, vaultMenu bool
	editOriginal                                          *entry
	recent                                                []string
	appearance                                            string
	toolSection                                           string
	sortOrder                                             string
	systemDark                                            func() bool
	palette                                               visualPalette
	shown                                                 map[string]bool

	clipboardTimer                                                     *time.Timer
	clipboardSequence                                                  uint64
	pendingClipboardToken                                              string
	systemLockUnavailable                                              bool
	clip                                                               secretClipboardController
	editLinks                                                          bool
	linkQuery                                                          string
	importEntries                                                      []*entry
	importBlobs                                                        []wire.TransferBlob
	importOnePuxReport                                                 wire.OnePuxReport
	importDroppedLinks, importDroppedAttachments                       int
	importUnavailableHistory                                           int
	worker                                                             *vaultworker.Client
	state                                                              vaultworker.State
	cancel                                                             context.CancelFunc
	generation                                                         uint64
	ready, busy, creating, allowClose                                  bool
	masterPassword, confirmation, pending, lastCopied                  string
	entries                                                            []*entry
	deleted                                                            map[string]bool
	known                                                              map[string]bool
	selected, filter, query, status, path, workerPath                  string
	dirty, confirmDelete, confirmEmptyTrash, choosingKind, synthetic   bool
	kdf                                                                uint16
	win                                                                *mygo.Window
	postUI                                                             func(func())
	onSessionLocked                                                    func()
	detailLoading                                                      bool
	detailError                                                        string
	detailSerial                                                       uint64
	secretValues                                                       map[string]string
	secretExpiry                                                       map[string]time.Time
	pendingSecretCopy                                                  string
	otpCurrent, otpNext                                                string
	otpProfile                                                         string
	otpEnd                                                             int64
	otpLoading                                                         bool
	settings                                                           recordcodec.Settings
	settingsDirty                                                      bool
	settingsPage, toolsPage                                            bool
	autoSeconds, clipSeconds                                           string
	lastActivity, lastEdit                                             time.Time
	draftEdit, draftAttemptedEdit                                      uint64
	draftSaving, saveQueued, lockAfterDraft                            bool
	afterDraftSave                                                     string
	draftIDs                                                           map[string]bool
	baseUpdated                                                        map[string]int64
	recoveredDrafts                                                    []storedDraft
	draftPrompt                                                        bool
	toolAction, toolPassword, toolNew, toolConfirm, toolPath, toolCode string
	recoveryMode                                                       bool
	recoveryConsent                                                    bool
	gen                                                                generatorState
	formGenerator                                                      generatorState
	generatorWindow                                                    *mygo.Window
	generatedClipboardUsed                                             bool
	historyOpen                                                        bool
	historySecretKey, historySecretVal                                 string
	historySecretExp                                                   time.Time
	attach                                                             attachmentState
	audit                                                              auditState
	qr                                                                 qrState
	capture screenCaptureState

	// Steel Vault UI state (never holds plaintext secrets).
	statusLevel    statusLevel
	toasts         []toastMessage
	toastSeq       uint64
	copiedKey      string
	copiedUntil    time.Time
	tagsExpanded   bool
	activeTag      string
	auditFilter    string
	settingsTab    int
	dataTab        int
	urlPreviewOpen bool
	focusSearch               bool
	drawerOpen                bool
	sidebarWidth              float32
	listWidth                 float32
	formShown                 map[string]bool
	confirmRestoreHistory     bool
	confirmRestoreHistoryIdx  int
}

func (a *application) current() *entry {
	for _, e := range a.entries {
		if e.ID == a.selected {
			return e
		}
	}
	return nil
}
func (a *application) touch(e *entry) {
	e.Updated = max(e.Created, time.Now().UnixMilli())
	e.changed = true
	a.dirty = true
	a.confirmDelete = false
	a.markEdit()
}

func (a *application) markEdit() {
	a.lastEdit = time.Now()
	a.draftEdit++
}
func (a *application) add(kind string) {
	if a.blockWritesDuringSummaryScan() {
		return
	}
	e, err := newEntry(kind)
	if err != nil {
		a.status = err.Error()
		return
	}
	a.entries = append([]*entry{e}, a.entries...)
	if a.activeTag != "" && len(e.Tags) == 0 {
		e.Tags = append(e.Tags, a.activeTag)
	}
	a.editing, a.newEditing, a.editOriginal, a.focusDetail = true, true, nil, true
	if a.filter != kindName(kind) {
		a.filter = "全部条目"
	}
	a.selected, a.query = e.ID, ""
	a.hideSecrets()
	a.confirmDelete, a.choosingKind = false, false
	a.touch(e)
	a.notify(statusInfo, "已新建"+kindName(kind)+"，保存后写入资料库")
}
func (a *application) matches(e *entry) bool {
	if a.filter == "回收站" {
		if e.TrashedAt == 0 {
			return false
		}
	} else if a.filter == "归档" {
		if !e.Archived || e.TrashedAt > 0 {
			return false
		}
	} else {
		if e.TrashedAt > 0 || e.Archived {
			return false
		}
		if a.filter == "收藏" && !e.Favorite {
			return false
		}
		if a.filter == "最近使用" && !slices.Contains(a.recent, e.ID) {
			return false
		}
		if a.filter != "全部条目" && a.filter != "收藏" && a.filter != "最近使用" && kindName(e.Kind) != a.filter {
			return false
		}
		if a.activeTag != "" && !slices.Contains(e.Tags, a.activeTag) {
			return false
		}
	}
	q := strings.ToLower(strings.TrimSpace(a.query))
	if e.summaryDamaged {
		return q == ""
	}
	if q == "" {
		return true
	}
	account, provider := e.searchAccount, e.searchProvider
	if !e.summaryOnly {
		if e.Login != nil {
			account = e.Login.Username
		}
		if e.TOTP != nil {
			account, provider = e.TOTP.Account, e.TOTP.Provider
		}
	}
	if strings.Contains(strings.ToLower(e.Title), q) || strings.Contains(strings.ToLower(account), q) || strings.Contains(strings.ToLower(provider), q) {
		return true
	}
	if !e.summaryOnly && e.Login != nil && strings.Contains(strings.ToLower(e.Login.URL), q) {
		return true
	}
	for _, u := range e.URLs {
		if strings.Contains(strings.ToLower(u.Value), q) {
			return true
		}
	}
	for _, tag := range e.Tags {
		if strings.Contains(strings.ToLower(tag), q) {
			return true
		}
	}
	return false
}
func (a *application) copy(c *ui.Context, s string) {
	generation := a.generation
	seconds := a.settings.ClipboardSeconds
	if a.win != nil {
		a.clip.SetGeneration(generation)
		delay := time.Duration(seconds) * time.Second
		go func() {
			_, stale, err := a.clip.Copy(generation, s, delay)
			a.post(func() {
				if stale || generation != a.generation || !a.ready {
					return
				}
				if err != nil {
					a.status = "复制失败：" + err.Error()
				} else {
					a.status = "已复制到剪贴板"
				}
				if a.win != nil {
					a.win.Invalidate()
				}
			})
		}()
		return
	}
	c.WriteClipboardThen(s, func(err error) {
		if generation != a.generation || !a.ready {
			if err == nil && mygo.Clipboard.ReadText() == s {
				mygo.Clipboard.Clear()
			}
			return
		}
		if err != nil {
			a.status = "复制失败：" + err.Error()
		} else {
			a.status = "已复制到剪贴板"
			a.lastCopied = s
			if a.clipboardTimer != nil {
				a.clipboardTimer.Stop()
			}
			a.clipboardSequence++
			sequence := a.clipboardSequence
			if seconds > 0 {
				a.clipboardTimer = time.AfterFunc(time.Duration(seconds)*time.Second, func() {
					a.post(func() {
						if generation == a.generation && sequence == a.clipboardSequence && a.lastCopied != "" && mygo.Clipboard.ReadText() == a.lastCopied {
							mygo.Clipboard.Clear()
							a.lastCopied = ""
						}
					})
				})
			}
		}
	})
}
func label(c *ui.Context, text string) { ui.Text(c, text).FontSize(12).TextColor(c.Theme().TextMuted) }
func (a *application) field(c *ui.Context, e *entry, name string, value *string, password bool) {
	ui.Column(c).Gap(7).AlignItems(ui.Stretch).Children(func() {
		label(c, name)
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			bound := value
			temporary := ""
			if password && e.keepSecrets&secretField(name) != 0 && a.revealed(name) {
				temporary = a.secretValues[name]
				bound = &temporary
			}
			input := svInput(c.Key(name), bound).Label("编辑" + name).Grow(1).MinWidth(0)
			if password {
				input.OnCopy(func(sel string) bool {
					// The keyboard event can outlive the context that built
					// this editor. Use the next live frame for the copy.
					a.pendingSecretCopy = sel
					return true
				})
				if !a.revealed(name) {
					input.Password()
				}
			}
			if password && e.keepSecrets&secretField(name) != 0 {
				input.Placeholder("保留原值")
				if iconButton(c, "close", "清空"+name).Size(svCtrlHeight, svCtrlHeight).Clicked() {
					e.keepSecrets &^= secretField(name)
					*value = ""
					a.touch(e)
				}
			}
			if input.Changed() {
				if bound != value {
					*value = *bound
				}
				e.keepSecrets &^= secretField(name)
				a.touch(e)
			}
			if password {
				text := "显示"
				if a.revealed(name) {
					text = "隐藏"
				}
				glyph := "eye"
				if a.revealed(name) {
					glyph = "eye-off"
				}
				if iconButton(c, glyph, text+name).Size(svCtrlHeight, svCtrlHeight).Clicked() {
					if e.keepSecrets&secretField(name) != 0 && a.worker != nil {
						if a.revealed(name) {
							a.shown[name] = false
							a.secretValues[name] = ""
						} else {
							a.fetchSecret(e, name, false)
						}
					} else {
						a.toggleReveal(name)
					}
				}
			}
			hasCopyValue := *value != "" || (password && e.keepSecrets&secretField(name) != 0)
			if hasCopyValue {
				a.svCopyButton(c, "edit-"+name, "复制"+name, func() {
					if password && e.keepSecrets&secretField(name) != 0 && a.worker != nil {
						a.fetchSecret(e, name, true)
					} else {
						a.copy(c, *value)
					}
				})
			}
		})
	})
}

func (a *application) content(c *ui.Context) {
	a.applyVisualTheme(c)
	if a.pendingSecretCopy != "" && a.ready {
		v := a.pendingSecretCopy
		a.pendingSecretCopy = ""
		a.copy(c, v)
	}
	if a.busy && !a.savingInline {
		a.busyView(c)
		return
	}
	ui.Column(c.Key("page")).Fill().Disabled(a.dialogOpen || a.busy).DimDisabled(false).Children(func() { a.pageContent(c) })
	a.renderToasts(c)
}
func (a *application) pageContent(c *ui.Context) {
	if a.restoring && !a.ready {
		a.restoreWelcome(c)
		return
	}
	if !a.ready {
		a.welcomeView(c)
		return
	}
	if a.state.Health.NeedsRecovery {
		a.recoveryView(c)
		return
	}
	if a.confirmDiscardTarget != "" {
		a.discardDependentsView(c)
		return
	}
	if a.pending != "" {
		a.pendingView(c)
		return
	}
	if a.draftPrompt {
		a.draftView(c)
		return
	}
	if a.capture.preview != nil {
		a.screenCaptureView(c)
		return
	}
	a.handleShortcuts(c)
	a.workspaceView(c)
}
func main() {
	if err := enterPlatformRuntime(); err != nil {
		log.Fatal(err)
	}
	if code, handled := runInternalRole(); handled {
		os.Exit(code)
	}
	if len(os.Args) == 2 && os.Args[1] == "--licenses" {
		fmt.Print(securemem.License)
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--check-runtime" {
		os.Exit(checkRuntime(os.Args[2]))
	}
	var initial sessionhost.State
	managed := len(os.Args) > 1 && os.Args[1] == sessionhost.ChildArgument
	inAppCheck := (len(os.Args) == 3 || len(os.Args) == 4) && os.Args[1] == "--check-runtime-in-app"
	if !managed && !inAppCheck {
		exe, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		if err = sessionhost.Run(context.Background(), exe, os.Args[1:], nil); err != nil {
			log.Fatal(err)
		}
		return
	}
	if managed {
		var err error
		initial, err = sessionhost.Decode(os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		os.Args = append(os.Args[:1], os.Args[2:]...)
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); os.Exit(1) }()
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	a := &application{workerPath: exe, filter: "全部条目", deleted: map[string]bool{}, kdf: 1}
	if !inAppCheck {
		a.loadLocalPreferences()
	}

	for _, arg := range os.Args[1:] {
		if arg == "--synthetic" {
			a.synthetic = true
		} else if !strings.HasPrefix(arg, "--") {
			a.path = arg
		}
	}
	if initial.Path != "" {
		a.path = initial.Path
	} else if a.path == "" && !a.creating && len(a.local.RecentVaults) > 0 {
		if info, err := os.Stat(a.local.RecentVaults[0]); err == nil && !info.IsDir() {
			a.path = a.local.RecentVaults[0]
		}
	}
	if initial.Appearance != "" {
		a.appearance = initial.Appearance
	}
	var restart *sessionhost.State
	if managed {
		a.onSessionLocked = func() {
			r := a.win.Bounds()
			restart = &sessionhost.State{
				Path:                  a.path,
				Appearance:            a.appearance,
				X:                     r.X,
				Y:                     r.Y,
				Width:                 r.Width,
				Height:                r.Height,
				PendingClipboardToken: a.pendingClipboardToken,
			}
			a.pendingClipboardToken = ""
			a.allowClose = true
			mygo.App.Quit()
		}
	}

	if !inAppCheck {
		if err := processhost.HardenVault(); err != nil {
			if runtime.GOOS == "darwin" {
				mygo.App.WhenReady(func() {
					_, _ = mygo.Dialog.Message(mygo.MessageOptions{
						Type:    mygo.MessageError,
						Title:   "bei3mat6 无法打开资料库",
						Message: "此 macOS 构建缺少可用的资料库进程隔离。",
					})
					mygo.App.Quit()
				})
				_ = mygo.App.Run()
			}
			log.Fatal(err)
		}
	}
	mygo.App.WhenReady(func() {
		if inAppCheck {
			expectedExecutable := ""
			if len(os.Args) == 4 {
				expectedExecutable = os.Args[3]
			}
			os.Exit(checkRuntimeAt(os.Args[2], expectedExecutable))
		}
		a.systemDark = mygo.Theme.IsDark
		options := mygo.WindowOptions{Title: "bei3mat6", Width: 1180, Height: 820, MinWidth: 760, MinHeight: 650, Content: ui.View(a.view)}
		if initial.Width >= 760 && initial.Height >= 650 {
			options.Width, options.Height, options.X, options.Y = initial.Width, initial.Height, initial.X, initial.Y
		}
		a.win = mygo.NewWindow(options)
		a.win.OnClose(func(e *mygo.CloseEvent) {
			if a.allowClose {
				return
			}
			if a.busy {
				e.PreventDefault()
				a.finish("close")
				return
			}
			if a.dirty {
				e.PreventDefault()
				a.pending = "close"
				a.win.Invalidate()
			}
		})
		mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
			if a.allowClose {
				return
			}
			if a.busy {
				e.PreventDefault()
				a.finish("quit")
				return
			}
			if a.dirty {
				e.PreventDefault()
				a.pending = "quit"
				a.win.Invalidate()
			}
		})
		stopSystemLock, lockWatchErr := startSystemLockWatcher(func(reason string) {
			a.post(func() {
				a.handleSystemLockEvent(reason)
			})
		})
		if lockWatchErr != nil {
			log.Printf("system lock watcher unavailable: %v", lockWatchErr)
			a.systemLockUnavailable = true
		}
		if initial.PendingClipboardToken != "" {
			a.status = "剪贴板正被占用，正在后台等待清除上次复制的秘密"
			a.clip.ResumePendingClear(initial.PendingClipboardToken, func(cleared bool) {
				a.post(func() {
					if !a.ready {
						if cleared {
							a.status = "已清除上次会话复制的剪贴板秘密"
						} else {
							a.status = "剪贴板持续被占用，未能自动清除，请手动清空"
						}
					}
					if a.win != nil {
						a.win.Invalidate()
					}
				})
			})
		}
		a.win.OnClosed(func() {
			stopSystemLock()
			a.clearSession()
		})
		a.win.OnBlur(func() {
			if !a.local.KeepSecretsOnBlur {
				a.hideSecrets()
				a.win.Invalidate()
			}
		})
		_, removeGeneratorTray := a.installGeneratorLauncher()
		a.win.OnClosed(removeGeneratorTray)
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
	if err := stopPlatformParserJobs(); err != nil {
		log.Fatal(err)
	}
	if restart != nil {
		if err := sessionhost.Encode(os.Stdout, *restart); err != nil {
			log.Fatal(err)
		}
		os.Exit(sessionhost.RestartExitCode)
	}
}
