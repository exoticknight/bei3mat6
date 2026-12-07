package main

import (
	"bytes"
	"image/color"
	"image/png"
	"log"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

const generatorClipboardTimeout = 30 * time.Second

func (a *application) installGeneratorLauncher() (*mygo.Tray, func()) {
	menuItem := func() *mygo.MenuItem {
		return &mygo.MenuItem{
			Label: "密码生成器",
			Click: func(*mygo.MenuItem, *mygo.Window) { a.openGeneratorWindow() },
		}
	}
	if menu := mygo.App.Menu(); menu != nil {
		menu.Append(&mygo.MenuItem{Label: "工具", Submenu: []*mygo.MenuItem{menuItem()}})
	}

	var icon bytes.Buffer
	if err := png.Encode(&icon, nativeIcons["key-round"].Image(32, 32, color.Black)); err != nil {
		log.Printf("password generator tray icon unavailable: %v", err)
		return nil, func() {}
	}
	tray, err := mygo.NewTray(mygo.TrayOptions{
		ID: "bei3mat6.tools", Icon: icon.Bytes(), IconIsTemplate: true,
		ToolTip: "bei3mat6 · 密码生成器", Menu: mygo.NewMenu([]*mygo.MenuItem{menuItem()}),
	})
	if err != nil {
		log.Printf("password generator tray unavailable: %v", err)
		return nil, func() {}
	}
	return tray, tray.Destroy
}

func (a *application) openGeneratorWindow() {
	if win := a.generatorWindow; win != nil {
		win.Show()
		win.Focus()
		return
	}
	a.ensureGeneratorInit()
	state := a.gen
	state.open = false
	var win *mygo.Window
	copyResult := func(_ *ui.Context, value string) {
		a.copyGenerated(win, &state, value, func() bool { return a.generatorWindow == win })
	}
	win = mygo.NewWindow(mygo.WindowOptions{
		Title: "密码生成器", Width: 620, Height: 550, MinWidth: 540, MinHeight: 360,
		Hidden: true, AlwaysOnTop: true,
		Content: ui.View(func(c *ui.Context) {
			a.generatorWindowView(c, &state, copyResult)
			// Keep shared generator preferences synced with inline editor generator.
			a.gen.tab = state.tab
			a.gen.pwOpt = state.pwOpt
			a.gen.pwLenText = state.pwLenText
			a.gen.ppOpt = state.ppOpt
			a.gen.ppWords = state.ppWords
			a.gen.unOpt = state.unOpt
			a.gen.unLenText = state.unLenText
		}),
	})
	a.generatorWindow = win
	win.OnClosed(func() {
		state.clear()
		if a.generatorWindow == win {
			a.generatorWindow = nil
		}
	})
	win.Show()
	win.Focus()
}

func (a *application) generatorWindowView(c *ui.Context, state *generatorState, copyResult func(*ui.Context, string)) {
	a.applyVisualTheme(c)
	p := a.palette
	ui.Column(c).Fill().Padding(20).Gap(12).Background(p.surface).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).TextColor(p.accent).Children(func() { nativeIcon(c, "sparkles", 18) })
			ui.Text(c, "密码生成器").FontSize(19).Bold()
		})
		ui.Scroll(c).Grow(1).MinHeight(0).Children(func() {
			state.panel(c, generatorPanelOptions{palette: p, minLength: 8, copyResult: copyResult})
		})
	})
}

func (a *application) closeGeneratorWindow() {
	if win := a.generatorWindow; win != nil {
		a.generatorWindow = nil
		win.Close()
	}
}

func (a *application) copyGenerated(win *mygo.Window, state *generatorState, value string, active func() bool) {
	// Require a platform bridge which writes an ownership marker and can
	// clear the same clipboard item without removing another owner's text.
	if win == nil || !protectedClipboardOwnership {
		state.status = "当前平台不支持带超时清除的复制。"
		return
	}
	generation := a.generation
	a.generatedClipboardUsed = true
	a.clip.SetGeneration(generation)
	go func() {
		_, stale, err := a.clip.Copy(generation, value, generatorClipboardTimeout)
		win.Update(func() {
			if stale || !active() || a.generation != generation {
				return
			}
			if err != nil {
				state.status = "复制失败，请重试。"
			} else {
				state.status = "已复制，30 秒后自动清除。"
			}
		})
	}()
}
