package main

import (
	"embed"
	"io/fs"
	"strings"

	"github.com/egoist/mygo/ui"
)

// Only trusted program icons are parsed here. Vault images never enter this path.
//
//go:embed assets/icons/*.svg
var iconFiles embed.FS

var nativeIcons = func() map[string]*ui.SVG {
	out := map[string]*ui.SVG{}
	files, _ := fs.Glob(iconFiles, "assets/icons/*.svg")
	for _, name := range files {
		b, err := iconFiles.ReadFile(name)
		if err != nil {
			panic(err)
		}
		key := strings.TrimSuffix(strings.TrimPrefix(name, "assets/icons/"), ".svg")
		out[key] = ui.MustParseSVG(b)
	}
	return out
}()

var initialPalette = paletteFor(false)
var ink, muted, accent = initialPalette.ink, initialPalette.muted, initialPalette.accent

// visualPalette defines the Steel Vault 4-level surface and semantic token set.
type visualPalette struct {
	canvas, nav, surface, alternate, elevated ui.Color
	selected, hover                           ui.Color
	ink, muted, tertiary                      ui.Color
	line, input                               ui.Color
	accent, accentHover, accentSoft, action   ui.Color
	success, successBG, successBorder         ui.Color
	warning, warningBG, warningBorder         ui.Color
	danger, dangerBG, dangerBorder            ui.Color
	info, infoBG, infoBorder                  ui.Color
}

func paletteFor(dark bool) visualPalette {
	if dark {
		return visualPalette{
			canvas:        ui.Hex("#0F1720"),
			nav:           ui.Hex("#151F2B"),
			surface:       ui.Hex("#1B2532"),
			alternate:     ui.Hex("#212E3E"),
			elevated:      ui.Hex("#243344"),
			selected:      ui.Hex("#2B3F54"),
			hover:         ui.Hex("#273748"),
			ink:           ui.Hex("#F1F5FA"),
			muted:         ui.Hex("#B2C2D2"),
			tertiary:      ui.Hex("#7F93A8"),
			line:          ui.Hex("#2C3B4D"),
			input:         ui.Hex("#43566B"),
			accent:        ui.Hex("#8CB8DC"),
			accentHover:   ui.Hex("#A3C8E6"),
			accentSoft:    ui.Hex("#24394E"),
			action:        ui.Hex("#0F1F2E"),
			success:       ui.Hex("#6ED19B"),
			successBG:     ui.Hex("#183427"),
			successBorder: ui.Hex("#285942"),
			warning:       ui.Hex("#F2BC5A"),
			warningBG:     ui.Hex("#382D1B"),
			warningBorder: ui.Hex("#664E27"),
			danger:        ui.Hex("#F3968E"),
			dangerBG:      ui.Hex("#3E252A"),
			dangerBorder:  ui.Hex("#6E3B42"),
			info:          ui.Hex("#8CB8DC"),
			infoBG:        ui.Hex("#1D3042"),
			infoBorder:    ui.Hex("#34526E"),
		}
	}
	return visualPalette{
		canvas:        ui.Hex("#EDF1F6"),
		nav:           ui.Hex("#F4F7FA"),
		surface:       ui.Hex("#FFFFFF"),
		alternate:     ui.Hex("#F6F9FC"),
		elevated:      ui.Hex("#FFFFFF"),
		selected:      ui.Hex("#E3EDF7"),
		hover:         ui.Hex("#ECF2F8"),
		ink:           ui.Hex("#162A3A"),
		muted:         ui.Hex("#4C6073"),
		tertiary:      ui.Hex("#74879B"),
		line:          ui.Hex("#E2E8F0"),
		input:         ui.Hex("#C7D3E0"),
		accent:        ui.Hex("#2B5B84"),
		accentHover:   ui.Hex("#234C70"),
		accentSoft:    ui.Hex("#E6EFF7"),
		action:        ui.Hex("#FFFFFF"),
		success:       ui.Hex("#1E7A4C"),
		successBG:     ui.Hex("#EBF7F0"),
		successBorder: ui.Hex("#BCE3CE"),
		warning:       ui.Hex("#9A5808"),
		warningBG:     ui.Hex("#FFF6E5"),
		warningBorder: ui.Hex("#F2D29B"),
		danger:        ui.Hex("#B4342E"),
		dangerBG:      ui.Hex("#FDEEEC"),
		dangerBorder:  ui.Hex("#F2BDBA"),
		info:          ui.Hex("#2B5B84"),
		infoBG:        ui.Hex("#EBF3FA"),
		infoBorder:    ui.Hex("#C2D8EC"),
	}
}

func (a *application) darkAppearance() bool {
	preference := a.appearance
	return preference == "dark" || preference == "system" && a.systemDark != nil && a.systemDark()
}

func (a *application) applyVisualTheme(c *ui.Context) {
	dark := a.darkAppearance()
	p := paletteFor(dark)
	a.palette = p
	t := *ui.LightTheme()
	if dark {
		t = *ui.DarkTheme()
	}
	t.Dark = dark
	t.Background = p.surface
	t.Surface = p.surface
	t.SurfaceHover = p.hover
	t.SurfacePressed = p.selected
	t.Text = p.ink
	t.TextMuted = p.muted
	t.Border = p.input
	t.Accent = p.accent
	t.AccentText = p.action
	t.AccentHover = p.accentHover
	t.AccentPressed = p.accent
	t.InactiveAccent = p.accent
	t.Focus = p.accent
	t.Selection = p.selected
	t.Warning = p.warning
	t.Success = p.success
	t.Danger = p.danger
	t.Radius = svRadiusControl
	t.FontSize = 14
	t.Spacing = 4
	t.Inverse = p.ink
	t.InverseText = p.surface
	ink, muted, accent = p.ink, p.muted, p.accent
	c.SetTheme(&t)
}

func nativeIcon(c *ui.Context, name string, size float32) {
	svg := nativeIcons[name]
	if svg == nil {
		svg = nativeIcons["file-text"]
	}
	if svg != nil {
		ui.Icon(c, svg).Size(size, size).Shrink(0)
	}
}

func iconButton(c *ui.Context, name, label string) ui.Element {
	b := ui.ButtonBase(c.Key(label)).Size(svCompactHeight, svCompactHeight).Radius(svRadiusControl).Label(label).Tooltip(label).Cursor(ui.CursorPointer)
	if b.Hovered() {
		b.Background(c.Theme().SurfaceHover)
	}
	b.Children(func() { nativeIcon(c, name, 16) })
	return b
}

func kindIcon(kind string) string {
	return map[string]string{
		"login": "key-round",
		"totp":  "timer",
		"text":  "file-text",
		"card":  "credit-card",
		"phone": "phone",
	}[kind]
}

func (a *application) appearanceButton(c *ui.Context) {
	icon, label, next := "moon", "切换到深色主题", "dark"
	if a.darkAppearance() {
		icon, label, next = "sun", "切换到浅色主题", "light"
	}
	if iconButton(c, icon, label).Clicked() {
		a.setAppearance(next)
	}
}

func divider(c *ui.Context) {
	ui.Box(c).Height(1).Background(ui.RGBA(128, 147, 165, 0.22))
}

func (a *application) hasFailure() bool {
	if a.statusLevel == statusError {
		return true
	}
	for _, word := range []string{"失败", "尚未保存", "无法", "无效", "请输入", "请先"} {
		if strings.Contains(a.status, word) {
			return true
		}
	}
	return false
}
