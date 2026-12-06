package main

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/egoist/mygo/ui"
)

func testApplication(t *testing.T) *application {
	t.Helper()
	entries, err := syntheticEntries()
	if err != nil {
		t.Fatal(err)
	}
	entries[0].Tags = []string{"work", "dev"}
	entries[0].Links = []string{entries[1].ID}
	return &application{
		sessionState: sessionState{
			ready:   true,
			entries: entries,
			deleted: map[string]bool{},
			known:   map[string]bool{entries[0].ID: true},
		},
		navState: navState{
			selected: entries[0].ID,
			filter:   "全部条目",
		},
	}
}

func savePreviewPNG(t *testing.T, dir, name string, view func(*ui.Context), w, h int) {
	t.Helper()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	img := ui.Render(view, w, h, 2)
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}

func TestE2E_UISmokeAllViews(t *testing.T) {
	renderDir := os.Getenv("B3_RENDER_DIR")
	a := testApplication(t)
	tester := ui.NewTester(a.view, 1280, 800)

	// Render workspace across light/dark and all 5 entry kinds.
	for _, appearance := range []string{"light", "dark"} {
		a.appearance = appearance
		for _, e := range a.entries {
			a.selected = e.ID
			a.focusDetail = true
			tester.Frame()
		}
	}

	// Capture visual review screenshots when B3_RENDER_DIR is set.
	a.appearance = "light"
	a.selected = a.entries[0].ID
	a.focusDetail = true
	a.tagsExpanded = true
	savePreviewPNG(t, renderDir, "01-workspace-login-light.png", a.view, 1280, 800)

	a.appearance = "dark"
	savePreviewPNG(t, renderDir, "02-workspace-login-dark.png", a.view, 1280, 800)

	a.appearance = "light"
	for _, e := range a.entries {
		if e.Kind == "totp" {
			a.selected = e.ID
			break
		}
	}
	savePreviewPNG(t, renderDir, "03-workspace-totp-light.png", a.view, 1280, 800)

	// Render edit mode, settings, audit, and data tools views without panics.
	a.selected = a.entries[0].ID
	a.beginEditing(a.entries[0])
	tester.Frame()
	savePreviewPNG(t, renderDir, "04-workspace-edit-light.png", a.view, 1280, 800)
	a.cancelEditing()

	a.openSettings()
	tester.Frame()
	savePreviewPNG(t, renderDir, "05-settings-light.png", a.view, 1280, 800)
	a.settingsPage = false

	a.toolsPage = true
	a.toolSection = "transfer"
	a.dataTab = 1
	tester.Frame()
	savePreviewPNG(t, renderDir, "06-data-center-light.png", a.view, 1280, 800)
	a.closeTools()

	a.appearance = "dark"
	a.audit.open = true
	a.audit.done = true
	a.audit.revision = a.state.Revision
	tester.Frame()
	savePreviewPNG(t, renderDir, "07-security-center-dark.png", a.view, 1280, 800)
	a.audit.open = false

	// Verify narrow viewport renders cleanly.
	a.appearance = "light"
	narrow := ui.NewTester(a.view, 760, 650)
	narrow.Frame()
	savePreviewPNG(t, renderDir, "09-narrow-light.png", a.view, 760, 650)

	// Verify welcome view renders cleanly.
	welcome := &application{
		appearance:   "light",
		sessionState: sessionState{deleted: map[string]bool{}},
		navState:     navState{filter: "全部条目"},
	}
	ui.NewTester(welcome.view, 1000, 650).Frame()
	savePreviewPNG(t, renderDir, "08-welcome-light.png", welcome.view, 1000, 650)

	// Verify default password generator options are valid.
	var g generatorState
	opt, err := g.passwordOptions(12)
	if err != nil || opt.Length < 12 {
		t.Fatalf("invalid default generator options: opt=%+v err=%v", opt, err)
	}
}
