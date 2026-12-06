package main

import "github.com/egoist/mygo/ui"

// Steel Vault unified control metrics (single source of truth).
const (
	svCtrlHeight    float32 = 36
	svCompactHeight float32 = 32
	svRadiusControl float32 = 8
	svRadiusCard    float32 = 10
	svRadiusModal   float32 = 12
)

// svInput renders a standard single-line form text input with unified height, padding, radius, and text cursor.
func svInput(c *ui.Context, value *string) ui.Element {
	return ui.TextInput(c, value).Height(svCtrlHeight).Padding(8, 12).Radius(svRadiusControl).Cursor(ui.CursorText)
}

// svTextArea renders a standard multi-line form text area with unified padding, radius, and text cursor.
func svTextArea(c *ui.Context, value *string) ui.Element {
	return ui.TextArea(c, value).MinHeight(120).Padding(10, 12).Radius(svRadiusControl).Cursor(ui.CursorText)
}

// svSearchField renders a toolbar search field with unified compact height, radius, and text cursor.
func svSearchField(c *ui.Context, query *string) ui.Element {
	return ui.SearchField(c, query).Height(svCompactHeight).Radius(svRadiusControl).Cursor(ui.CursorText)
}

// svSelect renders a standard form dropdown with unified height, radius, and pointer cursor.
func svSelect(c *ui.Context, selected *string, options []string) ui.Element {
	return ui.Select(c, selected, options).Height(svCtrlHeight).Radius(svRadiusControl).Cursor(ui.CursorPointer)
}

// svCompactSelect renders a toolbar/inline dropdown with unified compact height and pointer cursor.
func svCompactSelect(c *ui.Context, selected *string, options []string) ui.Element {
	return ui.Select(c, selected, options).Height(svCompactHeight).Radius(svRadiusControl).FontSize(12).Cursor(ui.CursorPointer)
}

// svButton renders a standard secondary button with unified height, padding, radius, and pointer cursor.
func svButton(c *ui.Context, text string) ui.Element {
	return ui.Button(c, text).Height(svCtrlHeight).Padding(0, 14).Radius(svRadiusControl).Cursor(ui.CursorPointer)
}

// svPrimaryButton renders a standard accent primary button with unified height, padding, radius, and pointer cursor.
func svPrimaryButton(c *ui.Context, text string) ui.Element {
	return ui.PrimaryButton(c, text).Height(svCtrlHeight).Padding(0, 16).Radius(svRadiusControl).Cursor(ui.CursorPointer)
}

// svDangerButton renders a standard destructive primary button with unified height, padding, radius, and pointer cursor.
func (a *application) svDangerButton(c *ui.Context, text string) ui.Element {
	return ui.PrimaryButton(c, text).Height(svCtrlHeight).Padding(0, 16).Radius(svRadiusControl).Background(a.palette.danger).TextColor(a.palette.action).Cursor(ui.CursorPointer)
}

// svCompactButton renders a compact inline/toolbar secondary button (32px) with pointer cursor.
func svCompactButton(c *ui.Context, text string) ui.Element {
	return ui.Button(c, text).Height(svCompactHeight).Padding(0, 12).FontSize(12).Radius(svRadiusControl).Cursor(ui.CursorPointer)
}

// svCompactPrimaryButton renders a compact inline/toolbar primary button (32px) with pointer cursor.
func svCompactPrimaryButton(c *ui.Context, text string) ui.Element {
	return ui.PrimaryButton(c, text).Height(svCompactHeight).Padding(0, 14).FontSize(12).Radius(svRadiusControl).Cursor(ui.CursorPointer)
}

// svMenuButton renders a compact popover menu button (32px) with pointer cursor.
func svMenuButton(c *ui.Context, label string, build func(m *ui.Menu)) ui.Element {
	return ui.PopoverMenuButton(c, label, build).Height(svCompactHeight).Radius(svRadiusControl).Cursor(ui.CursorPointer)
}

// svCheckbox renders a checkbox with pointer cursor.
func svCheckbox(c *ui.Context, checked *bool, label string) ui.Element {
	return ui.Checkbox(c, checked, label).Cursor(ui.CursorPointer)
}
