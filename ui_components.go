package main

import (
	"fmt"
	"unicode"

	"github.com/egoist/mygo/ui"
)

// svInfoTip renders a subtle universal info icon with a native hover tooltip and help cursor.
func svInfoTip(c *ui.Context, p visualPalette, tip string) {
	ui.Box(c).TextColor(p.tertiary).Tooltip(tip).Cursor(ui.CursorHelp).Children(func() { nativeIcon(c, "info", 12) })
}

// svBadge renders a compact pill badge using Steel Vault semantic colors.
func svBadge(c *ui.Context, text string, fg, bg, border ui.Color) {
	ui.Row(c).Padding(3, 9).Radius(999).Background(bg).Border(1, border).AlignItems(ui.Center).Shrink(0).Children(func() {
		ui.Text(c, text).FontSize(11).Bold().TextColor(fg).SingleLine()
	})
}

// svFieldGroup renders a 1Password-style subtle rounded card grouping related credential fields.
func svFieldGroup(c *ui.Context, p visualPalette, fn func()) {
	ui.Column(c).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).Padding(0, 16).AlignItems(ui.Stretch).Children(fn)
}

// svFormSection renders a card-grouped form section with a consistent icon header.
func svFormSection(c *ui.Context, p visualPalette, icon, title string, right func(), fn func()) {
	ui.Column(c).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).Padding(14, 16).Gap(12).AlignItems(ui.Stretch).Children(func() {
		svSectionHeader(c, icon, title, right)
		fn()
	})
}

// svSectionHeader renders a consistent section label with optional right-aligned actions.
func svSectionHeader(c *ui.Context, icon, title string, right func()) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		if icon != "" {
			ui.Box(c).TextColor(c.Theme().TextMuted).Children(func() { nativeIcon(c, icon, 14) })
		}
		ui.Text(c, title).FontSize(12).Bold().TextColor(c.Theme().TextMuted).Grow(1)
		if right != nil {
			right()
		}
	})
}

// svCopyButton renders a copy icon button that turns into a green checkmark briefly after copying.
func (a *application) svCopyButton(c *ui.Context, key, accessible string, onCopy func()) {
	justCopied := a.copiedKey == key && c.Now().Before(a.copiedUntil)
	icon := "copy"
	if justCopied {
		icon = "check"
	}
	btn := iconButton(c, icon, accessible)
	if justCopied {
		btn.TextColor(a.palette.success).Background(a.palette.successBG)
	}
	if btn.Clicked() {
		a.copiedKey = key
		a.copiedUntil = c.Now().Add(1800 * 1e6) // 1.8s inline confirmation
		onCopy()
	}
}

// svBanner renders a semantic inline banner with icon, message, and optional action.
func (a *application) svBanner(c *ui.Context, level statusLevel, message string, actionLabel string, onAction func()) {
	p := a.palette
	fg, bg, border, icon := p.info, p.infoBG, p.infoBorder, "shield"
	switch level {
	case statusSuccess:
		fg, bg, border, icon = p.success, p.successBG, p.successBorder, "shield-check"
	case statusWarn:
		fg, bg, border, icon = p.warning, p.warningBG, p.warningBorder, "alert-triangle"
	case statusError:
		fg, bg, border, icon = p.danger, p.dangerBG, p.dangerBorder, "alert-triangle"
	}
	ui.Row(c).Padding(10, 14).Gap(10).Radius(svRadiusControl).Background(bg).Border(1, border).AlignItems(ui.Center).Children(func() {
		ui.Box(c).TextColor(fg).Children(func() { nativeIcon(c, icon, 16) })
		ui.Text(c, message).FontSize(13).TextColor(fg).Grow(1)
		if actionLabel != "" && onAction != nil {
			if svCompactButton(c, actionLabel).Clicked() {
				onAction()
			}
		}
	})
}

// svMetricCard renders a clickable summary metric card for the Security Center.
func (a *application) svMetricCard(c *ui.Context, key, title string, count int, active bool, fg, bg, border ui.Color, onClick func()) {
	p := a.palette
	cardBG := p.alternate
	cardBorder := p.line
	numColor := p.ink
	if count > 0 {
		numColor = fg
	} else {
		numColor = p.success
	}
	if active {
		cardBG = bg
		cardBorder = border
	}
	b := ui.ButtonBase(c.Key("metric-"+key)).Padding(12, 14).Radius(svRadiusCard).Background(cardBG).Border(1, cardBorder).Grow(1).MinWidth(110).Label(fmt.Sprintf("%s %d", title, count)).Cursor(ui.CursorPointer)
	if b.Hovered() && !active {
		b.Background(p.hover)
	}
	b.Children(func() {
		ui.Column(c).Gap(4).AlignItems(ui.Start).Children(func() {
			ui.Text(c, fmt.Sprint(count)).FontSize(22).Bold().TextColor(numColor)
			ui.Text(c, title).FontSize(12).TextColor(p.muted).SingleLine()
		})
	})
	if b.Clicked() && onClick != nil {
		onClick()
	}
}

// svStepIndicator renders a horizontal numbered progress bar for multi-step wizards.
func (a *application) svStepIndicator(c *ui.Context, steps []string, current int) {
	p := a.palette
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		for i, step := range steps {
			active := i == current
			done := i < current
			fg, bg, border := p.tertiary, p.alternate, p.line
			if active {
				fg, bg, border = p.action, p.accent, p.accent
			} else if done {
				fg, bg, border = p.success, p.successBG, p.successBorder
			}
			ui.Row(c.Key(fmt.Sprintf("step-%d", i))).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Row(c).Size(22, 22).Radius(999).Background(bg).Border(1, border).AlignItems(ui.Center).Justify(ui.Center).Children(func() {
					ui.Text(c, fmt.Sprint(i+1)).FontSize(11).Bold().TextColor(fg)
				})
				txtColor := p.tertiary
				if active {
					txtColor = p.ink
				} else if done {
					txtColor = p.success
				}
				ui.Text(c, step).FontSize(12).TextColor(txtColor)
			})
			if i < len(steps)-1 {
				ui.Box(c).Height(1).Grow(1).Background(p.line)
			}
		}
	})
}

// svPasswordStrength renders a live strength meter and short hint for password inputs.
func (a *application) svPasswordStrength(c *ui.Context, pw string, minLen int) {
	if pw == "" {
		return
	}
	score, labelText, tone := evaluatePasswordStrength(pw, minLen, a.palette)
	ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Meter(c, score, 0, 1, nil).Grow(1).Height(6)
		ui.Text(c, labelText).FontSize(11).Bold().TextColor(tone).SingleLine()
	})
}

func evaluatePasswordStrength(pw string, minLen int, p visualPalette) (float64, string, ui.Color) {
	runes := []rune(pw)
	n := len(runes)
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range runes {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	for _, ok := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if ok {
			classes++
		}
	}
	if n < minLen {
		return 0.30, fmt.Sprintf("偏短 · 建议 %d 字符以上（当前 %d）", minLen, n), p.warning
	}
	switch {
	case n >= 16 && classes >= 3:
		return 1.0, fmt.Sprintf("强 · %d 字符", n), p.success
	case n >= 12 && classes >= 2:
		return 0.72, fmt.Sprintf("良好 · %d 字符", n), p.info
	default:
		return 0.45, fmt.Sprintf("偏弱 · %d 字符", n), p.warning
	}
}
