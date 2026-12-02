package main

import (
	"time"

	"github.com/egoist/mygo/ui"
)

type statusLevel uint8

const (
	statusNone statusLevel = iota
	statusInfo
	statusSuccess
	statusWarn
	statusError
)

type toastMessage struct {
	id      uint64
	level   statusLevel
	text    string
	expires time.Time
}

// notify sets typed status feedback and pushes a non-blocking toast.
// Callers must never pass plaintext secrets into message.
func (a *application) notify(level statusLevel, message string) {
	a.status = message
	a.statusLevel = level
	if message == "" {
		return
	}
	a.toastSeq++
	a.toasts = append(a.toasts, toastMessage{
		id:      a.toastSeq,
		level:   level,
		text:    message,
		expires: time.Now().Add(3 * time.Second),
	})
	if len(a.toasts) > 3 {
		a.toasts = a.toasts[len(a.toasts)-3:]
	}
}

func (a *application) pruneToasts(now time.Time) {
	if len(a.toasts) == 0 {
		return
	}
	kept := a.toasts[:0]
	for _, t := range a.toasts {
		if now.Before(t.expires) {
			kept = append(kept, t)
		}
	}
	a.toasts = kept
}

func (a *application) renderToasts(c *ui.Context) {
	a.pruneToasts(c.Now())
	if len(a.toasts) == 0 {
		return
	}
	p := a.palette
	ui.Overlay(c, func() {
		ui.Column(c).Fill().Padding(16, 20).AlignItems(ui.End).Justify(ui.End).Children(func() {
			ui.Column(c).Gap(8).AlignItems(ui.End).Children(func() {
				for _, t := range a.toasts {
					fg, bg, border, icon := p.ink, p.elevated, p.input, "shield"
					switch t.level {
					case statusSuccess:
						fg, bg, border, icon = p.success, p.successBG, p.successBorder, "check"
					case statusWarn:
						fg, bg, border, icon = p.warning, p.warningBG, p.warningBorder, "alert-triangle"
					case statusError:
						fg, bg, border, icon = p.danger, p.dangerBG, p.dangerBorder, "alert-triangle"
					}
					ui.Row(c.Key(t.id)).Padding(10, 14).Gap(8).Radius(10).Background(bg).Border(1, border).AlignItems(ui.Center).MaxWidth(420).Children(func() {
						ui.Box(c).TextColor(fg).Children(func() { nativeIcon(c, icon, 15) })
						ui.Text(c, t.text).FontSize(13).TextColor(fg)
					})
				}
			})
		})
	})
}

// renderModal displays a centered elevated dialog over the dimmed workspace so
// users retain context while resolving confirmations or draft recovery.
func (a *application) renderModal(c *ui.Context, title string, body, actions func()) {
	p := a.palette
	width, _ := c.Size()
	modalW := min(float32(480), max(float32(300), width-48))
	ui.Overlay(c, func() {
		ui.Column(c).Fill().Background(ui.RGBA(10, 18, 28, 0.52)).AlignItems(ui.Center).Justify(ui.Center).Padding(24).Children(func() {
			ui.Column(c).Width(modalW).Radius(12).Background(p.elevated).Border(1, p.input).AlignItems(ui.Stretch).Children(func() {
				ui.Row(c).Padding(18, 22, 12).AlignItems(ui.Center).Children(func() {
					ui.Text(c, title).FontSize(17).Bold().Grow(1)
				})
				divider(c)
				ui.Column(c).Padding(16, 22).Gap(12).AlignItems(ui.Stretch).Children(body)
				if actions != nil {
					divider(c)
					ui.Row(c).Padding(14, 22).Gap(10).AlignItems(ui.Center).Justify(ui.End).Children(actions)
				}
			})
		})
	})
}
