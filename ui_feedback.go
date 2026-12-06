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
	if len(a.toasts) == 0 {
		return
	}
	pending := a.toasts
	a.toasts = nil
	for _, t := range pending {
		kind := "info"
		switch t.level {
		case statusSuccess:
			kind = "success"
		case statusWarn:
			kind = "warning"
		case statusError:
			kind = "error"
		}
		c.AddToast(ui.Toast{
			Title:   t.text,
			Type:    kind,
			Timeout: 3 * time.Second,
		})
	}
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
