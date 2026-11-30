//go:build darwin && cgo

package screencap

/*
#cgo CFLAGS: -fobjc-arc
#cgo LDFLAGS: -framework AppKit -framework CoreGraphics -framework ImageIO -framework ScreenCaptureKit
#include "capture_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
)

func Capture(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	session := C.b3CaptureStart(MaxBytes, maxImageEdge, maxImagePixels)
	defer C.b3CaptureRelease(session)
	type result struct {
		png []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		var length C.size_t
		var status C.int
		data := C.b3CaptureWait(session, &length, &status)
		var reply result
		switch status {
		case C.B3CaptureOK:
			reply.png = C.GoBytes(data, C.int(length))
		case C.B3CaptureCanceled:
			reply.err = ErrCanceled
		case C.B3CaptureDenied:
			reply.err = ErrDenied
		case C.B3CaptureUnavailable:
			reply.err = ErrUnavailable
		case C.B3CaptureTooLarge:
			reply.err = ErrTooLarge
		default:
			reply.err = errors.New("ScreenCaptureKit could not capture or encode the selection")
		}
		done <- reply
	}()

	select {
	case reply := <-done:
		if err := ctx.Err(); err != nil {
			clear(reply.png)
			return nil, err
		}
		return reply.png, reply.err
	case <-ctx.Done():
		C.b3CaptureCancel(session)
		reply := <-done
		clear(reply.png)
		return nil, ctx.Err()
	}
}
