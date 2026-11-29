//go:build linux && (amd64 || arm64)

package mygo

import (
	"context"

	"github.com/egoist/mygo/internal/linux"
)

// ErrScreenRegionUnavailable means the screenshot portal cannot explicitly capture an area.
var ErrScreenRegionUnavailable = linux.ErrScreenRegionUnavailable

// ErrScreenRegionCanceled means the user dismissed the screenshot portal.
var ErrScreenRegionCanceled = linux.ErrScreenRegionCanceled

// CaptureScreenRegion asks the desktop portal to select an area and returns its file URI.
// The active App must be running.
func CaptureScreenRegion(ctx context.Context) (string, error) {
	type result struct {
		uri string
		err error
	}
	response := make(chan result, 1)
	type request struct {
		path string
		err  error
	}
	pending := onMainValue(func() request {
		path, err := linux.RequestScreenRegion(func(uri string, err error) {
			deliver(response, result{uri, err})
		})
		return request{path, err}
	})
	if pending.err != nil {
		return "", pending.err
	}
	select {
	case reply := <-response:
		return reply.uri, reply.err
	case <-ctx.Done():
		postMain(func() { linux.CancelScreenRegion(pending.path) })
		return "", ctx.Err()
	}
}
