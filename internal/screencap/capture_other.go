//go:build !windows && !darwin && (!linux || (!amd64 && !arm64))

package screencap

import "context"

func Capture(context.Context) ([]byte, error) { return nil, ErrUnavailable }
