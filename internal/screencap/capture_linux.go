//go:build linux && (amd64 || arm64)

package screencap

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	"github.com/egoist/mygo"
)

func Capture(ctx context.Context) ([]byte, error) {
	uri, err := mygo.CaptureScreenRegion(ctx)
	if err != nil {
		switch {
		case errors.Is(err, mygo.ErrScreenRegionUnavailable):
			return nil, ErrUnavailable
		case errors.Is(err, mygo.ErrScreenRegionCanceled):
			return nil, ErrCanceled
		default:
			return nil, err
		}
	}
	path, err := portalFilePath(uri)
	if err != nil {
		return nil, err
	}
	// The desktop owns its output and is free to return a user-visible file.
	// The application borrows its bytes and does not remove that path.
	return readPNG(path)
}

func portalFilePath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!filepath.IsAbs(u.Path) || filepath.Clean(u.Path) != u.Path {
		return "", fmt.Errorf("desktop returned an invalid local screenshot URI")
	}
	return u.Path, nil
}
