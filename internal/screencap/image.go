package screencap

import (
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
)

var (
	ErrCanceled    = errors.New("screen selection canceled")
	ErrUnavailable = errors.New("screen selection unavailable")
	ErrDenied      = errors.New("screen capture permission denied")
	ErrTooLarge    = errors.New("screen selection exceeds image limit")
)

const (
	MaxBytes       = 16 << 20
	maxImageEdge   = 8192
	maxImagePixels = 16 << 20
)

// CheckSize uses the same size budget as the existing TOTP image reader.
func CheckSize(size image.Point) error {
	if size.X <= 0 || size.Y <= 0 {
		return ErrCanceled
	}
	if size.X > maxImageEdge || size.Y > maxImageEdge || int64(size.X)*int64(size.Y) > maxImagePixels {
		return ErrTooLarge
	}
	return nil
}

func Decode(reader io.ReadSeeker) (image.Image, error) {
	cfg, err := png.DecodeConfig(reader)
	if err != nil {
		return nil, fmt.Errorf("invalid capture PNG: %w", err)
	}
	if err = CheckSize(image.Pt(cfg.Width, cfg.Height)); err != nil {
		return nil, err
	}
	if _, err = reader.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return png.Decode(reader)
}
