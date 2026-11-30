package vaultstore

import (
	"errors"
	"fmt"
	"path/filepath"
)

var (
	ErrExportDestination = errors.New("could not create export destination")
	ErrExportIncomplete  = errors.New("new export may be incomplete")
)

// WritePlainExport creates a new owner-private output, marks provenance before
// writing content, and never overwrites a user file or silently deletes a failed
// output. The caller must obtain explicit plaintext-export confirmation.
func WritePlainExport(path string, b []byte) error {
	if !filepath.IsAbs(path) {
		return ErrUnsupported
	}
	d, err := openOwned(path, true, true)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrExportDestination, err)
	}
	defer d.Close()
	if err = markExport(path); err != nil {
		return fmt.Errorf("%w: %w", ErrExportIncomplete, err)
	}
	if err = writeFullAt(d, b, 0); err != nil {
		return fmt.Errorf("%w: %w", ErrExportIncomplete, err)
	}
	if err = d.Sync(); err != nil {
		return fmt.Errorf("%w: %w", ErrExportIncomplete, err)
	}
	return nil
}
