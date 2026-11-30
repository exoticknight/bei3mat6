package vaultstore

import (
	"io"
	"os"
)

// Narrow seam for deterministic short-write/flush fault injection. Production
// always owns the same native file handle for ReadAt, WriteAt, Sync, and lock.
type disk interface {
	io.ReaderAt
	io.WriterAt
	Sync() error
	Stat() (os.FileInfo, error)
	Close() error
}

func writeFullAt(d disk, b []byte, off int64) error {
	n, err := d.WriteAt(b, off)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}
