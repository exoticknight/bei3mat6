package nativemsg

import (
	"encoding/binary"
	"errors"
	"io"
)

const MaxMessageBytes = 1 << 20 // 1 MiB Native Messaging limit

var (
	ErrFrameTooLarge = errors.New("native messaging frame exceeds 1 MiB limit")
	ErrEmptyFrame    = errors.New("native messaging frame is empty")
)

// ReadFrame reads one length-prefixed Native Messaging JSON frame (4-byte LE uint32 + payload).
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, ErrEmptyFrame
	}
	if n > MaxMessageBytes {
		return nil, ErrFrameTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		clear(buf)
		return nil, err
	}
	return buf, nil
}

// WriteFrame writes one length-prefixed Native Messaging JSON frame.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return ErrEmptyFrame
	}
	if len(payload) > MaxMessageBytes {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
