package sandbox

import (
	"context"
	"crypto/rand"
	"io"
	"time"

	w "bei3mat6.mygo/internal/workerwire"
)

// DecodeFirstFrame returns canonical straight-alpha RGBA bytes, never an
// encoded image. It is a thumbnail path, not animated-image playback.
func (p Parser) DecodeFirstFrame(ctx context.Context, src io.Reader, size uint64) (w.Pixels, error) {
	return p.decodeImage(ctx, src, size, false)
}

func (p Parser) DecodeImage(ctx context.Context, src io.Reader, size uint64) (w.Pixels, error) {
	return p.decodeImage(ctx, src, size, true)
}

func (p Parser) decodeImage(ctx context.Context, src io.Reader, size uint64, animate bool) (w.Pixels, error) {
	if size == 0 || size > w.MaxEncodedImage {
		return w.Pixels{}, ErrRejected
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	proc, err := p.start(false)
	if err != nil {
		return w.Pixels{}, err
	}
	defer proc.Close()
	stop := proc.Guard(ctx)
	defer stop()
	var session w.ID
	if _, err = rand.Read(session[:]); err != nil {
		return w.Pixels{}, err
	}
	e := w.Encoder{}
	e.U64(size)
	if animate {
		e.U16(1)
	}
	if err = w.Write(proc.Input, w.Message{Op: w.ParserImage, Request: 1, Session: session, Payload: e.Data}); err != nil {
		return w.Pixels{}, err
	}
	buf := make([]byte, 1<<20)
	defer clear(buf)
	request := uint64(1)
	for offset := uint64(0); offset < size; {
		n := min(uint64(len(buf)), size-offset)
		if _, err = io.ReadFull(src, buf[:n]); err != nil {
			return w.Pixels{}, err
		}
		request++
		if err = w.Write(proc.Input, w.Message{Op: w.ParserImageData, Request: request, Session: session, Payload: buf[:n]}); err != nil {
			return w.Pixels{}, err
		}
		clear(buf[:n])
		offset += n
	}
	request++
	if err = w.Write(proc.Input, w.Message{Op: w.ParserImageEnd, Request: request, Session: session}); err != nil {
		return w.Pixels{}, err
	}
	read := func() (w.Message, error) {
		m, err := w.Read(proc.Output)
		if err != nil {
			return m, err
		}
		if !m.Response || m.Request != 1 || m.Session != session {
			clear(m.Payload)
			return w.Message{}, w.ErrProtocol
		}
		if m.Status != 0 {
			clear(m.Payload)
			return w.Message{}, ErrRejected
		}
		return m, nil
	}
	h, err := read()
	if err != nil {
		return w.Pixels{}, err
	}
	defer clear(h.Payload)
	if h.Op != w.ParserImage {
		return w.Pixels{}, w.ErrProtocol
	}
	pixels, err := w.ParsePixels(h.Payload)
	if err != nil {
		return w.Pixels{}, err
	}
	if !animate && len(pixels.FrameDelayMS) > 0 {
		return w.Pixels{}, w.ErrProtocol
	}
	length, _ := pixels.StreamLength()
	pixels.Data = make([]byte, int(length))
	success := false
	defer func() {
		if !success {
			clear(pixels.Data)
		}
	}()
	var offset uint64
	for {
		m, err := read()
		if err != nil {
			return w.Pixels{}, err
		}
		if m.Op == w.ParserImageEnd {
			if len(m.Payload) != 0 || offset != length {
				clear(m.Payload)
				return w.Pixels{}, w.ErrProtocol
			}
			break
		}
		if m.Op != w.ParserPixels || len(m.Payload) == 0 || uint64(len(m.Payload)) > length-offset {
			clear(m.Payload)
			return w.Pixels{}, w.ErrProtocol
		}
		copy(pixels.Data[offset:], m.Payload)
		offset += uint64(len(m.Payload))
		clear(m.Payload)
	}
	success = true
	return pixels, nil
}
