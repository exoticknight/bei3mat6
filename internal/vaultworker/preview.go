package vaultworker

import (
	"context"
	"errors"

	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

// PreviewFirstFrame returns bounded, straight-alpha RGBA8 from the no-key LPAC.
// It does not parse encoded image bytes in the UI or vault worker.
func (c *Client) PreviewFirstFrame(ctx context.Context, id f.ID) (w.Pixels, error) {
	return c.previewImage(ctx, id, false)
}

func (c *Client) PreviewImage(ctx context.Context, id f.ID) (w.Pixels, error) {
	return c.previewImage(ctx, id, true)
}

func (c *Client) previewImage(ctx context.Context, id f.ID, animate bool) (w.Pixels, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return w.Pixels{}, err
	}
	stop := c.process.Guard(ctx)
	defer stop()
	e := w.Encoder{}
	e.ID(id)
	if animate {
		e.U16(1)
	}
	m, err := c.send(opPreview, e.Data)
	if err != nil {
		return w.Pixels{}, c.transport(err, false)
	}
	header, err := c.receive(m)
	if err != nil {
		var remote *remoteFailure
		if errors.As(err, &remote) {
			return w.Pixels{}, err
		}
		return w.Pixels{}, c.transport(err, false)
	}
	defer clear(header)
	pixels, err := w.ParsePixels(header)
	if err != nil {
		return w.Pixels{}, c.transport(err, false)
	}
	if !animate && len(pixels.FrameDelayMS) > 0 {
		return w.Pixels{}, c.transport(w.ErrProtocol, false)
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
		chunk, err := w.Read(c.process.Output)
		if err != nil {
			return w.Pixels{}, c.transport(err, false)
		}
		if !chunk.Response || chunk.Request != m.Request || chunk.Session != c.session || chunk.Status != 0 {
			clear(chunk.Payload)
			return w.Pixels{}, c.transport(w.ErrProtocol, false)
		}
		if chunk.Op == opPreviewEnd {
			if len(chunk.Payload) != 0 || offset != length {
				clear(chunk.Payload)
				return w.Pixels{}, c.transport(w.ErrProtocol, false)
			}
			break
		}
		if chunk.Op != opPreviewPixels || len(chunk.Payload) == 0 || uint64(len(chunk.Payload)) > length-offset {
			clear(chunk.Payload)
			return w.Pixels{}, c.transport(w.ErrProtocol, false)
		}
		copy(pixels.Data[offset:], chunk.Payload)
		offset += uint64(len(chunk.Payload))
		clear(chunk.Payload)
	}
	if c.ended() {
		return w.Pixels{}, c.transport(ErrSession, false)
	}
	success = true
	return pixels, nil
}
