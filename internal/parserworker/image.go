package parserworker

import (
	"bytes"
	"image"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"

	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"

	w "bei3mat6.mygo/internal/workerwire"
)

func serveImage(in io.Reader, out io.Writer, first w.Message) error {
	d := w.Decoder{Data: first.Payload}
	size := d.U64()
	var animate uint16
	if len(first.Payload) > 8 {
		animate = d.U16()
	}
	if animate > 1 || d.Done() != nil || size == 0 || size > w.MaxEncodedImage {
		return w.ErrProtocol
	}
	encoded := make([]byte, 0, int(size))
	defer func() { clear(encoded) }()
	request := uint64(1)
	for {
		m, err := w.Read(in)
		if err != nil {
			return err
		}
		request++
		if m.Response || m.Session != first.Session || m.Request != request {
			clear(m.Payload)
			return w.ErrProtocol
		}
		if m.Op == w.ParserImageEnd {
			if len(m.Payload) != 0 || uint64(len(encoded)) != size {
				clear(m.Payload)
				return w.ErrProtocol
			}
			break
		}
		if m.Op != w.ParserImageData || len(m.Payload) == 0 || len(m.Payload) > 1<<20 || uint64(len(m.Payload)) > size-uint64(len(encoded)) {
			clear(m.Payload)
			return w.ErrProtocol
		}
		encoded = append(encoded, m.Payload...)
		clear(m.Payload)
	}
	response := func(op, status uint16, b []byte) error {
		return w.Write(out, w.Message{Op: op, Response: true, Request: 1, Session: first.Session, Status: status, Payload: b})
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(encoded))
	if err != nil {
		return response(w.ParserImage, 1, nil)
	}
	p := w.Pixels{Width: uint32(config.Width), Height: uint32(config.Height), Format: w.PixelStraightRGBA}
	p.Stride = p.Width * 4
	if config.Width <= 0 || config.Height <= 0 || config.Width > 16384 || config.Height > 16384 {
		return response(w.ParserImage, 1, nil)
	}
	if _, err = p.ByteLength(); err != nil {
		return response(w.ParserImage, 1, nil)
	}
	if animate == 1 && format == "gif" {
		count := boundedGIFFrames(encoded, p)
		if count == 0 {
			return response(w.ParserImage, 1, nil)
		}
		if count > 1 {
			if !decodeAnimatedGIF(encoded, &p, count) {
				return response(w.ParserImage, 1, nil)
			}
			defer clear(p.Data)
			return sendPreviewPixels(response, p)
		}
	}
	if animate == 1 && format == "png" {
		if recognized, ok := decodeAPNG(encoded, &p); recognized {
			if !ok {
				return response(w.ParserImage, 1, nil)
			}
			defer clear(p.Data)
			return sendPreviewPixels(response, p)
		}
	}
	img, _, err := image.Decode(bytes.NewReader(encoded))
	if err != nil {
		return response(w.ParserImage, 1, nil)
	}
	bounds := img.Bounds()
	if bounds.Min.X < 0 || bounds.Min.Y < 0 || bounds.Max.X > config.Width || bounds.Max.Y > config.Height {
		return response(w.ParserImage, 1, nil)
	}
	rgba := image.NewNRGBA(image.Rect(0, 0, config.Width, config.Height))
	defer clear(rgba.Pix)
	draw.Draw(rgba, bounds, img, bounds.Min, draw.Src)
	p.Data = rgba.Pix
	return sendPreviewPixels(response, p)
}

func sendPreviewPixels(response func(uint16, uint16, []byte) error, p w.Pixels) error {
	if err := response(w.ParserImage, 0, p.Header()); err != nil {
		return err
	}
	for offset := 0; offset < len(p.Data); {
		end := min(len(p.Data), offset+(1<<20))
		if err := response(w.ParserPixels, 0, p.Data[offset:end]); err != nil {
			return err
		}
		offset = end
	}
	return response(w.ParserImageEnd, 0, nil)
}
