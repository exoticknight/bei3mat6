package parserworker

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/draw"
	"image/png"

	w "bei3mat6.mygo/internal/workerwire"
)

type pngFrame struct {
	rect    image.Rectangle
	delay   uint32
	dispose byte
	blend   byte
	parts   [][]byte
}

var pngOrder = binary.BigEndian

func appendPNGChunk(dst []byte, kind string, b []byte) []byte {
	dst = pngOrder.AppendUint32(dst, uint32(len(b)))
	pos := len(dst)
	dst = append(dst, kind...)
	dst = append(dst, b...)
	return pngOrder.AppendUint32(dst, crc32.ChecksumIEEE(dst[pos:]))
}

// APNG framing and composition only. The standard PNG decoder validates and
// inflates each frame's IDAT stream. No encoded image leaves the parser.
func decodeAPNG(data []byte, p *w.Pixels) (recognized, ok bool) {
	if len(data) < 33 {
		return false, false
	}
	n, plays := uint32(0), uint32(0)
	var frames []pngFrame
	var ihdr []byte
	var palette, transparent []byte
	haveIDAT, idatClosed, ended, useDefault := false, false, false, false
	var seq uint32
	canvas := image.Rect(0, 0, int(p.Width), int(p.Height))
	frameBytes, _ := p.ByteLength()
	for off, chunks := 8, 0; off+12 <= len(data) && chunks < 131072; chunks++ {
		size := int(pngOrder.Uint32(data[off:]))
		if size < 0 || size > len(data)-off-12 {
			return n != 0, false
		}
		kind := string(data[off+4 : off+8])
		payload := data[off+8 : off+8+size]
		if haveIDAT && kind != "IDAT" {
			idatClosed = true
		}
		if kind == "acTL" || kind == "IHDR" || kind == "PLTE" || kind == "tRNS" || n != 0 {
			if crc32.ChecksumIEEE(data[off+4:off+8+size]) != pngOrder.Uint32(data[off+8+size:]) {
				return true, false
			}
		}
		off += 12 + size
		switch kind {
		case "IHDR":
			if len(payload) != 13 || ihdr != nil {
				return n != 0, false
			}
			ihdr = payload
		case "PLTE":
			if len(payload) > 768 || haveIDAT {
				return n != 0, false
			}
			palette = payload
		case "tRNS":
			if len(payload) > 256 || haveIDAT {
				return n != 0, false
			}
			transparent = payload
		case "acTL":
			if len(payload) != 8 || n != 0 || haveIDAT || ihdr == nil {
				return true, false
			}
			n, plays = pngOrder.Uint32(payload), pngOrder.Uint32(payload[4:])
			if n < 1 || n > w.MaxPreviewFrames || uint64(n)*frameBytes > w.MaxPreviewAnimationBytes {
				return true, false
			}
		case "fcTL":
			if n == 0 || len(payload) != 26 || uint32(len(frames)) >= n || pngOrder.Uint32(payload) != seq {
				return true, false
			}
			seq++
			if len(frames) > 0 && len(frames[len(frames)-1].parts) == 0 {
				return true, false
			}
			width, height := pngOrder.Uint32(payload[4:]), pngOrder.Uint32(payload[8:])
			x, y := pngOrder.Uint32(payload[12:]), pngOrder.Uint32(payload[16:])
			if width == 0 || height == 0 || uint64(x)+uint64(width) > uint64(p.Width) || uint64(y)+uint64(height) > uint64(p.Height) || payload[24] > 2 || payload[25] > 1 {
				return true, false
			}
			r := image.Rect(int(x), int(y), int(x+width), int(y+height))
			if !haveIDAT {
				if r != canvas {
					return true, false
				}
				useDefault = true
			}
			numerator, denominator := uint32(pngOrder.Uint16(payload[20:])), uint32(pngOrder.Uint16(payload[22:]))
			if denominator == 0 {
				denominator = 100
			}
			delay := max(20, (1000*numerator+denominator/2)/denominator)
			frames = append(frames, pngFrame{rect: r, delay: delay, dispose: payload[24], blend: payload[25]})
		case "IDAT":
			if n == 0 {
				return false, false
			}
			if idatClosed {
				return true, false
			}
			haveIDAT = true
			if useDefault {
				frames[0].parts = append(frames[0].parts, payload)
			} else if len(frames) > 0 {
				return true, false
			}
		case "fdAT":
			if !haveIDAT || len(frames) == 0 || len(payload) < 4 || pngOrder.Uint32(payload) != seq || useDefault && len(frames) == 1 {
				return true, false
			}
			seq++
			frame := &frames[len(frames)-1]
			frame.parts = append(frame.parts, payload[4:])
		case "IEND":
			ended = len(payload) == 0 && haveIDAT
		default:
			if n != 0 && kind[0]&32 == 0 {
				return true, false
			}
		}
		if kind == "IEND" {
			break
		}
	}
	if n == 0 {
		return false, false
	}
	if !ended || uint32(len(frames)) != n {
		return true, false
	}
	rgba, saved := image.NewNRGBA(canvas), image.NewNRGBA(canvas)
	defer clear(rgba.Pix)
	defer clear(saved.Pix)
	p.Data = make([]byte, int(frameBytes)*int(n))
	defer func() {
		if !ok {
			clear(p.Data)
		}
	}()
	var scratch []byte
	defer func() { clear(scratch[:cap(scratch)]) }()
	if n > 1 {
		p.FrameDelayMS = make([]uint32, n)
		p.PlayCount = plays
	}
	for i, f := range frames {
		if len(f.parts) == 0 {
			return true, false
		}
		scratch = append(scratch[:0], data[:8]...)
		head := append([]byte(nil), ihdr...)
		pngOrder.PutUint32(head, uint32(f.rect.Dx()))
		pngOrder.PutUint32(head[4:], uint32(f.rect.Dy()))
		scratch = appendPNGChunk(scratch, "IHDR", head)
		if palette != nil {
			scratch = appendPNGChunk(scratch, "PLTE", palette)
		}
		if transparent != nil {
			scratch = appendPNGChunk(scratch, "tRNS", transparent)
		}
		for _, part := range f.parts {
			scratch = appendPNGChunk(scratch, "IDAT", part)
		}
		scratch = appendPNGChunk(scratch, "IEND", nil)
		img, err := png.Decode(bytes.NewReader(scratch))
		if err != nil {
			return true, false
		}
		if f.dispose == 2 {
			copy(saved.Pix, rgba.Pix)
		}
		mode := draw.Over
		if f.blend == 0 {
			mode = draw.Src
		}
		draw.Draw(rgba, f.rect, img, image.Point{}, mode)
		copy(p.Data[i*int(frameBytes):], rgba.Pix)
		if n > 1 {
			p.FrameDelayMS[i] = f.delay
		}
		switch f.dispose {
		case 1:
			draw.Draw(rgba, f.rect, image.NewUniform(color.Transparent), image.Point{}, draw.Src)
		case 2:
			copy(rgba.Pix, saved.Pix)
		}
	}
	return true, true
}
