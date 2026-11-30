package parserworker

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/gif"

	w "bei3mat6.mygo/internal/workerwire"
)

// Before DecodeAll, count frame descriptors and skip length-prefixed GIF
// blocks. Bounding the full-canvas output also bounds paletted decode work.
func boundedGIFFrames(data []byte, p w.Pixels) int {
	if len(data) < 13 {
		return 0
	}
	tableLen := func(flags byte) int {
		if flags&0x80 == 0 {
			return 0
		}
		return 3 << (1 + uint(flags&7))
	}
	off := 13 + tableLen(data[10])
	skipBlocks := func() bool {
		for off < len(data) {
			n := int(data[off])
			off++
			if n == 0 {
				return true
			}
			if n > len(data)-off {
				return false
			}
			off += n
		}
		return false
	}
	n := 0
	sz, _ := p.ByteLength()
	for off < len(data) {
		switch data[off] {
		case 0x3b:
			return n
		case 0x21:
			off += 2
			if !skipBlocks() {
				return 0
			}
		case 0x2c:
			if len(data)-off < 10 {
				return 0
			}
			n++
			if n > w.MaxPreviewFrames || n > 1 && uint64(n)*sz > w.MaxPreviewAnimationBytes {
				return 0
			}
			off += 10 + tableLen(data[off+9]) + 1 // descriptor, local palette, LZW code size
			if !skipBlocks() {
				return 0
			}
		default:
			return 0
		}
	}
	return 0
}

func decodeAnimatedGIF(data []byte, p *w.Pixels, count int) bool {
	img, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil || len(img.Image) != count || len(img.Delay) != count {
		return false
	}
	bounds := image.Rect(0, 0, int(p.Width), int(p.Height))
	canvas := image.NewNRGBA(bounds)
	palette, _ := img.Config.ColorModel.(color.Palette)
	background := func(frame *image.Paletted) image.Image {
		i := int(img.BackgroundIndex)
		if i < len(palette) {
			if i < len(frame.Palette) {
				if _, _, _, a := frame.Palette[i].RGBA(); a == 0 {
					return image.NewUniform(color.Transparent)
				}
			}
			return image.NewUniform(palette[i])
		}
		return image.NewUniform(color.Transparent)
	}
	draw.Draw(canvas, bounds, background(img.Image[0]), image.Point{}, draw.Src)
	defer clear(canvas.Pix)
	saved := image.NewNRGBA(bounds)
	defer clear(saved.Pix)
	p.FrameDelayMS = make([]uint32, count)
	switch {
	case img.LoopCount < 0:
		p.PlayCount = 1
	case img.LoopCount > 0:
		p.PlayCount = uint32(img.LoopCount + 1)
	}
	frameBytes, _ := p.ByteLength()
	p.Data = make([]byte, int(frameBytes)*count)
	for i, frame := range img.Image {
		r := frame.Bounds()
		if !r.In(bounds) {
			clear(p.Data)
			return false
		}
		var disposal byte
		if i < len(img.Disposal) {
			disposal = img.Disposal[i]
		}
		if disposal == gif.DisposalPrevious {
			copy(saved.Pix, canvas.Pix)
		}
		draw.Draw(canvas, r, frame, r.Min, draw.Over)
		copy(p.Data[i*int(frameBytes):], canvas.Pix)
		p.FrameDelayMS[i] = uint32(max(20, img.Delay[i]*10))
		switch disposal {
		case gif.DisposalBackground:
			draw.Draw(canvas, r, background(frame), image.Point{}, draw.Src)
		case gif.DisposalPrevious:
			copy(canvas.Pix, saved.Pix)
		}
	}
	return true
}
