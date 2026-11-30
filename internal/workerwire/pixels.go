package workerwire

const MaxEncodedImage = 64 << 20
const MaxImagePixels = 16 << 20
const MaxPreviewFrames = 120
const MaxPreviewFrameDelayMS = 65_535_000
const MaxPreviewAnimationBytes = 16 << 20
const PixelStraightRGBA uint32 = 1
const (
	ParserImage     uint16 = 4
	ParserImageData uint16 = 5
	ParserImageEnd  uint16 = 6
	ParserPixels    uint16 = 7
)

type Pixels struct {
	Width, Height, Stride, Format uint32
	Data                          []byte
	FrameDelayMS                  []uint32
	PlayCount                     uint32
}

func (p Pixels) ByteLength() (uint64, error) {
	if p.Width == 0 || p.Height == 0 || p.Width > 16384 || p.Height > 16384 || p.Format != PixelStraightRGBA || p.Stride != p.Width*4 || uint64(p.Width)*uint64(p.Height) > MaxImagePixels {
		return 0, ErrProtocol
	}
	return uint64(p.Stride) * uint64(p.Height), nil
}
func (p Pixels) StreamLength() (uint64, error) {
	n, err := p.ByteLength()
	if err != nil || len(p.FrameDelayMS) == 1 || len(p.FrameDelayMS) > MaxPreviewFrames {
		return 0, ErrProtocol
	}
	if len(p.FrameDelayMS) == 0 {
		return n, nil
	}
	if n*uint64(len(p.FrameDelayMS)) > MaxPreviewAnimationBytes {
		return 0, ErrProtocol
	}
	for _, delay := range p.FrameDelayMS {
		if delay < 20 || delay > MaxPreviewFrameDelayMS {
			return 0, ErrProtocol
		}
	}
	return n * uint64(len(p.FrameDelayMS)), nil
}

func (p Pixels) Header() []byte {
	e := Encoder{}
	e.U32(p.Width)
	e.U32(p.Height)
	e.U32(p.Stride)
	e.U32(p.Format)
	if len(p.FrameDelayMS) > 0 {
		e.U32(p.PlayCount)
	}
	for _, delay := range p.FrameDelayMS {
		e.U32(delay)
	}
	return e.Data
}
func ParsePixels(b []byte) (Pixels, error) {
	d := Decoder{Data: b}
	p := Pixels{Width: d.U32(), Height: d.U32(), Stride: d.U32(), Format: d.U32()}
	if len(b) > 20+4*MaxPreviewFrames {
		return p, ErrProtocol
	}
	if len(d.Data) > 0 {
		p.PlayCount = d.U32()
		if len(d.Data) < 8 {
			return p, ErrProtocol
		}
	}
	for d.Err == nil && len(d.Data) > 0 {
		p.FrameDelayMS = append(p.FrameDelayMS, d.U32())
	}
	if d.Done() != nil {
		return p, ErrProtocol
	}
	_, err := p.StreamLength()
	return p, err
}
