package qrotp

import (
	"bytes"
	"encoding/base32"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"
)

var (
	ErrNoQRCode      = errors.New("图像中未识别到有效的二维码")
	ErrNotOTPAuthURI = errors.New("二维码内容不是有效的 otpauth://totp/ 地址")
)

// BuildOTPAuthURI builds a standard otpauth://totp/ URI from a TOTP entry.
func BuildOTPAuthURI(t r.TOTP) (string, error) {
	secret := strings.TrimSpace(strings.ToUpper(t.Secret))
	if secret == "" {
		return "", errors.New("缺少 TOTP 密钥")
	}
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil {
		return "", errors.New("TOTP 密钥不是有效的 Base32 编码")
	}
	alg := t.Algorithm
	if alg == "" {
		alg = "SHA1"
	}
	if alg != "SHA1" && alg != "SHA256" && alg != "SHA512" {
		return "", errors.New("不支持的 TOTP 算法")
	}
	digits := t.Digits
	if digits == 0 {
		digits = 6
	}
	if digits != 6 && digits != 8 {
		return "", errors.New("TOTP 位数须为 6 或 8")
	}
	period := t.Period
	if period == 0 {
		period = 30
	}
	if period > 86400 {
		return "", errors.New("TOTP 周期超出范围")
	}
	issuer := strings.TrimSpace(t.Provider)
	account := strings.TrimSpace(t.Account)
	if account == "" {
		account = "account"
	}
	escLabel := func(s string) string {
		return strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}
	label := escLabel(account)
	if issuer != "" {
		label = escLabel(issuer) + ":" + escLabel(account)
	}
	q := url.Values{}
	q.Set("secret", secret)
	if issuer != "" {
		q.Set("issuer", issuer)
	}
	if alg != "SHA1" {
		q.Set("algorithm", alg)
	}
	if digits != 6 {
		q.Set("digits", strconv.FormatUint(uint64(digits), 10))
	}
	if period != 30 {
		q.Set("period", strconv.FormatUint(uint64(period), 10))
	}
	return "otpauth://totp/" + label + "?" + q.Encode(), nil
}

// EncodeQRImage generates a scaled RGBA image of a QR code for the given payload.
func EncodeQRImage(payload string, size int) (*image.NRGBA, error) {
	if size < 64 {
		size = 220
	}
	code, err := qr.Encode(payload, qr.M, qr.Auto)
	if err != nil {
		return nil, err
	}
	scaled, err := barcode.Scale(code, size, size)
	if err != nil {
		return nil, err
	}
	// Add a 4-module quiet zone border so scanners and readers always detect it cleanly.
	pad := max(16, size/12)
	b := scaled.Bounds()
	w, h := b.Dx()+2*pad, b.Dy()+2*pad
	out := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(out.Pix); i += 4 {
		out.Pix[i], out.Pix[i+1], out.Pix[i+2], out.Pix[i+3] = 255, 255, 255, 255
	}
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			out.Set(x+pad, y+pad, scaled.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return out, nil
}

// DecodeOTPAuthFromImage decodes an image containing a QR code and parses its otpauth://totp/ URI.
func DecodeOTPAuthFromImage(encoded []byte) (r.TOTP, string, error) {
	if len(encoded) == 0 || len(encoded) > 16<<20 {
		return r.TOTP{}, "", ErrNoQRCode
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(encoded))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 8192 || cfg.Height > 8192 || int64(cfg.Width)*int64(cfg.Height) > 16<<20 {
		return r.TOTP{}, "", ErrNoQRCode
	}
	img, _, err := image.Decode(bytes.NewReader(encoded))
	if err != nil {
		return r.TOTP{}, "", ErrNoQRCode
	}
	text, err := DecodeQR(img)
	if err != nil {
		return r.TOTP{}, "", err
	}
	totp, err := ParseOTPAuthURI(text)
	if err != nil {
		return r.TOTP{}, text, err
	}
	return totp, text, nil
}

// ParseOTPAuthURI parses an otpauth://totp/ URI into a validated r.TOTP.
func ParseOTPAuthURI(raw string) (r.TOTP, error) {
	raw = strings.TrimSpace(raw)
	const prefix = "otpauth://totp/"
	if len(raw) < len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return r.TOTP{}, ErrNotOTPAuthURI
	}
	normalized := prefix + raw[len(prefix):]
	t, err := otpservice.Parse(normalized, "", "")
	if err != nil {
		return r.TOTP{}, fmt.Errorf("%w: %v", ErrNotOTPAuthURI, err)
	}
	return t, nil
}

// DecodeQR locates and decodes a QR code (Versions 1-10, Byte/Alphanumeric/Numeric) from an image.
func DecodeQR(img image.Image) (string, error) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w < 21 || h < 21 {
		return "", ErrNoQRCode
	}
	// Convert to grayscale and compute adaptive threshold (Otsu).
	gray := make([]uint8, w*h)
	var hist [256]int
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			cr, cg, cb, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			lum := uint8((299*(cr>>8) + 587*(cg>>8) + 114*(cb>>8)) / 1000)
			gray[y*w+x] = lum
			hist[lum]++
		}
	}
	thresh := otsuThreshold(hist, w*h)
	bits := make([]bool, w*h)
	for i, g := range gray {
		bits[i] = g <= thresh
	}

	// Find tight bounding box of dark pixels as fast path for clean/generated QR screenshots,
	// and also locate finder patterns for cropped/padded images.
	if text, err := decodeFromFinderPatterns(bits, w, h); err == nil {
		return text, nil
	}
	if text, err := decodeFromBoundingBox(bits, w, h); err == nil {
		return text, nil
	}
	return "", ErrNoQRCode
}

func otsuThreshold(hist [256]int, total int) uint8 {
	var sum float64
	for i := 0; i < 256; i++ {
		sum += float64(i * hist[i])
	}
	var sumB float64
	wB := 0
	maxVar := -1.0
	best := uint8(128)
	for t := 0; t < 256; t++ {
		wB += hist[t]
		if wB == 0 {
			continue
		}
		wF := total - wB
		if wF == 0 {
			break
		}
		sumB += float64(t * hist[t])
		mB := sumB / float64(wB)
		mF := (sum - sumB) / float64(wF)
		between := float64(wB) * float64(wF) * (mB - mF) * (mB - mF)
		if between > maxVar {
			maxVar = between
			best = uint8(t)
		}
	}
	return best
}

type finderCenter struct {
	x, y float64
	mod  float64
	hits int
}

func decodeFromFinderPatterns(bits []bool, w, h int) (string, error) {
	var centers []finderCenter
	step := max(1, h/200)
	for y := 0; y < h; y += step {
		var runs [5]int
		state := 0
		for x := 0; x < w; x++ {
			dark := bits[y*w+x]
			if dark {
				if state%2 == 1 {
					state++
				}
				runs[state]++
			} else {
				if state%2 == 0 {
					if state == 4 {
						if checkRatio(runs) {
							total := runs[0] + runs[1] + runs[2] + runs[3] + runs[4]
							cx := float64(x) - float64(runs[4]+runs[3]) - float64(runs[2])/2.0
							mod := float64(total) / 7.0
							if cy, vmod, ok := verifyVertical(bits, w, h, int(math.Round(cx)), y, mod); ok {
								addCenter(&centers, cx, cy, (mod+vmod)/2.0)
							}
						}
						runs[0], runs[1], runs[2], runs[3], runs[4] = runs[2], runs[3], runs[4], 1, 0
						state = 3
					} else {
						state++
						runs[state]++
					}
				} else {
					runs[state]++
				}
			}
		}
	}
	if len(centers) < 3 {
		return "", ErrNoQRCode
	}
	slices.SortFunc(centers, func(a, b finderCenter) int {
		if a.hits > b.hits {
			return -1
		}
		if a.hits < b.hits {
			return 1
		}
		return 0
	})
	if len(centers) > 24 {
		centers = centers[:24]
	}
	// Pick the 3 strongest centers forming an axis-aligned L (TL, TR, BL).
	for i := 0; i < len(centers); i++ {
		for j := i + 1; j < len(centers); j++ {
			for k := j + 1; k < len(centers); k++ {
				tl, tr, bl, ok := orientThree(centers[i], centers[j], centers[k])
				if !ok {
					continue
				}
				mod := (tl.mod + tr.mod + bl.mod) / 3.0
				if mod < 1.0 {
					continue
				}
				dimX := math.Hypot(tr.x-tl.x, tr.y-tl.y)/mod + 7.0
				dimY := math.Hypot(bl.x-tl.x, bl.y-tl.y)/mod + 7.0
				dim := int(math.Round((dimX + dimY) / 2.0))
				dim = ((dim-17+2)/4)*4 + 17
				if dim < 21 || dim > 57 { // Versions 1..10
					continue
				}
				mat := sampleMatrix(bits, w, h, tl, tr, bl, dim)
				if text, err := decodeMatrix(mat, dim); err == nil {
					return text, nil
				}
			}
		}
	}
	return "", ErrNoQRCode
}

func decodeFromBoundingBox(bits []bool, w, h int) (string, error) {
	minX, minY, maxX, maxY := w, h, -1, -1
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if bits[y*w+x] {
				if x < minX {
					minX = x
				}
				if x > maxX {
					maxX = x
				}
				if y < minY {
					minY = y
				}
				if y > maxY {
					maxY = y
				}
			}
		}
	}
	if maxX <= minX || maxY <= minY {
		return "", ErrNoQRCode
	}
	bw := float64(maxX - minX + 1)
	bh := float64(maxY - minY + 1)
	if math.Abs(bw-bh) > math.Max(bw, bh)*0.15 {
		return "", ErrNoQRCode
	}
	for ver := 1; ver <= 10; ver++ {
		dim := 17 + 4*ver
		modX := bw / float64(dim)
		modY := bh / float64(dim)
		if modX < 1.0 || modY < 1.0 {
			continue
		}
		mat := make([]bool, dim*dim)
		for r := 0; r < dim; r++ {
			py := minY + int((float64(r)+0.5)*modY)
			if py >= h {
				py = h - 1
			}
			for c := 0; c < dim; c++ {
				px := minX + int((float64(c)+0.5)*modX)
				if px >= w {
					px = w - 1
				}
				mat[r*dim+c] = bits[py*w+px]
			}
		}
		if text, err := decodeMatrix(mat, dim); err == nil {
			return text, nil
		}
	}
	return "", ErrNoQRCode
}

func checkRatio(runs [5]int) bool {
	total := runs[0] + runs[1] + runs[2] + runs[3] + runs[4]
	if total < 7 {
		return false
	}
	mod := float64(total) / 7.0
	tol := mod * 0.55
	return math.Abs(float64(runs[0])-mod) < tol &&
		math.Abs(float64(runs[1])-mod) < tol &&
		math.Abs(float64(runs[2])-3*mod) < 3*tol &&
		math.Abs(float64(runs[3])-mod) < tol &&
		math.Abs(float64(runs[4])-mod) < tol
}

func verifyVertical(bits []bool, w, h, cx, y int, estMod float64) (float64, float64, bool) {
	if cx < 0 || cx >= w || !bits[y*w+cx] {
		return 0, 0, false
	}
	var runs [5]int
	i := y
	for i >= 0 && bits[i*w+cx] {
		runs[2]++
		i--
	}
	if i < 0 {
		return 0, 0, false
	}
	for i >= 0 && !bits[i*w+cx] {
		runs[1]++
		i--
	}
	if i < 0 {
		return 0, 0, false
	}
	for i >= 0 && bits[i*w+cx] {
		runs[0]++
		i--
	}
	i = y + 1
	for i < h && bits[i*w+cx] {
		runs[2]++
		i++
	}
	if i >= h {
		return 0, 0, false
	}
	for i < h && !bits[i*w+cx] {
		runs[3]++
		i++
	}
	if i >= h {
		return 0, 0, false
	}
	for i < h && bits[i*w+cx] {
		runs[4]++
		i++
	}
	if !checkRatio(runs) {
		return 0, 0, false
	}
	total := runs[0] + runs[1] + runs[2] + runs[3] + runs[4]
	vmod := float64(total) / 7.0
	if math.Abs(vmod-estMod) > estMod*0.4 {
		return 0, 0, false
	}
	cy := float64(i) - float64(runs[4]+runs[3]) - float64(runs[2])/2.0
	return cy, vmod, true
}

func addCenter(centers *[]finderCenter, x, y, mod float64) {
	for i := range *centers {
		c := &(*centers)[i]
		if math.Hypot(c.x-x, c.y-y) <= mod*2.0 {
			n := float64(c.hits)
			c.x = (c.x*n + x) / (n + 1)
			c.y = (c.y*n + y) / (n + 1)
			c.mod = (c.mod*n + mod) / (n + 1)
			c.hits++
			return
		}
	}
	*centers = append(*centers, finderCenter{x: x, y: y, mod: mod, hits: 1})
}

func orientThree(a, b, c finderCenter) (tl, tr, bl finderCenter, ok bool) {
	dAB := math.Hypot(a.x-b.x, a.y-b.y)
	dBC := math.Hypot(b.x-c.x, b.y-c.y)
	dCA := math.Hypot(c.x-a.x, c.y-a.y)
	var p1, p2 finderCenter
	switch {
	case dAB >= dBC && dAB >= dCA:
		tl, p1, p2 = c, a, b
	case dBC >= dAB && dBC >= dCA:
		tl, p1, p2 = a, b, c
	default:
		tl, p1, p2 = b, c, a
	}
	// Cross product determines clockwise order (TL -> TR -> BL).
	cross := (p1.x-tl.x)*(p2.y-tl.y) - (p1.y-tl.y)*(p2.x-tl.x)
	if cross > 0 {
		tr, bl = p1, p2
	} else {
		tr, bl = p2, p1
	}
	len1 := math.Hypot(tr.x-tl.x, tr.y-tl.y)
	len2 := math.Hypot(bl.x-tl.x, bl.y-tl.y)
	if len1 < 10 || len2 < 10 || math.Abs(len1-len2) > math.Max(len1, len2)*0.2 {
		return tl, tr, bl, false
	}
	return tl, tr, bl, true
}

func sampleMatrix(bits []bool, w, h int, tl, tr, bl finderCenter, dim int) []bool {
	span := float64(dim - 7)
	ux := (tr.x - tl.x) / span
	uy := (tr.y - tl.y) / span
	vx := (bl.x - tl.x) / span
	vy := (bl.y - tl.y) / span
	originX := tl.x - 3.5*ux - 3.5*vx
	originY := tl.y - 3.5*uy - 3.5*vy
	mat := make([]bool, dim*dim)
	for r := 0; r < dim; r++ {
		for c := 0; c < dim; c++ {
			px := int(math.Round(originX + (float64(c)+0.5)*ux + (float64(r)+0.5)*vx))
			py := int(math.Round(originY + (float64(c)+0.5)*uy + (float64(r)+0.5)*vy))
			if px >= 0 && px < w && py >= 0 && py < h {
				mat[r*dim+c] = bits[py*w+px]
			}
		}
	}
	return mat
}

// --- QR Format, Unmasking, Reed-Solomon & Byte/Alphanumeric/Numeric Decoding ---

type qrBlockSpec struct {
	totalCodewords int
	ecPerBlock     int
	g1Blocks       int
	g1Data         int
	g2Blocks       int
	g2Data         int
}

// Specs indexed by [version][ecLevel] where ecLevel: 0=M(00), 1=L(01), 2=H(10), 3=Q(11) matching QR format bits.
var qrSpecs = map[int][4]qrBlockSpec{
	1:  {{26, 10, 1, 16, 0, 0}, {26, 7, 1, 19, 0, 0}, {26, 17, 1, 9, 0, 0}, {26, 13, 1, 13, 0, 0}},
	2:  {{44, 16, 1, 28, 0, 0}, {44, 10, 1, 34, 0, 0}, {44, 28, 1, 16, 0, 0}, {44, 22, 1, 22, 0, 0}},
	3:  {{70, 26, 1, 44, 0, 0}, {70, 15, 1, 55, 0, 0}, {70, 22, 2, 13, 0, 0}, {70, 18, 2, 17, 0, 0}},
	4:  {{100, 18, 2, 32, 0, 0}, {100, 20, 1, 80, 0, 0}, {100, 16, 4, 9, 0, 0}, {100, 26, 2, 24, 0, 0}},
	5:  {{134, 24, 2, 43, 0, 0}, {134, 26, 1, 108, 0, 0}, {134, 22, 2, 11, 2, 12}, {134, 18, 2, 15, 2, 16}},
	6:  {{172, 16, 4, 27, 0, 0}, {172, 18, 2, 68, 0, 0}, {172, 28, 4, 15, 0, 0}, {172, 24, 4, 19, 0, 0}},
	7:  {{196, 18, 4, 31, 0, 0}, {196, 20, 2, 78, 0, 0}, {196, 26, 4, 13, 1, 14}, {196, 18, 2, 14, 4, 15}},
	8:  {{242, 22, 2, 38, 2, 39}, {242, 24, 2, 97, 0, 0}, {242, 26, 4, 14, 2, 15}, {242, 22, 4, 18, 2, 19}},
	9:  {{292, 22, 3, 36, 2, 37}, {292, 30, 2, 116, 0, 0}, {292, 24, 4, 12, 4, 13}, {292, 20, 4, 16, 4, 17}},
	10: {{346, 26, 4, 43, 1, 44}, {346, 18, 2, 68, 2, 69}, {346, 28, 6, 15, 2, 16}, {346, 24, 6, 19, 2, 20}},
}

var alignCoords = map[int][]int{
	2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34},
	7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50},
}

func decodeMatrix(mat []bool, dim int) (string, error) {
	ver := (dim - 17) / 4
	specs, ok := qrSpecs[ver]
	if !ok {
		return "", ErrNoQRCode
	}
	fmt1 := readFormat1(mat, dim)
	fmt2 := readFormat2(mat, dim)
	ecBits, mask, ok := decodeFormatBits(fmt1, fmt2)
	if !ok {
		return "", ErrNoQRCode
	}
	spec := specs[ecBits]
	funcMask := buildFunctionMask(ver, dim)
	rawBytes := extractCodewords(mat, funcMask, dim, mask, spec.totalCodewords)
	if len(rawBytes) < spec.totalCodewords {
		return "", ErrNoQRCode
	}
	data, err := deinterleaveAndCorrect(rawBytes, spec)
	if err != nil {
		return "", err
	}
	return parseDataSegments(data, ver)
}

func readFormat1(mat []bool, dim int) uint16 {
	coords := [15][2]int{
		{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
		{7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
	}
	var v uint16
	for _, rc := range coords {
		v <<= 1
		if mat[rc[0]*dim+rc[1]] {
			v |= 1
		}
	}
	return v
}

func readFormat2(mat []bool, dim int) uint16 {
	var v uint16
	for i := 0; i < 7; i++ {
		v <<= 1
		if mat[(dim-1-i)*dim+8] {
			v |= 1
		}
	}
	for i := 0; i < 8; i++ {
		v <<= 1
		if mat[8*dim+(dim-8+i)] {
			v |= 1
		}
	}
	return v
}

func decodeFormatBits(f1, f2 uint16) (ecBits, mask int, ok bool) {
	const maskPattern = 0x5412
	bestDist := 4
	bestVal := -1
	for data := 0; data < 32; data++ {
		enc := encodeBCHFormat(data) ^ maskPattern
		d1 := popcount16(uint16(enc) ^ f1)
		d2 := popcount16(uint16(enc) ^ f2)
		d := min(d1, d2)
		if d < bestDist {
			bestDist = d
			bestVal = data
		}
	}
	if bestVal < 0 {
		return 0, 0, false
	}
	return (bestVal >> 3) & 3, bestVal & 7, true
}

func encodeBCHFormat(data int) int {
	d := data << 10
	for i := 14; i >= 10; i-- {
		if (d>>i)&1 != 0 {
			d ^= 0x537 << (i - 10)
		}
	}
	return (data << 10) | d
}

func popcount16(v uint16) int {
	n := 0
	for v != 0 {
		v &= v - 1
		n++
	}
	return n
}

func buildFunctionMask(ver, dim int) []bool {
	fm := make([]bool, dim*dim)
	setRect := func(r0, c0, r1, c1 int) {
		for r := max(0, r0); r <= min(dim-1, r1); r++ {
			for c := max(0, c0); c <= min(dim-1, c1); c++ {
				fm[r*dim+c] = true
			}
		}
	}
	// Finder patterns + separators + format info
	setRect(0, 0, 8, 8)
	setRect(0, dim-8, 8, dim-1)
	setRect(dim-8, 0, dim-1, 8)
	// Timing patterns
	for i := 0; i < dim; i++ {
		fm[6*dim+i] = true
		fm[i*dim+6] = true
	}
	// Alignment patterns
	if coords, ok := alignCoords[ver]; ok {
		for _, r := range coords {
			for _, c := range coords {
				if (r < 9 && c < 9) || (r < 9 && c > dim-9) || (r > dim-9 && c < 9) {
					continue
				}
				setRect(r-2, c-2, r+2, c+2)
			}
		}
	}
	// Version info for >= 7
	if ver >= 7 {
		setRect(0, dim-11, 5, dim-9)
		setRect(dim-11, 0, dim-9, 5)
	}
	return fm
}

func maskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	case 7:
		return ((r+c)%2+(r*c)%3)%2 == 0
	}
	return false
}

func extractCodewords(mat, fm []bool, dim, mask, total int) []byte {
	out := make([]byte, 0, total)
	var cur byte
	bitsRead := 0
	up := true
	for col := dim - 1; col > 0; col -= 2 {
		if col == 6 {
			col--
		}
		for i := 0; i < dim; i++ {
			r := i
			if up {
				r = dim - 1 - i
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if fm[r*dim+c] {
					continue
				}
				bit := mat[r*dim+c]
				if maskBit(mask, r, c) {
					bit = !bit
				}
				cur <<= 1
				if bit {
					cur |= 1
				}
				bitsRead++
				if bitsRead == 8 {
					out = append(out, cur)
					cur, bitsRead = 0, 0
					if len(out) == total {
						return out
					}
				}
			}
		}
		up = !up
	}
	return out
}

func deinterleaveAndCorrect(raw []byte, spec qrBlockSpec) ([]byte, error) {
	numBlocks := spec.g1Blocks + spec.g2Blocks
	blocks := make([][]byte, numBlocks)
	dataLens := make([]int, numBlocks)
	for i := 0; i < spec.g1Blocks; i++ {
		dataLens[i] = spec.g1Data
		blocks[i] = make([]byte, spec.g1Data+spec.ecPerBlock)
	}
	for i := 0; i < spec.g2Blocks; i++ {
		idx := spec.g1Blocks + i
		dataLens[idx] = spec.g2Data
		blocks[idx] = make([]byte, spec.g2Data+spec.ecPerBlock)
	}
	maxData := max(spec.g1Data, spec.g2Data)
	pos := 0
	for col := 0; col < maxData; col++ {
		for b := 0; b < numBlocks; b++ {
			if col < dataLens[b] {
				blocks[b][col] = raw[pos]
				pos++
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < numBlocks; b++ {
			blocks[b][dataLens[b]+col] = raw[pos]
			pos++
		}
	}
	var result []byte
	for b := 0; b < numBlocks; b++ {
		if err := rsCorrect(blocks[b], spec.ecPerBlock); err != nil {
			return nil, err
		}
		result = append(result, blocks[b][:dataLens[b]]...)
	}
	return result, nil
}

// GF(256) with primitive polynomial 0x11D for QR Reed-Solomon.
var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfDiv(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+255-int(gfLog[b])]
}

func rsCorrect(cw []byte, nsym int) error {
	// Compute syndromes.
	synd := make([]byte, nsym)
	hasErr := false
	for i := 0; i < nsym; i++ {
		var s byte
		alpha := gfExp[i]
		for _, c := range cw {
			s = gfMul(s, alpha) ^ c
		}
		synd[i] = s
		if s != 0 {
			hasErr = true
		}
	}
	if !hasErr {
		return nil
	}
	// Berlekamp-Massey for error locator polynomial.
	errLoc := []byte{1}
	oldLoc := []byte{1}
	for i := 0; i < nsym; i++ {
		delta := synd[i]
		for j := 1; j < len(errLoc); j++ {
			delta ^= gfMul(errLoc[len(errLoc)-1-j], synd[i-j])
		}
		oldLoc = append(oldLoc, 0)
		if delta != 0 {
			if len(oldLoc) > len(errLoc) {
				newLoc := polyScale(oldLoc, delta)
				oldLoc = polyScale(errLoc, gfDiv(1, delta))
				errLoc = newLoc
			}
			errLoc = polyAdd(errLoc, polyScale(oldLoc, delta))
		}
	}
	numErr := len(errLoc) - 1
	if numErr*2 > nsym {
		return ErrNoQRCode
	}
	// Chien search for error positions.
	var errPos []int
	for i := 0; i < len(cw); i++ {
		if polyEval(errLoc, gfExp[255-i]) == 0 {
			errPos = append(errPos, len(cw)-1-i)
		}
	}
	if len(errPos) != numErr {
		return ErrNoQRCode
	}
	// Forney algorithm for error magnitudes.
	// Reverse errLoc for standard ascending-degree form.
	revLoc := make([]byte, len(errLoc))
	for i := range errLoc {
		revLoc[i] = errLoc[len(errLoc)-1-i]
	}
	// Error evaluator omega = (synd * revLoc) mod x^nsym.
	omega := make([]byte, nsym)
	for i := 0; i < nsym; i++ {
		for j := 0; j < len(revLoc) && i+j < nsym; j++ {
			omega[i+j] ^= gfMul(synd[i], revLoc[j])
		}
	}
	for _, pos := range errPos {
		xiInv := gfExp[255-(len(cw)-1-pos)]
		// Derivative of revLoc evaluated at xiInv.
		var denom byte
		for i := 1; i < len(revLoc); i += 2 {
			denom ^= gfMul(revLoc[i], gfExp[(int(gfLog[xiInv])*(i-1))%255])
		}
		if denom == 0 {
			return ErrNoQRCode
		}
		var num byte
		for i := 0; i < len(omega); i++ {
			if omega[i] != 0 {
				num ^= gfMul(omega[i], gfExp[(int(gfLog[xiInv])*i)%255])
			}
		}
		xi := gfExp[len(cw)-1-pos]
		cw[pos] ^= gfMul(xi, gfDiv(num, denom))
	}
	// Re-verify syndromes are zero.
	for i := 0; i < nsym; i++ {
		var s byte
		alpha := gfExp[i]
		for _, c := range cw {
			s = gfMul(s, alpha) ^ c
		}
		if s != 0 {
			return ErrNoQRCode
		}
	}
	return nil
}

func polyScale(p []byte, x byte) []byte {
	out := make([]byte, len(p))
	for i, v := range p {
		out[i] = gfMul(v, x)
	}
	return out
}

func polyAdd(p, q []byte) []byte {
	n := max(len(p), len(q))
	out := make([]byte, n)
	for i := range p {
		out[i+n-len(p)] = p[i]
	}
	for i := range q {
		out[i+n-len(q)] ^= q[i]
	}
	return out
}

func polyEval(p []byte, x byte) byte {
	var y byte
	for _, c := range p {
		y = gfMul(y, x) ^ c
	}
	return y
}

type bitReader struct {
	data []byte
	pos  int
}

func (br *bitReader) read(n int) (int, bool) {
	if br.pos+n > len(br.data)*8 {
		return 0, false
	}
	v := 0
	for i := 0; i < n; i++ {
		b := (br.data[br.pos/8] >> uint(7-br.pos%8)) & 1
		v = (v << 1) | int(b)
		br.pos++
	}
	return v, true
}

const alnumChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

func parseDataSegments(data []byte, ver int) (string, error) {
	br := &bitReader{data: data}
	var out strings.Builder
	for {
		mode, ok := br.read(4)
		if !ok || mode == 0 {
			break
		}
		switch mode {
		case 1: // Numeric
			ccBits := 10
			if ver >= 10 {
				ccBits = 12
			}
			count, ok := br.read(ccBits)
			if !ok {
				return "", ErrNoQRCode
			}
			for count >= 3 {
				v, ok := br.read(10)
				if !ok || v >= 1000 {
					return "", ErrNoQRCode
				}
				fmt.Fprintf(&out, "%03d", v)
				count -= 3
			}
			if count == 2 {
				v, ok := br.read(7)
				if !ok || v >= 100 {
					return "", ErrNoQRCode
				}
				fmt.Fprintf(&out, "%02d", v)
			} else if count == 1 {
				v, ok := br.read(4)
				if !ok || v >= 10 {
					return "", ErrNoQRCode
				}
				fmt.Fprintf(&out, "%d", v)
			}
		case 2: // Alphanumeric
			ccBits := 9
			if ver >= 10 {
				ccBits = 11
			}
			count, ok := br.read(ccBits)
			if !ok {
				return "", ErrNoQRCode
			}
			for count >= 2 {
				v, ok := br.read(11)
				if !ok || v >= 45*45 {
					return "", ErrNoQRCode
				}
				out.WriteByte(alnumChars[v/45])
				out.WriteByte(alnumChars[v%45])
				count -= 2
			}
			if count == 1 {
				v, ok := br.read(6)
				if !ok || v >= 45 {
					return "", ErrNoQRCode
				}
				out.WriteByte(alnumChars[v])
			}
		case 4: // Byte
			ccBits := 8
			if ver >= 10 {
				ccBits = 16
			}
			count, ok := br.read(ccBits)
			if !ok {
				return "", ErrNoQRCode
			}
			for i := 0; i < count; i++ {
				v, ok := br.read(8)
				if !ok {
					return "", ErrNoQRCode
				}
				out.WriteByte(byte(v))
			}
		case 7: // ECI assignment (skip 8/16/24-bit header)
			b0, ok := br.read(8)
			if !ok {
				return "", ErrNoQRCode
			}
			if b0&0x80 != 0 {
				if _, ok := br.read(8); !ok {
					return "", ErrNoQRCode
				}
				if b0&0x40 != 0 {
					if _, ok := br.read(8); !ok {
						return "", ErrNoQRCode
					}
				}
			}
		default:
			return "", ErrNoQRCode
		}
	}
	if out.Len() == 0 {
		return "", ErrNoQRCode
	}
	return out.String(), nil
}
