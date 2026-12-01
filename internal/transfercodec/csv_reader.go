package transfercodec

import (
	"bytes"
	"io"
)

// csvReaderInput protects quoted CRLF from encoding/csv's line normalization.
// Record separators retain their original spelling. Doubled quotes toggle the
// quoted state twice, and encoding/csv still validates the CSV grammar.
func csvReaderInput(data []byte) io.Reader {
	if !bytes.Contains(data, []byte("\r\n")) {
		return bytes.NewReader(data)
	}
	return &quotedCSVLineEndings{data: data}
}

type quotedCSVLineEndings struct {
	data       []byte
	quoted     bool
	duplicated bool
}

func (r *quotedCSVLineEndings) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && len(r.data) > 0 {
		ch := r.data[0]
		p[n] = ch
		n++
		if !r.duplicated && r.quoted && ch == '\r' && len(r.data) > 1 && r.data[1] == '\n' {
			// csv removes one CR when it reads the physical line.
			r.duplicated = true
			continue
		}
		r.duplicated = false
		if ch == '"' {
			r.quoted = !r.quoted
		}
		r.data = r.data[1:]
	}
	return n, nil
}
