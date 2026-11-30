package parserworker

import (
	"bei3mat6.mygo/internal/transfercodec"
	w "bei3mat6.mygo/internal/workerwire"
	"io"
)

func serveTransfer(in io.Reader, out io.Writer, first w.Message) error {
	d := w.Decoder{Data: first.Payload}
	format := string(d.Bytes(32))
	password := d.Bytes(4096)
	size := d.U64()
	if d.Done() != nil || size > w.MaxTransfer {
		return w.ErrProtocol
	}
	input := make([]byte, 0, int(size))
	defer func() { clear(input) }()
	seq := uint64(1)
	for {
		m, err := w.Read(in)
		if err != nil {
			return err
		}
		seq++
		if m.Response || m.Session != first.Session || m.Request != seq {
			clear(m.Payload)
			return w.ErrProtocol
		}
		if m.Op == w.ParserTransferEnd {
			if len(m.Payload) != 0 || uint64(len(input)) != size {
				return w.ErrProtocol
			}
			break
		}
		if m.Op != w.ParserTransferData || len(m.Payload) == 0 || len(m.Payload) > 1<<20 || uint64(len(input)+len(m.Payload)) > size {
			clear(m.Payload)
			return w.ErrProtocol
		}
		input = append(input, m.Payload...)
		clear(m.Payload)
	}
	output, err := transfercodec.Convert(format, password, input)
	defer clear(output)
	if err != nil {
		return w.Write(out, w.Message{Op: w.ParserTransferEnd, Response: true, Request: 1, Session: first.Session, Status: 1, Payload: []byte(transfercodec.Diagnostic(err))})
	}
	for start := 0; start < len(output); {
		end := min(len(output), start+(1<<20))
		if err = w.Write(out, w.Message{Op: w.ParserTransferData, Response: true, Request: 1, Session: first.Session, Payload: output[start:end]}); err != nil {
			return err
		}
		start = end
	}
	return w.Write(out, w.Message{Op: w.ParserTransferEnd, Response: true, Request: 1, Session: first.Session})
}
