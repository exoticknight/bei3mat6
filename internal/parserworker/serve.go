package parserworker

import (
	"io"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

const (
	opProbe        uint16 = 1
	opValidate     uint16 = 2
	opNetworkProbe uint16 = 3
	opProject      uint16 = 10
)

// Serve handles exactly one no-key job, then the process exits. Never accepts
// decrypt requests, file locators, shell commands, or a vault root key.
func Serve(in io.Reader, out io.Writer) error {
	if !processhost.IsSandboxed() {
		return processhost.ErrUnsupported
	}
	m, err := w.Read(in)
	if err != nil {
		return err
	}
	defer clear(m.Payload)
	if m.Response || m.Request != 1 || m.Session == (w.ID{}) {
		return w.ErrProtocol
	}
	if m.Op == w.ParserTransfer {
		return serveTransfer(in, out, m)
	}
	if m.Op == w.ParserImage {
		return serveImage(in, out, m)
	}
	r := w.Message{Op: m.Op, Response: true, Request: 1, Session: m.Session}
	d := w.Decoder{Data: m.Payload}
	e := w.Encoder{}
	switch m.Op {
	case w.ParserSummaryBatch:
		b, err := projectSummaryBatch(&d)
		if err != nil {
			r.Status = 1
		} else {
			e.Data = b
		}
	case opProject:
		b, err := project(&d)
		if err != nil {
			r.Status = 1
		} else {
			e.Data = b
		}
	case opProbe, opNetworkProbe:
		parent := d.U32()
		path := string(d.Bytes(32768))
		witness := string(d.Bytes(32768))
		endpoint := string(d.Bytes(128))
		handle := d.U64()
		if d.Done() != nil {
			return w.ErrProtocol
		}
		flags, pe, fe, ne := probeOS(parent, path, witness, endpoint, handle)
		e.U32(flags)
		e.U32(pe)
		e.U32(fe)
		e.U32(ne)
	case w.ParserValidateBatch:
		n := d.U16()
		if n == 0 || n > w.MaxValidationRecords {
			return w.ErrProtocol
		}
		for i := uint16(0); i < n; i++ {
			id, kind, payload := f.ID(d.ID()), f.Kind(d.U16()), d.Bytes(f.MaxPayload-16)
			if d.Err != nil {
				return w.ErrProtocol
			}
			if recordcodec.Validate(id, kind, payload) != nil {
				r.Status = 1
				break
			}
		}
		if r.Status == 0 && d.Done() != nil {
			return w.ErrProtocol
		}
	case opValidate:
		id := f.ID(d.ID())
		kind := f.Kind(d.U16())
		payload := d.Bytes(f.MaxPayload - 16)
		if d.Done() != nil {
			return w.ErrProtocol
		}
		if recordcodec.Validate(id, kind, payload) != nil {
			r.Status = 1
		} else {
			e.ID(id)
			e.U16(uint16(kind))
		}
	default:
		return w.ErrProtocol
	}
	r.Payload = e.Data
	defer clear(r.Payload)
	return w.Write(out, r)
}
