package sandbox

import (
	w "bei3mat6.mygo/internal/workerwire"
	"context"
	"crypto/rand"
	"fmt"
	"time"
	"unicode/utf8"
)

// Convert hands only the chosen bytes and third-party password to a no-key
// LPAC. Returned data is bounded and still validated by its GUI consumer.
func (p Parser) Convert(ctx context.Context, format string, password, input []byte) ([]byte, error) {
	if len(input) > w.MaxTransfer || len(format) > 32 || len(password) > 4096 {
		return nil, ErrRejected
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	proc, err := p.start(false)
	if err != nil {
		return nil, err
	}
	defer proc.Close()
	if p.OnStart != nil {
		p.OnStart()
	}
	stop := proc.Guard(ctx)
	defer stop()
	var session w.ID
	if _, err = rand.Read(session[:]); err != nil {
		return nil, err
	}
	e := w.Encoder{}
	e.Bytes([]byte(format))
	e.Bytes(password)
	e.U64(uint64(len(input)))
	defer clear(e.Data)
	if err = w.Write(proc.Input, w.Message{Op: w.ParserTransfer, Request: 1, Session: session, Payload: e.Data}); err != nil {
		return nil, err
	}
	seq := uint64(1)
	for start := 0; start < len(input); {
		end := min(len(input), start+(1<<20))
		seq++
		if err = w.Write(proc.Input, w.Message{Op: w.ParserTransferData, Request: seq, Session: session, Payload: input[start:end]}); err != nil {
			return nil, err
		}
		start = end
	}
	seq++
	if err = w.Write(proc.Input, w.Message{Op: w.ParserTransferEnd, Request: seq, Session: session}); err != nil {
		return nil, err
	}
	var output []byte
	success := false
	defer func() {
		if !success {
			clear(output)
		}
	}()
	for {
		m, err := w.Read(proc.Output)
		if err != nil {
			return nil, err
		}
		if !m.Response || m.Request != 1 || m.Session != session {
			clear(m.Payload)
			return nil, ErrRejected
		}
		if m.Status != 0 {
			if m.Op != w.ParserTransferEnd || len(m.Payload) > 512 || !utf8.Valid(m.Payload) {
				clear(m.Payload)
				return nil, w.ErrProtocol
			}
			err := fmt.Errorf("%w: %s", ErrRejected, string(m.Payload))
			clear(m.Payload)
			return nil, err
		}
		if m.Op == w.ParserTransferEnd {
			if len(m.Payload) != 0 {
				return nil, w.ErrProtocol
			}
			success = true
			return output, nil
		}
		if m.Op != w.ParserTransferData || len(m.Payload) == 0 || len(m.Payload) > 1<<20 || len(output)+len(m.Payload) > w.MaxTransfer {
			clear(m.Payload)
			return nil, w.ErrProtocol
		}
		output = append(output, m.Payload...)
		clear(m.Payload)
	}
}
