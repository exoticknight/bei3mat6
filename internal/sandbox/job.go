package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"time"

	"bei3mat6.mygo/internal/processhost"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

const (
	opProbe        uint16 = 1
	opValidate     uint16 = 2
	opNetworkProbe uint16 = 3
	opProject      uint16 = 10
)

var ErrRejected = errors.New("sandbox rejected the job")

const RoleArgument = "--internal-lpac-parser"

type Parser struct {
	Executable string
	OnStart    func() // optional operation instrumentation
	Bundled    bool   // executable uses an explicit role, unlike the standalone diagnostic parser
}

func (p Parser) start(networkProbe bool) (*processhost.Process, error) {
	var args []string
	if p.Bundled {
		args = []string{RoleArgument}
	}
	if networkProbe {
		return processhost.StartNetworkProbe(p.Executable, args...)
	}
	return processhost.Start(p.Executable, true, args...)
}

func (p Parser) job(ctx context.Context, op uint16, b []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	proc, err := p.start(op == opNetworkProbe)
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
	var absentHandle bool
	if (op == opProbe || op == opNetworkProbe) && len(b) >= 8 {
		raw := binary.LittleEndian.Uint64(b[len(b)-8:])
		if raw != 0 {
			absentHandle, err = proc.DiskHandleAbsent(raw)
			if err != nil {
				return nil, err
			}
		}
	}
	m := w.Message{Op: op, Request: 1, Session: session, Payload: b}
	if err = w.Write(proc.Input, m); err != nil {
		return nil, err
	}
	r, err := w.Read(proc.Output)
	if err != nil {
		return nil, fmt.Errorf("parser pipe: %w (exit=0x%x)", err, proc.ExitCode())
	}
	if !r.Response || r.Op != op || r.Request != 1 || r.Session != session {
		clear(r.Payload)
		return nil, w.ErrProtocol
	}
	if r.Status != 0 {
		clear(r.Payload)
		return nil, ErrRejected
	}
	if absentHandle && len(r.Payload) == 16 {
		binary.LittleEndian.PutUint32(r.Payload, binary.LittleEndian.Uint32(r.Payload)|32)
	}
	return r.Payload, nil
}

// Project operates on one authenticated record or one bounded summary page.
// The keyed caller only handles the fixed binary result, not business JSON.
func (p Parser) Project(ctx context.Context, id f.ID, mode, field uint16, payload, extra []byte, when uint64) ([]byte, error) {
	e := w.Encoder{}
	e.ID(id)
	e.U16(mode)
	e.U16(field)
	e.U64(when)
	e.Bytes(payload)
	e.Bytes(extra)
	defer clear(e.Data)
	return p.job(ctx, opProject, e.Data)
}
func (p Parser) Validate(ctx context.Context, id f.ID, kind f.Kind, payload []byte) error {
	if len(payload) > f.MaxPayload-16 {
		return ErrRejected
	}
	e := w.Encoder{}
	e.ID(id)
	e.U16(uint16(kind))
	e.Bytes(payload)
	defer clear(e.Data)
	b, err := p.job(ctx, opValidate, e.Data)
	if err != nil {
		return err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	gotID, gotKind := d.ID(), d.U16()
	if d.Done() != nil || gotID != [16]byte(id) || gotKind != uint16(kind) {
		return w.ErrProtocol
	}
	return nil
}

type Probe struct {
	Sandboxed, WitnessDenied                                                  bool
	AppContainer, LPAC, ParentDenied, FileDenied, NetworkDenied, HandleDenied bool
	StrictNetworkError                                                        uint32
	NetworkDiagnostic                                                         bool
	ProcessError, FileError, NetworkError                                     uint32
}

func (p Parser) Probe(ctx context.Context, parent uint32, path, endpoint string, handle uint64) (Probe, error) {
	witness, cleanup, err := processhost.LPACWitness()
	if err != nil {
		return Probe{}, err
	}
	defer cleanup()
	e := w.Encoder{}
	e.U32(parent)
	e.Bytes([]byte(path))
	e.Bytes([]byte(witness))
	e.Bytes([]byte(endpoint))
	e.U64(handle)
	b, err := p.job(ctx, opProbe, e.Data)
	if err != nil {
		return Probe{}, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	flags := d.U32()
	v := Probe{Sandboxed: flags&1 != 0, WitnessDenied: flags&2 != 0, ParentDenied: flags&4 != 0, FileDenied: flags&8 != 0, NetworkDenied: flags&16 != 0, HandleDenied: flags&32 != 0, ProcessError: d.U32(), FileError: d.U32(), NetworkError: d.U32()}
	if runtime.GOOS == "windows" {
		v.AppContainer, v.LPAC = v.Sandboxed, v.WitnessDenied
	}
	if d.Done() != nil {
		return Probe{}, w.ErrProtocol
	}
	if runtime.GOOS == "windows" && !v.NetworkDenied && v.NetworkError == 10107 {
		diagnostic, err := p.job(ctx, opNetworkProbe, e.Data)
		if err != nil {
			return v, err
		}
		defer clear(diagnostic)
		dd := w.Decoder{Data: diagnostic}
		df := dd.U32()
		_ = dd.U32()
		_ = dd.U32()
		networkError := dd.U32()
		if dd.Done() != nil || df&7 != 7 || (path != "" && df&8 == 0) {
			return v, w.ErrProtocol
		}
		v.StrictNetworkError = v.NetworkError
		v.NetworkError = networkError
		v.NetworkDenied = df&16 != 0
		v.NetworkDiagnostic = true
	}
	return v, nil
}

// ValidateEncodedBatch sends one bounded batch to one no-key LPAC job.
func (p Parser) ValidateEncodedBatch(ctx context.Context, b []byte) error {
	out, err := p.job(ctx, w.ParserValidateBatch, b)
	defer clear(out)
	if err == nil && len(out) != 0 {
		return w.ErrProtocol
	}
	return err
}

func (p Parser) ProjectSummaryBatch(ctx context.Context, b []byte) ([]byte, error) {
	return p.job(ctx, w.ParserSummaryBatch, b)
}
