package vaultworker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"bei3mat6.mygo/internal/processhost"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
)

// Client contains only process/pipe/session metadata, never a root key or KDF.
// Close kills the Job tree and joins it; it does not wait behind a stuck RPC.
type Client struct {
	process      *processhost.Process
	mu           sync.Mutex
	session      w.ID
	next         uint64
	summaryPages atomic.Uint64
}
type remoteFailure struct{ cause error }

func (e *remoteFailure) Error() string { return e.cause.Error() }
func (e *remoteFailure) Unwrap() error { return e.cause }

const RoleArgument = "--internal-key-worker"

func StartBundled(ctx context.Context, executable string) (*Client, error) {
	return start(ctx, executable, RoleArgument)
}

func Start(ctx context.Context, executable string) (*Client, error) {
	return start(ctx, executable)
}

func start(ctx context.Context, executable string, args ...string) (*Client, error) {
	p, err := processhost.Start(executable, false, args...)
	if err != nil {
		return nil, err
	}
	c := &Client{process: p}
	if _, err = c.call(ctx, opHello, nil, false); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
func (c *Client) PID() uint32           { return c.process.PID }
func (c *Client) Done() <-chan struct{} { return c.process.Done() }
func (c *Client) SessionID() [16]byte   { return [16]byte(c.session) }
func (c *Client) ended() bool {
	select {
	case <-c.process.Done():
		return true
	default:
		return false
	}
}
func (c *Client) Close() error { return c.process.Close() }
func (c *Client) transport(err error, mutation bool) error {
	closeErr := c.Close()
	if mutation {
		return errors.Join(s.ErrOutcomeUnknown, err, closeErr)
	}
	return errors.Join(ErrSession, err, closeErr)
}
func (c *Client) send(op uint16, b []byte) (w.Message, error) {
	if c.next == math.MaxUint64 {
		return w.Message{}, w.ErrProtocol
	}
	c.next++
	m := w.Message{Op: op, Session: c.session, Request: c.next, Payload: b}
	return m, w.Write(c.process.Input, m)
}
func (c *Client) receive(sent w.Message) ([]byte, error) {
	r, err := w.Read(c.process.Output)
	if err != nil {
		return nil, err
	}
	if !r.Response || r.Op != sent.Op || r.Request != sent.Request || r.Session == (w.ID{}) || (sent.Op != opHello && r.Session != c.session) {
		clear(r.Payload)
		return nil, w.ErrProtocol
	}
	if sent.Op == opHello {
		c.session = r.Session
	}
	if err = statusError(r.Status); err != nil {
		if sent.Op == opHello && r.Status == 10 && len(r.Payload) <= 2048 {
			err = fmt.Errorf("%w: %s", ErrSandbox, string(r.Payload))
		}
		clear(r.Payload)
		return nil, &remoteFailure{err}
	}
	return r.Payload, nil
}
func (c *Client) call(ctx context.Context, op uint16, b []byte, mutation bool) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.callLocked(ctx, op, b, mutation)
}
func (c *Client) callLocked(ctx context.Context, op uint16, b []byte, mutation bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := c.process.Guard(ctx)
	defer stop()
	m, err := c.send(op, b)
	if err != nil {
		return nil, c.transport(err, mutation)
	}
	r, err := c.receive(m)
	if c.ended() && op != opLock {
		clear(r)
		return nil, c.transport(ErrSession, mutation)
	}
	if ctx.Err() != nil {
		clear(r)
		return nil, c.transport(ctx.Err(), mutation)
	}
	if err != nil {
		var remote *remoteFailure
		if !errors.As(err, &remote) {
			return nil, c.transport(err, mutation)
		}
		if errors.Is(err, s.ErrOutcomeUnknown) {
			c.Close()
		}
		return nil, err
	}
	return r, nil
}
func (c *Client) stateCall(ctx context.Context, op uint16, e w.Encoder, mutation bool) (State, error) {
	defer clear(e.Data)
	b, err := c.call(ctx, op, e.Data, mutation)
	if err != nil {
		return State{}, err
	}
	defer clear(b)
	v, err := decodeState(b)
	if err != nil {
		return State{}, c.transport(err, mutation)
	}
	return v, nil
}
func (c *Client) Create(ctx context.Context, path string, password []byte, kdf uint16) (State, error) {
	if len(path) > 32768 || len(password) > 4096 {
		return State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes([]byte(path))
	e.Bytes(password)
	e.U16(kdf)
	return c.stateCall(ctx, opCreate, e, true)
}
func (c *Client) Open(ctx context.Context, path string, writable bool) (s.Health, error) {
	if len(path) > 32768 {
		return s.Health{}, ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes([]byte(path))
	e.U16(0)
	if writable {
		e.Data = e.Data[:len(e.Data)-2]
		e.U16(1)
	}
	b, err := c.call(ctx, opOpen, e.Data, false)
	if err != nil {
		return s.Health{}, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	h := decodeHealth(&d)
	return h, d.Done()
}
func (c *Client) Unlock(ctx context.Context, password []byte) (State, error) {
	if len(password) > 4096 {
		return State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes(password)
	return c.stateCall(ctx, opUnlock, e, false)
}
func (c *Client) State(ctx context.Context) (State, error) {
	return c.stateCall(ctx, opState, w.Encoder{}, false)
}
func (c *Client) PutRecord(ctx context.Context, id f.ID, kind f.Kind, payload []byte, revision uint64, operation f.ID) (State, error) {
	if len(payload) > f.MaxPayload-16 {
		return State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.ID(id)
	e.U16(uint16(kind))
	e.U64(revision)
	e.ID(operation)
	e.Bytes(payload)
	return c.stateCall(ctx, opPut, e, true)
}
func (c *Client) ReadRecord(ctx context.Context, id f.ID, kind f.Kind) ([]byte, error) {
	e := w.Encoder{}
	e.ID(id)
	e.U16(uint16(kind))
	return c.call(ctx, opRead, e.Data, false)
}
func (c *Client) List(ctx context.Context, after f.ID, limit uint16) ([]s.ObjectInfo, error) {
	e := w.Encoder{}
	e.ID(after)
	e.U16(limit)
	b, err := c.call(ctx, opList, e.Data, false)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	n := d.U16()
	if n > 256 || n > limit {
		return nil, c.transport(w.ErrProtocol, false)
	}
	result := make([]s.ObjectInfo, n)
	for j := range result {
		result[j] = s.ObjectInfo{ID: f.ID(d.ID()), Kind: f.Kind(d.U16())}
	}
	if err = d.Done(); err != nil {
		return nil, c.transport(err, false)
	}
	return result, nil
}
func (c *Client) Verify(ctx context.Context) error {
	b, err := c.call(ctx, opVerify, nil, false)
	clear(b)
	return err
}
func (c *Client) Rotate(ctx context.Context, oldPassword, newPassword []byte, kdf uint16, operation f.ID) (State, error) {
	if len(oldPassword) > 4096 || len(newPassword) > 4096 {
		return State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes(oldPassword)
	e.Bytes(newPassword)
	e.U16(kdf)
	e.ID(operation)
	return c.stateCall(ctx, opRotate, e, true)
}
func (c *Client) RepairHead(ctx context.Context, operation f.ID) (State, error) {
	e := w.Encoder{}
	e.ID(operation)
	return c.stateCall(ctx, opRepair, e, true)
}
func (c *Client) FinishMirror(ctx context.Context) (State, error) {
	return c.stateCall(ctx, opMirror, w.Encoder{}, true)
}
func (c *Client) Delete(ctx context.Context, id f.ID, revision uint64, operation f.ID) (State, error) {
	e := w.Encoder{}
	e.ID(id)
	e.U64(revision)
	e.ID(operation)
	return c.stateCall(ctx, opDelete, e, true)
}
func (c *Client) Lock(ctx context.Context) error {
	b, err := c.call(ctx, opLock, nil, false)
	clear(b)
	closeErr := c.Close()
	return errors.Join(err, closeErr)
}
func (c *Client) BlobSize(ctx context.Context, id f.ID) (uint64, error) {
	e := w.Encoder{}
	e.ID(id)
	b, err := c.call(ctx, opBlobSize, e.Data, false)
	if err != nil {
		return 0, err
	}
	d := w.Decoder{Data: b}
	n := d.U64()
	return n, d.Done()
}
func (c *Client) ReadBlobAt(ctx context.Context, id f.ID, dst []byte, offset uint64) (int, error) {
	if len(dst) > 2*f.MaxPayload {
		return 0, ErrInvalid
	}
	e := w.Encoder{}
	e.ID(id)
	e.U64(offset)
	e.U32(uint32(len(dst)))
	b, err := c.call(ctx, opBlobRead, e.Data, false)
	if err != nil {
		return 0, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	end := d.U16()
	payload := d.Bytes(uint32(len(dst)))
	if d.Done() != nil || end > 1 {
		return 0, c.transport(w.ErrProtocol, false)
	}
	n := copy(dst, payload)
	if end == 1 {
		return n, io.EOF
	}
	return n, nil
}

// PutBlob owns and closes src. It must honor Close so cancellation can interrupt
// source I/O. No size downgrade: streaming preserves the 64 GiB file contract.
func (c *Client) PutBlob(ctx context.Context, id f.ID, src io.ReadCloser, size, revision uint64, operation f.ID) (State, error) {
	defer src.Close()
	if size > 64<<30 {
		return State{}, ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	stop := c.process.Guard(ctx)
	defer stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			src.Close()
		case <-c.process.Done():
			src.Close()
		case <-done:
		}
	}()
	e := w.Encoder{}
	e.ID(id)
	e.U64(size)
	e.U64(revision)
	e.ID(operation)
	m, err := c.send(opBlobBegin, e.Data)
	if err != nil {
		return State{}, c.transport(err, true)
	}
	ack, err := c.receive(m)
	clear(ack)
	if err != nil {
		var remote *remoteFailure
		if errors.As(err, &remote) {
			return State{}, err
		}
		return State{}, c.transport(err, true)
	}
	buffer := make([]byte, f.MaxPayload)
	defer clear(buffer)
	for offset := uint64(0); offset < size; {
		n := min(uint64(len(buffer)), size-offset)
		if _, err = io.ReadFull(src, buffer[:n]); err != nil {
			return State{}, c.transport(err, true)
		}
		m, err = c.send(opBlobChunk, buffer[:n])
		clear(buffer[:n])
		if err != nil {
			return State{}, c.transport(err, true)
		}
		ack, err = c.receive(m)
		clear(ack)
		if err != nil {
			return State{}, c.transport(err, true)
		}
		offset += n
	}
	var extra [1]byte
	n, err := io.ReadFull(src, extra[:])
	if n != 0 || err != io.EOF {
		return State{}, c.transport(ErrInvalid, true)
	}
	m, err = c.send(opBlobFinish, nil)
	if err != nil {
		return State{}, c.transport(err, true)
	}
	b, err := c.receive(m)
	if err != nil {
		return State{}, c.transport(err, true)
	}
	defer clear(b)
	if c.ended() {
		return State{}, c.transport(ErrSession, true)
	}
	v, err := decodeState(b)
	if err != nil {
		return State{}, c.transport(err, true)
	}
	return v, nil
}
