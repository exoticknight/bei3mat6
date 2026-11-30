// Package processhost owns helper processes and their inherited pipe handles.
// Sandboxed launch fails closed if the OS isolation adapter is unavailable.
package processhost

import (
	"context"
	"errors"
	"os"
	"sync"
)

var ErrUnsupported = errors.New("required process sandbox is unavailable")

type Process struct {
	Input            *os.File
	Output           *os.File
	PID              uint32
	ExitCode         func() uint32
	DiskHandleAbsent func(uint64) (bool, error)
	stop             func() error
	once             sync.Once
	err              error
	done             chan struct{}
	doneOnce         sync.Once
}

func (p *Process) Close() error {
	p.once.Do(func() { p.signalDone(); p.Input.Close(); p.Output.Close(); p.err = p.stop() })
	return p.err
}
func (p *Process) signalDone()           { p.doneOnce.Do(func() { close(p.done) }) }
func (p *Process) Done() <-chan struct{} { return p.done }

// Guard kills and joins the process on cancellation, including blocked pipe I/O.
func (p *Process) Guard(ctx context.Context) func() {
	done, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		select {
		case <-ctx.Done():
			select {
			case <-done:
				return
			default:
				p.Close()
			}
		case <-done:
		}
	}()
	// Join before the caller may cancel or reuse its RPC context. A completed
	// request must not have a stale guard capable of killing the next request.
	return func() { close(done); <-joined }
}
