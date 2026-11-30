//go:build cgo

package processhost

/*
#cgo CFLAGS: -fblocks
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include "xpc_darwin.h"
*/
import "C"

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	runtimeName = "bei3mat6-runtime"
	keyName     = "bei3mat6-key-worker"
	// The owner refuses a session restart when a worker cannot prove job cleanup.
	KeyWorkerCleanupFailed = 75
)

// Set only by the bundle build. The parser service pins both client CDHashes.
// This public key authenticates the reciprocal service and worker pins.
var parserIdentityKey string

var (
	hardenOnce sync.Once
	hardenErr  error
)

func HardenVault() error {
	hardenOnce.Do(func() {
		if code := C.b3_harden(); code != 0 {
			hardenErr = fmt.Errorf("macOS process hardening: %w", syscall.Errno(code))
		}
	})
	return hardenErr
}

func EnsureParserProfile() error { return HardenVault() }
func PrepareParser(string) error { return ErrUnsupported }

var isSandboxed = sync.OnceValue(func() bool {
	if C.b3_parser_entitlements() == 0 {
		return false
	}
	debug.SetMemoryLimit(384 << 20)
	core := syscall.Rlimit{Cur: 0, Max: 0}
	cpu := syscall.Rlimit{Cur: 5, Max: 6}
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &core) == nil &&
		syscall.Setrlimit(syscall.RLIMIT_CPU, &cpu) == nil
})

func IsSandboxed() bool { return isSandboxed() }

func ParserTaskPortError(pid uint32) uint32 { return uint32(C.b3_task_port_error(C.pid_t(pid))) }

func LPACWitness() (string, func(), error) {
	dir, err := os.MkdirTemp("", "bei3mat6-sandbox-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, "witness")
	if err := os.WriteFile(path, []byte("sandbox witness"), 0600); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func StartNetworkProbe(string, ...string) (*Process, error) { return nil, ErrUnsupported }

func Start(executable string, sandbox bool, args ...string) (*Process, error) {
	if err := HardenVault(); err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	role := filepath.Base(self)
	dir := filepath.Dir(filepath.Dir(self))
	if filepath.Clean(executable) != self || (role != runtimeName && role != keyName) ||
		filepath.Base(filepath.Dir(self)) != "MacOS" || filepath.Base(dir) != "Contents" {
		return nil, ErrUnsupported
	}
	serviceHash, keyHash, err := packagedIdentity(filepath.Join(dir, "Resources", "parser.identity"))
	if err != nil {
		return nil, err
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer inR.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		inW.Close()
		return nil, err
	}
	defer outW.Close()
	p := &Process{Input: inW, Output: outR, done: make(chan struct{})}
	if sandbox {
		err = startParser(p, filepath.Join(dir, "XPCServices", "Parser.xpc"), serviceHash, inR, outW)
	} else if role == runtimeName && len(args) == 1 && args[0] == "--internal-key-worker" {
		err = startKeyWorker(p, filepath.Join(filepath.Dir(self), keyName), keyHash, inR, outW)
	} else {
		err = ErrUnsupported
	}
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, err
	}
	return p, nil
}

func startKeyWorker(p *Process, executable string, hash [20]byte, inR, outW *os.File) error {
	cmd := exec.Command(executable)
	cmd.Stdin, cmd.Stdout = inR, outW
	if err := cmd.Start(); err != nil {
		return err
	}
	if C.b3_verify_key_worker(C.pid_t(cmd.Process.Pid), unsafe.Pointer(&hash)) == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("%w: invalid key worker signature", ErrUnsupported)
	}
	p.PID = uint32(cmd.Process.Pid)
	exit := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exit)
		p.signalDone()
	}()
	p.ExitCode = func() uint32 {
		select {
		case <-exit:
			return uint32(cmd.ProcessState.ExitCode())
		default:
			return ^uint32(0)
		}
	}
	p.stop = func() error {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-exit:
			if status := cmd.ProcessState.ExitCode(); status == KeyWorkerCleanupFailed || status < 0 {
				return rememberWorkerCleanupFailure(fmt.Errorf("key worker exited without confirming parser cleanup (status %d)", status))
			}
			return nil
		case <-timer.C:
			err := cmd.Process.Kill()
			<-exit
			if errors.Is(err, os.ErrProcessDone) {
				err = nil
			}
			return rememberWorkerCleanupFailure(errors.Join(errors.New("key worker did not confirm parser cleanup in time"), err))
		}
	}
	return nil
}

func packagedIdentity(path string) (service, worker [20]byte, err error) {
	key, err := hex.DecodeString(parserIdentityKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return service, worker, fmt.Errorf("%w: missing packaged XPC identity key", ErrUnsupported)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return service, worker, fmt.Errorf("read packaged XPC identity: %w", err)
	}
	defer file.Close()
	var identity [40 + ed25519.SignatureSize + 1]byte
	n, err := io.ReadFull(file, identity[:])
	if !errors.Is(err, io.ErrUnexpectedEOF) || n != len(identity)-1 ||
		!ed25519.Verify(ed25519.PublicKey(key), identity[:40], identity[40:n]) {
		return service, worker, fmt.Errorf("%w: invalid packaged XPC identity", ErrUnsupported)
	}
	copy(service[:], identity[:20])
	copy(worker[:], identity[20:40])
	return service, worker, nil
}

func startParser(p *Process, service string, hash [20]byte, inR, outW *os.File) error {
	parserJobs.Lock()
	defer parserJobs.Unlock()
	if parserJobs.closed {
		return ErrUnsupported
	}
	if parserJobs.failure != nil {
		return parserJobs.failure
	}
	leaseR, leaseW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer leaseR.Close()
	doneR, doneW, err := os.Pipe()
	if err != nil {
		leaseW.Close()
		return err
	}
	defer doneW.Close()
	path := C.CString(service)
	defer C.free(unsafe.Pointer(path))
	var pid C.pid_t
	code := C.b3_parser_start(path, unsafe.Pointer(&hash), C.int(inR.Fd()), C.int(outW.Fd()), C.int(leaseR.Fd()), C.int(doneW.Fd()), &pid)
	if code != 0 {
		leaseW.Close()
		doneR.Close()
		return fmt.Errorf("launch isolated macOS parser: %w", syscall.Errno(code))
	}

	p.PID = uint32(pid)
	p.DiskHandleAbsent = func(uint64) (bool, error) { return false, ErrUnsupported }
	exit := make(chan struct{})
	var status uint32 = ^uint32(0)
	var waitErr error
	go func() {
		defer doneR.Close()
		var raw [4]byte
		_, waitErr = io.ReadFull(doneR, raw[:])
		if waitErr == nil {
			status = binary.LittleEndian.Uint32(raw[:])
		}
		close(exit)
		p.signalDone()
	}()
	p.ExitCode = func() uint32 {
		select {
		case <-exit:
			return status
		default:
			return ^uint32(0)
		}
	}
	p.stop = func() error {
		_ = leaseW.Close()
		_ = doneR.SetReadDeadline(time.Now().Add(2 * time.Second))
		<-exit
		parserJobs.Lock()
		defer parserJobs.Unlock()
		delete(parserJobs.active, p)
		if waitErr != nil {
			err := fmt.Errorf("join isolated macOS parser: %w", waitErr)
			if parserJobs.failure == nil {
				parserJobs.failure = err
			}
			return err
		}
		return nil
	}
	parserJobs.active[p] = struct{}{}
	return nil
}

var parserJobs = struct {
	sync.Mutex
	closed  bool
	active  map[*Process]struct{}
	failure error
}{active: make(map[*Process]struct{})}

// StopParserJobs closes the leases and waits for the service to reap each job.
func StopParserJobs() error {
	parserJobs.Lock()
	parserJobs.closed = true
	var active []*Process
	for p := range parserJobs.active {
		active = append(active, p)
	}
	parserJobs.Unlock()
	var err error
	for _, p := range active {
		err = errors.Join(err, p.Close())
	}
	parserJobs.Lock()
	defer parserJobs.Unlock()
	return errors.Join(err, parserJobs.failure)
}

func rememberWorkerCleanupFailure(err error) error {
	parserJobs.Lock()
	defer parserJobs.Unlock()
	if parserJobs.failure == nil {
		parserJobs.failure = err
	}
	return err
}

// InstallKeyWorkerShutdown drains leased jobs before this dedicated process
// exits on a supervised session shutdown. An abrupt exit closes their leases.
func InstallKeyWorkerShutdown() {
	in := make(chan os.Signal, 1)
	signal.Notify(in, syscall.SIGTERM)
	go func() {
		<-in
		if StopParserJobs() != nil {
			os.Exit(KeyWorkerCleanupFailed)
		}
		os.Exit(0)
	}()
}
