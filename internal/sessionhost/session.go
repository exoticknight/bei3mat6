// Package sessionhost supervises disposable GUI sessions. Its control channel
// carries only window preferences and a vault path, never entry data or keys.
package sessionhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

const RestartExitCode = 23
const ChildArgument = "--session-ui"
const maxControl = 128 << 10

type State struct {
	Path                  string
	Appearance            string
	X, Y, Width, Height   int
	Generation            uint64
	PendingClipboardToken string `json:",omitempty"` // non-secret 32-char hex ownership nonce for busy-clipboard retry after lock
}

type Exit struct {
	PID, Code  int
	Generation uint64
}

func (s State) validate() error {
	if len(s.Path) > 32768 || (s.Appearance != "" && s.Appearance != "light" && s.Appearance != "dark" && s.Appearance != "system") || s.Width < 0 || s.Height < 0 || s.Width > 16384 || s.Height > 16384 {
		return errors.New("invalid GUI restart state")
	}
	if s.PendingClipboardToken != "" {
		if len(s.PendingClipboardToken) != 32 {
			return errors.New("invalid clipboard ownership token")
		}
		for _, ch := range s.PendingClipboardToken {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
				return errors.New("invalid clipboard ownership token")
			}
		}
	}
	return nil
}

func Decode(r io.Reader) (State, error) {
	var s State
	d := json.NewDecoder(io.LimitReader(r, maxControl))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, err
	}
	return s, s.validate()
}

func Encode(w io.Writer, s State) error {
	if err := s.validate(); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(s)
}

type boundedOutput struct {
	bytes.Buffer
	kill func() error
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > maxControl-w.Len() {
		_ = w.kill()
		return 0, errors.New("GUI control output exceeded limit")
	}
	return w.Buffer.Write(p)
}

// Run restarts only after an explicit restart exit and valid bounded handoff.
// A crash never silently recreates an unlocked session. Wait completes before
// another child is created. observe, when supplied, receives no secret data.
func Run(ctx context.Context, executable string, args []string, observe func(Exit)) error {
	var state State
	for {
		cmd := exec.CommandContext(ctx, executable, append([]string{ChildArgument}, args...)...)
		configure(cmd)
		input, err := cmd.StdinPipe()
		if err != nil {
			return err
		}
		out := &boundedOutput{kill: func() error { return cmd.Process.Kill() }}
		cmd.Stdout = out
		cmd.Stderr = os.Stderr
		if err = cmd.Start(); err != nil {
			input.Close()
			return err
		}
		release, err := contain(cmd.Process)
		if err != nil {
			input.Close()
			cmd.Process.Kill()
			cmd.Wait()
			return err
		}
		if err = Encode(input, state); err != nil {
			input.Close()
			cmd.Process.Kill()
			cmd.Wait()
			return errors.Join(err, release())
		}
		err = cmd.Wait()
		input.Close()
		if closeErr := release(); closeErr != nil {
			return fmt.Errorf("GUI tree cleanup: %w", closeErr)
		}
		code := cmd.ProcessState.ExitCode()
		if observe != nil {
			observe(Exit{cmd.Process.Pid, code, state.Generation})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if code != RestartExitCode {
			return err
		}
		if !json.Valid(out.Bytes()) {
			return errors.New("invalid GUI lock handoff JSON")
		}
		next, e := Decode(bytes.NewReader(out.Bytes()))
		if e != nil {
			return fmt.Errorf("GUI lock handoff: %w", e)
		}
		if state.Generation == ^uint64(0) {
			return errors.New("GUI generation exhausted")
		}
		next.Generation = state.Generation + 1
		state = next
	}
}
