package sessionhost

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

var child = flag.Bool("session-ui", false, "internal test child")
var scenario = flag.String("session-case", "", "internal test scenario")
var pidFile = flag.String("session-pid-file", "", "owned residual child")

func TestSessionHostChild(t *testing.T) {
	if !*child {
		t.Skip("subprocess only")
	}
	s, err := Decode(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	switch *scenario {
	case "residual":
		if s.Generation == 0 {
			exe, _ := os.Executable()
			c := exec.Command(exe, ChildArgument, "-test.run=^TestSessionHostChild$", "-session-case=orphan")
			if runtime.GOOS == "windows" {
				configure(c)
			}
			c.Stdin = strings.NewReader("{}")
			if c.Start() != nil {
				os.Exit(8)
			}
			if os.WriteFile(*pidFile, []byte(strconv.Itoa(c.Process.Pid)), 0600) != nil {
				os.Exit(9)
			}
			_ = Encode(os.Stdout, State{})
			os.Exit(RestartExitCode)
		}
		os.Exit(0)
	case "orphan":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "restart":
		if s.Generation == 0 {
			_ = Encode(os.Stdout, State{Path: "synthetic-path", Appearance: "dark", Width: 1180, Height: 820})
			os.Exit(RestartExitCode)
		}
		if s.Generation != 1 || s.Path != "synthetic-path" || s.Appearance != "dark" {
			os.Exit(3)
		}
		os.Exit(0)
	case "crash":
		os.Exit(7)
	case "invalid":
		os.Stdout.WriteString(`{"Password":"not-a-valid-control-field"}`)
		os.Exit(RestartExitCode)
	case "flood":
		os.Stdout.WriteString(strings.Repeat("x", maxControl+1))
		os.Exit(RestartExitCode)
	case "blocked":
		time.Sleep(time.Minute)
		os.Exit(0)
	default:
		os.Exit(4)
	}
}

func TestSessionSupervisorRestartAndFailures(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"restart", "crash", "invalid", "flood", "blocked"}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		names = append(names, "residual")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			limit := 5 * time.Second
			if name == "blocked" {
				limit = 150 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			var exits []Exit
			pidPath := filepath.Join(t.TempDir(), "owned-child.pid")
			err := Run(ctx, exe, []string{"-test.run=^TestSessionHostChild$", "-session-case=" + name, "-session-pid-file=" + pidPath}, func(e Exit) { exits = append(exits, e) })
			if name == "restart" || name == "residual" {
				if err != nil || len(exits) != 2 || exits[0].Code != RestartExitCode || exits[1].Code != 0 || exits[0].PID == exits[1].PID {
					t.Fatalf("restart: %v %+v", err, exits)
				}
				if name == "residual" {
					b, e := os.ReadFile(pidPath)
					if e != nil {
						t.Fatal(e)
					}
					pid, e := strconv.Atoi(string(b))
					if e != nil || !ownedProcessExited(pid) {
						t.Fatal("old descendant survived GUI restart")
					}
				}
			} else if err == nil || len(exits) != 1 {
				t.Fatalf("failure restarted or accepted: %v %+v", err, exits)
			}
		})
	}
}
