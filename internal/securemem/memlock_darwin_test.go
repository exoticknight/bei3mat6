//go:build cgo

package securemem

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMacOSRejectsUnlockedSecret(t *testing.T) {
	const childEnv = "B3_TEST_MEMLOCK_LIMIT_CHILD"
	if os.Getenv(childEnv) == "1" {
		fixture := make([]byte, 32)
		normal, err := New(fixture)
		if err != nil {
			t.Fatalf("allocation before lowering the locked-memory limit: %v", err)
		}
		normal.Close()
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
			t.Fatal(err)
		}
		// Only this disposable test process loses its ability to lock pages.
		limit.Cur = 0
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
			t.Fatal(err)
		}
		secret, err := New(fixture)
		secret.Close()
		if secret != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("zero memlock limit should reject secret allocation: %v", err)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMacOSRejectsUnlockedSecret$")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("macOS memlock rejection test: %v\n%s", err, output)
	}
}
