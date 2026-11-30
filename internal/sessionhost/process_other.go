//go:build !windows && !darwin

package sessionhost

import (
	"os"
	"os/exec"
)

func configure(*exec.Cmd) {}

// Parent-pipe EOF terminates the UI. Platform-specific process-tree containment
// remains required before these platforms may accept secrets.
func contain(*os.Process) (func() error, error) { return func() error { return nil }, nil }
