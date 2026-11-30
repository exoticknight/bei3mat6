//go:build !windows && !darwin

package sessionhost

func ownedProcessExited(int) bool { return false }
