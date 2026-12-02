//go:build !windows && !darwin

package main

func startSystemLockWatcher(onLock func(reason string)) (func(), error) {
	return func() {}, nil
}
