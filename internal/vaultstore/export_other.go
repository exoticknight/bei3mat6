//go:build !windows && !darwin

package vaultstore

func markExport(string) error { return nil }
