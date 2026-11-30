package vaultstore

import "bei3mat6.mygo/internal/quarantine"

func markExport(path string) error { return quarantine.Mark(path) }
