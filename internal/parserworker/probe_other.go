//go:build !windows && (!darwin || !cgo)

package parserworker

func probeOS(uint32, string, string, string, uint64) (uint32, uint32, uint32, uint32) {
	return 0, 0, 0, 0
}
