//go:build !darwin || !cgo

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/securemem"
	"bei3mat6.mygo/internal/vaultworker"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--licenses" {
		fmt.Print(securemem.License)
		return
	}
	debug.SetTraceback("none")
	debug.SetMemoryLimit(768 << 20)
	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	parser := filepath.Join(filepath.Dir(exe), "bei3mat6-parser.exe")
	if len(os.Args) == 2 && os.Args[1] == "--prepare-parser" {
		if processhost.PrepareParser(parser) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(1)
	}
	if vaultworker.Serve(os.Stdin, os.Stdout, parser) != nil {
		os.Exit(1)
	}
}
