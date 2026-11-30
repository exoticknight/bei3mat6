//go:build cgo

package main

import (
	"fmt"
	"os"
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
	if len(os.Args) != 1 {
		os.Exit(64)
	}
	debug.SetTraceback("none")
	debug.SetMemoryLimit(768 << 20)
	processhost.InstallKeyWorkerShutdown()
	exe, err := os.Executable()
	if err == nil {
		err = vaultworker.ServeBundled(os.Stdin, os.Stdout, exe)
	}
	if processhost.StopParserJobs() != nil {
		os.Exit(processhost.KeyWorkerCleanupFailed)
	}
	if err != nil {
		os.Exit(1)
	}
}
