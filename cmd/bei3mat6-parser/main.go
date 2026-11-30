package main

import (
	"bei3mat6.mygo/internal/parserworker"
	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/securemem"
	"fmt"
	"os"
	"runtime/debug"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--licenses" {
		fmt.Print(securemem.License)
		return
	}
	debug.SetTraceback("none")
	if !processhost.IsSandboxed() {
		os.Exit(64)
	}
	if parserworker.Serve(os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
}
