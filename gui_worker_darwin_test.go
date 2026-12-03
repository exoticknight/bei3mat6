//go:build darwin && b3_business_test

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func buildGUIWorkers(t *testing.T) string {
	t.Helper()
	runtime, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(runtime) != "bei3mat6-runtime" || filepath.Base(filepath.Dir(runtime)) != "MacOS" {
		t.Fatal("run the business tests in the signed test bundle built by build-macos.sh --business-tests")
	}
	return runtime
}
