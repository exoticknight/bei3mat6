package quarantine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMarkSurvivesPublishingAttachment(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, ".attachment.tmp")
	dst := filepath.Join(dir, "测试 附件.txt")
	if err := os.WriteFile(tmp, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Mark(tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(tmp, dst); err != nil {
		t.Fatal(err)
	}
	var attribute [256]byte
	n, err := unix.Getxattr(dst, "com.apple.quarantine", attribute[:])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(attribute[:n]), ";bei3mat6;") {
		t.Fatalf("unexpected quarantine attribute: %q", attribute[:n])
	}
}
