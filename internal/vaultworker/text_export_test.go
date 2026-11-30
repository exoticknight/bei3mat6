package vaultworker

import (
	"context"
	"errors"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestTextExportRejectsOversizedCredentialsBeforeTransport(t *testing.T) {
	c := &Client{}
	long := make([]byte, MaxTextExportPasswordBytes+1)
	for _, tc := range []struct{ current, passphrase []byte }{{current: long}, {passphrase: long}} {
		p, err := c.ExportTextBody(context.Background(), f.ID{}, 0, tc.current, tc.passphrase)
		if !errors.Is(err, ErrInvalid) || len(p) != 0 {
			t.Fatal("oversized credential reached the worker transport")
		}
	}
}
