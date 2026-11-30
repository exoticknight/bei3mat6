package vaultworker

import (
	"errors"
	"testing"

	"bei3mat6.mygo/internal/vaultformat"
)

func TestAgeExportRejectsEquivalentVaultPassword(t *testing.T) {
	current := []byte("Synthetic caf\u00e9 password")
	passphrase := []byte("Synthetic cafe\u0301 password")
	worker := &server{}
	// The duplicate password is invalid and must be rejected before reading the store.
	body, err := worker.exportTextBody(vaultformat.ID{}, 0, textAge, current, passphrase)
	if !errors.Is(err, ErrInvalid) || body != nil {
		t.Fatalf("equivalent password accepted: %v", err)
	}
}
