package vaultformat

import (
	"testing"
)

func TestRecoveryDomainAndAuthentication(t *testing.T) {
	var root RootKey
	for i := range root {
		root[i] = byte(i)
	}
	identity := Identity{Vault: ID{1}, Salt: ID{2}, Epoch: ID{3}}
	slot, code, err := WrapRecovery(root, identity)
	if err != nil {
		t.Fatal(err)
	}
	if len(slot.context(identity)) != 72 {
		t.Fatal("recovery domain encoding changed")
	}
	got, err := slot.Unwrap(code, identity)
	if err != nil || got != root {
		t.Fatal("recovery roundtrip", err)
	}
	other := identity
	other.Epoch[0]++
	if _, err = slot.Unwrap(code, other); err == nil {
		t.Fatal("cross epoch recovery accepted")
	}
	bad := slot
	bad.Wrapped[15] ^= 1
	if _, err = bad.Unwrap(code, identity); err == nil {
		t.Fatal("tampered slot accepted")
	}
	if _, err = slot.Unwrap(code+"A", identity); err == nil {
		t.Fatal("bad code accepted")
	}
}
