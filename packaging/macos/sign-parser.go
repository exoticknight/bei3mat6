//go:build ignore

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
)

// The temporary private key binds the two signatures built in opposite order.
func main() {
	log.SetFlags(0)
	args := os.Args[1:]
	switch {
	case len(args) == 2 && args[0] == "key":
		public, private, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		defer clear(private)
		check(os.WriteFile(args[1], private, 0600))
		fmt.Println(hex.EncodeToString(public))
	case len(args) == 5 && args[0] == "sign":
		private, err := os.ReadFile(args[1])
		check(err)
		defer clear(private)
		hash, err := hex.DecodeString(args[2])
		check(err)
		worker, err := hex.DecodeString(args[3])
		check(err)
		if len(hash) != 20 || len(worker) != 20 || len(private) != ed25519.PrivateKeySize {
			log.Fatal("invalid service code hash or signing key")
		}
		identity := append(hash, worker...)
		identity = append(identity, ed25519.Sign(ed25519.PrivateKey(private), identity)...)
		check(os.WriteFile(args[4], identity, 0644))
	default:
		log.Fatal("expected key path or sign path service-hash worker-hash output")
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
