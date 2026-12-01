package transfercodec

import (
	"bytes"
	"encoding/binary"
	"fmt"

	k "github.com/tobischo/gokeepasslib/v3"
)

// This is a bounded parameter gate, not a replacement KDBX decoder. It runs in
// LPAC before the library can execute attacker-selected KDF parameters.
func checkKDBX(input []byte) error {
	if len(input) < 12 || len(input) > 64<<20 || !bytes.Equal(input[:4], k.BaseSignature[:]) || !bytes.Equal(input[4:8], k.SecondarySignature[:]) {
		return ErrTransfer
	}
	minor, major := binary.LittleEndian.Uint16(input[8:]), binary.LittleEndian.Uint16(input[10:])
	if !(major == 3 && minor == 1 || major == 4 && minor <= 1) {
		return fmt.Errorf("unsupported KDBX version")
	}
	at := 12
	fields := map[byte][]byte{}
	for count := 0; ; count++ {
		lengthBytes := 2
		if major == 4 {
			lengthBytes = 4
		}
		if count >= 32 || at+1+lengthBytes > len(input) || at > 128<<10 {
			return ErrTransfer
		}
		id := input[at]
		at++
		var size uint64
		if major == 4 {
			size = uint64(binary.LittleEndian.Uint32(input[at:]))
		} else {
			size = uint64(binary.LittleEndian.Uint16(input[at:]))
		}
		at += lengthBytes
		if size > 64<<10 || size > uint64(len(input)-at) || at+int(size) > 128<<10 {
			return ErrTransfer
		}
		if _, seen := fields[id]; seen {
			return ErrTransfer
		}
		fields[id] = input[at : at+int(size)]
		at += int(size)
		if id == 0 {
			if !bytes.Equal(fields[0], []byte{13, 10, 13, 10}) {
				return ErrTransfer
			}
			break
		}
	}
	if major == 3 {
		if len(fields[6]) != 8 {
			return ErrTransfer
		}
		rounds := binary.LittleEndian.Uint64(fields[6])
		if rounds < 1 || rounds > 10000000 {
			return fmt.Errorf("%w: AES rounds", ErrKDFBudget)
		}
		return nil
	}
	parameters, err := kdfDictionary(fields[11])
	if err != nil {
		return err
	}
	uuid := parameters["$UUID"]
	if bytes.Equal(uuid, k.KdfAES4) || bytes.Equal(uuid, k.KdfAES3) {
		rounds, err := number(parameters, "R", 8)
		if err != nil || rounds < 1 || rounds > 10000000 {
			return fmt.Errorf("%w: AES rounds", ErrKDFBudget)
		}
	} else if bytes.Equal(uuid, k.KdfArgon2) || bytes.Equal(uuid, k.KdfArgon2id) {
		memory, e1 := number(parameters, "M", 8)
		iterations, e2 := number(parameters, "I", 8)
		lanes, e3 := number(parameters, "P", 4)
		version, e4 := number(parameters, "V", 4)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || lanes < 1 || lanes > 8 || iterations < 1 || iterations > 10 || memory < 8*lanes*1024 || memory > 256<<20 || version != 19 {
			return fmt.Errorf("%w: Argon2 parameters", ErrKDFBudget)
		}
	} else {
		return fmt.Errorf("%w: unsupported KDF", ErrKDFBudget)
	}
	if len(parameters["S"]) != 32 || len(parameters["K"]) != 0 || len(parameters["A"]) != 0 {
		return fmt.Errorf("%w: unsupported salt/secret/associated data", ErrKDFBudget)
	}
	return nil
}
func number(parameters map[string][]byte, name string, size int) (uint64, error) {
	b := parameters[name]
	if len(b) != size {
		return 0, ErrTransfer
	}
	if size == 4 {
		return uint64(binary.LittleEndian.Uint32(b)), nil
	}
	return binary.LittleEndian.Uint64(b), nil
}
func kdfDictionary(b []byte) (map[string][]byte, error) {
	if len(b) < 3 || binary.LittleEndian.Uint16(b) != 256 {
		return nil, ErrTransfer
	}
	out := map[string][]byte{}
	at := 2
	for count := 0; count < 16; count++ {
		if at >= len(b) {
			return nil, ErrTransfer
		}
		kind := b[at]
		at++
		if kind == 0 {
			if at != len(b) {
				return nil, ErrTransfer
			}
			return out, nil
		}
		if len(b)-at < 4 {
			return nil, ErrTransfer
		}
		size := uint64(binary.LittleEndian.Uint32(b[at:]))
		at += 4
		if size == 0 || size > 32 || size > uint64(len(b)-at) {
			return nil, ErrTransfer
		}
		name := string(b[at : at+int(size)])
		at += int(size)
		if _, seen := out[name]; seen || len(b)-at < 4 {
			return nil, ErrTransfer
		}
		size = uint64(binary.LittleEndian.Uint32(b[at:]))
		at += 4
		if size > 1024 || size > uint64(len(b)-at) {
			return nil, ErrTransfer
		}
		expected := byte(0x42)
		switch name {
		case "$UUID", "S", "K", "A":
		case "P", "V":
			expected = 4
		case "M", "I", "R":
			expected = 5
		default:
			return nil, ErrTransfer
		}
		if kind != expected {
			return nil, ErrTransfer
		}
		out[name] = b[at : at+int(size)]
		at += int(size)
	}
	return nil, ErrTransfer
}
