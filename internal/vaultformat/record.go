package vaultformat

import "encoding/binary"

const RecordCodecJSON uint16 = 2 // 1 is reserved for CBOR; not enabled.

// WrapRecord adds the fixed authenticated schema envelope. The vault worker
// delegates syntax/schema validation to its no-key parser before storing bytes.
func WrapRecord(payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > MaxPayload-16 {
		return nil, ErrFormat
	}
	b := make([]byte, 16+len(payload))
	binary.LittleEndian.PutUint16(b, RecordCodecJSON)
	binary.LittleEndian.PutUint16(b[2:], 1)
	binary.LittleEndian.PutUint32(b[8:], uint32(len(payload)))
	copy(b[16:], payload)
	return b, nil
}
func UnwrapRecord(b []byte) ([]byte, error) {
	if len(b) <= 16 || len(b) > MaxPayload || binary.LittleEndian.Uint16(b) != RecordCodecJSON || binary.LittleEndian.Uint16(b[2:]) != 1 || binary.LittleEndian.Uint32(b[4:]) != 0 || binary.LittleEndian.Uint32(b[12:]) != 0 || uint64(binary.LittleEndian.Uint32(b[8:])) != uint64(len(b)-16) {
		return nil, ErrFormat
	}
	return b[16:], nil
}
