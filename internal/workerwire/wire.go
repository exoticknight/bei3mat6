// Package workerwire is the fixed bounded anonymous-pipe protocol. It contains
// no business codec, filesystem pointers or process-launch commands.
package workerwire

import (
	"encoding/binary"
	"errors"
	"io"
)

const MaxPayload = 4 << 20

var ErrProtocol = errors.New("invalid worker protocol")

type ID [16]byte
type Message struct {
	Op, Status uint16
	Response   bool
	Request    uint64
	Session    ID
	Payload    []byte
}

func Read(r io.Reader) (Message, error) {
	var m Message
	var h [48]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return m, err
	}
	if string(h[:8]) != "B3IPC001" || binary.LittleEndian.Uint16(h[8:]) != 1 || h[12] > 1 || h[13] != 0 || binary.LittleEndian.Uint16(h[14:]) != 0 || binary.LittleEndian.Uint16(h[30:]) != 0 {
		return m, ErrProtocol
	}
	n := binary.LittleEndian.Uint32(h[24:])
	if n > MaxPayload {
		return m, ErrProtocol
	}
	m.Op = binary.LittleEndian.Uint16(h[10:])
	m.Response = h[12] == 1
	m.Request = binary.LittleEndian.Uint64(h[16:])
	m.Status = binary.LittleEndian.Uint16(h[28:])
	copy(m.Session[:], h[32:])
	if m.Request == 0 || (!m.Response && m.Status != 0) {
		return m, ErrProtocol
	}
	m.Payload = make([]byte, n)
	if _, err := io.ReadFull(r, m.Payload); err != nil {
		clear(m.Payload)
		return Message{}, err
	}
	return m, nil
}
func Write(w io.Writer, m Message) error {
	if len(m.Payload) > MaxPayload || m.Request == 0 {
		return ErrProtocol
	}
	var h [48]byte
	copy(h[:], "B3IPC001")
	binary.LittleEndian.PutUint16(h[8:], 1)
	binary.LittleEndian.PutUint16(h[10:], m.Op)
	if m.Response {
		h[12] = 1
	}
	binary.LittleEndian.PutUint64(h[16:], m.Request)
	binary.LittleEndian.PutUint32(h[24:], uint32(len(m.Payload)))
	binary.LittleEndian.PutUint16(h[28:], m.Status)
	copy(h[32:], m.Session[:])
	if err := writeAll(w, h[:]); err != nil {
		return err
	}
	return writeAll(w, m.Payload)
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

type Encoder struct{ Data []byte }

func (e *Encoder) U16(v uint16)   { e.Data = binary.LittleEndian.AppendUint16(e.Data, v) }
func (e *Encoder) U32(v uint32)   { e.Data = binary.LittleEndian.AppendUint32(e.Data, v) }
func (e *Encoder) U64(v uint64)   { e.Data = binary.LittleEndian.AppendUint64(e.Data, v) }
func (e *Encoder) ID(v [16]byte)  { e.Data = append(e.Data, v[:]...) }
func (e *Encoder) Bytes(v []byte) { e.U32(uint32(len(v))); e.Data = append(e.Data, v...) }

type Decoder struct {
	Data []byte
	Err  error
}

func (d *Decoder) Take(n int) []byte {
	if d.Err != nil {
		return nil
	}
	if n < 0 || n > len(d.Data) {
		d.Err = ErrProtocol
		return nil
	}
	b := d.Data[:n]
	d.Data = d.Data[n:]
	return b
}
func (d *Decoder) U16() uint16 {
	b := d.Take(2)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}
func (d *Decoder) U32() uint32 {
	b := d.Take(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}
func (d *Decoder) U64() uint64 {
	b := d.Take(8)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}
func (d *Decoder) ID() (id [16]byte) { copy(id[:], d.Take(16)); return }
func (d *Decoder) Bytes(max uint32) []byte {
	n := d.U32()
	if n > max {
		d.Err = ErrProtocol
		return nil
	}
	return d.Take(int(n))
}
func (d *Decoder) Done() error {
	if d.Err != nil || len(d.Data) != 0 {
		return ErrProtocol
	}
	return nil
}
