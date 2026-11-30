//go:build !cgo || (!windows && !linux && !darwin)

package securemem

import "errors"

var ErrUnavailable = errors.New("required secure memory protection unavailable")
var ErrClosed = errors.New("secret memory closed")

type Secret struct{}

func New([]byte) (*Secret, error)                  { return nil, ErrUnavailable }
func (*Secret) WithBytes(func([]byte) error) error { return ErrUnavailable }
func (*Secret) Close()                             {}
