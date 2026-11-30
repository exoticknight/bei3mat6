package vaultworker

import (
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
	"context"
)

func (c *Client) Recover(ctx context.Context, code string, newPassword []byte, kdf uint16, operation f.ID) (State, error) {
	return c.RecoverWithRepair(ctx, code, newPassword, kdf, operation, false)
}
func (c *Client) RecoverWithRepair(ctx context.Context, code string, newPassword []byte, kdf uint16, operation f.ID, allowRepair bool) (State, error) {
	if len(code) > 128 || len(newPassword) > 4096 {
		return State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes([]byte(code))
	e.Bytes(newPassword)
	e.U16(kdf)
	e.ID(operation)
	if allowRepair {
		e.U16(1)
	} else {
		e.U16(0)
	}
	return c.stateCall(ctx, opRecover, e, true)
}
func (c *Client) SetRecovery(ctx context.Context, password []byte, enable bool, kdf uint16, operation f.ID) (string, State, error) {
	if len(password) > 4096 {
		return "", State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes(password)
	if enable {
		e.U16(1)
	} else {
		e.U16(0)
	}
	e.U16(kdf)
	e.ID(operation)
	defer clear(e.Data)
	b, err := c.call(ctx, opRecovery, e.Data, true)
	if err != nil {
		return "", State{}, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	code := string(d.Bytes(128))
	state, err := decodeState(d.Bytes(256))
	if d.Done() != nil || err != nil {
		return "", State{}, c.transport(w.ErrProtocol, true)
	}
	return code, state, nil
}
func (c *Client) ExportVault(ctx context.Context, path string, current, newPassword []byte, kdf uint16, independent bool) error {
	if len(path) > 32768 || len(current) > 4096 || len(newPassword) > 4096 {
		return ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes([]byte(path))
	e.Bytes(current)
	e.Bytes(newPassword)
	e.U16(kdf)
	if independent {
		e.U16(1)
	} else {
		e.U16(0)
	}
	defer clear(e.Data)
	_, err := c.call(ctx, opBackup, e.Data, true)
	return err
}

func (c *Client) Reauthenticate(ctx context.Context, password []byte) error {
	if len(password) > 4096 {
		return ErrInvalid
	}
	e := w.Encoder{}
	e.Bytes(password)
	defer clear(e.Data)
	_, err := c.call(ctx, opReauthenticate, e.Data, false)
	return err
}
