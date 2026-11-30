package vaultworker

import (
	"context"
	"encoding/binary"

	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

type EntryChange struct {
	ID                          f.ID
	Kind                        f.Kind // zero preserves the EntryRecord caller contract
	Payload                     []byte
	Delete                      bool
	KeepSecrets                 uint16
	Merge                       bool
	SecretSource                f.ID
	SourceUpdated               int64
	SourceVersion               f.ID
	CustomSource, CustomVersion f.ID
	CustomKind                  f.Kind
}

// SaveEntries serializes a streaming transaction. IPC size is per-record,
// rather than a whole-vault snapshot limit. Invalid input aborts the batch;
// transport loss during commit is OutcomeUnknown and closes the session.
func (c *Client) SaveEntries(ctx context.Context, changes []EntryChange, revision uint64, operation f.ID) (State, error) {
	return c.SaveEntriesWithAttachments(ctx, changes, nil, revision, operation)
}

func (c *Client) SaveEntriesWithAttachments(ctx context.Context, changes []EntryChange, blobs []w.TransferBlob, revision uint64, operation f.ID) (State, error) {
	return c.saveEntriesWithAttachments(ctx, changes, blobs, revision, operation, false)
}

// SaveImportedEntries accepts only new fully specified entries and publishes
// all projected groups and attachments in the same transaction.
func (c *Client) SaveImportedEntries(ctx context.Context, changes []EntryChange, blobs []w.TransferBlob, revision uint64, operation f.ID) (State, error) {
	return c.saveEntriesWithAttachments(ctx, changes, blobs, revision, operation, true)
}

func (c *Client) saveEntriesWithAttachments(ctx context.Context, changes []EntryChange, blobs []w.TransferBlob, revision uint64, operation f.ID, importing bool) (State, error) {
	if len(changes) == 0 || len(changes) > 65536 {
		return State{}, ErrInvalid
	}
	for _, change := range changes {
		if importing && ((change.Kind != 0 && change.Kind != f.EntryRecord) || change.ID == (f.ID{}) ||
			change.Delete || change.Merge || change.KeepSecrets != 0 || change.CustomSource != (f.ID{})) {
			return State{}, ErrInvalid
		}
		limit := f.MaxPayload - 16
		if change.Merge || change.KeepSecrets != 0 || change.CustomSource != (f.ID{}) {
			limit = f.MaxEntryView
		}
		if change.CustomSource != (f.ID{}) {
			if change.Delete || change.CustomVersion == (f.ID{}) || (change.CustomKind != f.DraftRecord && change.CustomKind != f.EntryRecord) || (change.Kind != f.DraftRecord && change.CustomKind != f.DraftRecord) {
				return State{}, ErrInvalid
			}
		} else if change.CustomKind != 0 || change.CustomVersion != (f.ID{}) {
			return State{}, ErrInvalid
		}

		if len(change.Payload) > limit || (change.Delete && len(change.Payload) != 0) || (change.SecretSource != (f.ID{}) && (change.Delete || change.KeepSecrets == 0 || change.SourceUpdated < 0)) || (change.SecretSource == (f.ID{}) && (change.SourceUpdated != 0 || change.SourceVersion != (f.ID{}))) {
			return State{}, ErrInvalid
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := w.Encoder{}
	e.U64(revision)
	e.ID(operation)
	if _, err := c.callLocked(ctx, opEntriesBegin, e.Data, false); err != nil {
		return State{}, err
	}
	committed := false
	defer func() {
		if !committed && !c.ended() {
			// Cancellation between RPCs must not strand a live transaction.
			if ctx.Err() != nil {
				c.Close()
			} else {
				c.callLocked(ctx, opEntriesAbort, nil, false)
			}
		}
	}()
	remaining := w.MaxTransfer
	for _, blob := range blobs {
		if len(blob.Data) > remaining-20 || blob.ID == (w.ID{}) {
			return State{}, ErrInvalid
		}
		remaining -= len(blob.Data) + 20
		e = w.Encoder{}
		e.ID(blob.ID)
		e.U64(uint64(len(blob.Data)))
		if _, err := c.callLocked(ctx, opEntriesBlobBegin, e.Data, false); err != nil {
			return State{}, err
		}
		for offset := 0; offset < len(blob.Data); {
			end := min(len(blob.Data), offset+f.MaxPayload)
			if _, err := c.callLocked(ctx, opBlobChunk, blob.Data[offset:end], false); err != nil {
				return State{}, err
			}
			offset = end
		}
		if _, err := c.callLocked(ctx, opBlobFinish, nil, false); err != nil {
			return State{}, err
		}
	}
	if importing {
		if err := c.putImportedLocked(ctx, changes); err != nil {
			return State{}, err
		}
	} else if err := c.putChangesLocked(ctx, changes); err != nil {
		return State{}, err
	}
	b, err := c.callLocked(ctx, opEntriesCommit, nil, true)
	if err != nil {
		return State{}, err
	}
	defer clear(b)
	state, err := decodeState(b)
	if err != nil {
		return State{}, c.transport(err, true)
	}
	committed = true
	return state, nil
}

func (c *Client) putImportedLocked(ctx context.Context, changes []EntryChange) error {
	for len(changes) > 0 {
		e := w.Encoder{}
		e.U16(0)
		count := 0
		for count < len(changes) && count < w.MaxSummaryBatchRecords {
			row := changes[count]
			if len(e.Data)+len(row.ID)+4+len(row.Payload) > w.MaxPayload {
				break
			}
			e.ID(w.ID(row.ID))
			e.Bytes(row.Payload)
			count++
		}
		if count == 0 {
			return ErrInvalid
		}
		binary.LittleEndian.PutUint16(e.Data[:2], uint16(count))
		_, err := c.callLocked(ctx, opEntriesImportBatch, e.Data, false)
		clear(e.Data)
		if err != nil {
			return err
		}
		changes = changes[count:]
	}
	return nil
}

func (c *Client) putChangesLocked(ctx context.Context, changes []EntryChange) error {
	for _, change := range changes {
		e := w.Encoder{}
		e.ID(change.ID)
		op := opEntriesPut
		if change.Delete {
			op = opEntriesDelete
		} else {
			kind := change.Kind
			if kind == 0 {
				kind = f.EntryRecord
			}
			e.U16(uint16(kind))
			if kind == f.DraftRecord && change.CustomSource != (f.ID{}) {
				op = opEntriesFreezeDraft
				e.ID(w.ID(change.CustomSource))
				e.ID(w.ID(change.CustomVersion))
				e.U16(uint16(change.CustomKind))
			} else if change.Merge || change.KeepSecrets != 0 || change.CustomSource != (f.ID{}) {
				op = opEntriesPatch
				e.U16(change.KeepSecrets)
				e.ID(w.ID(change.SecretSource))
				e.U64(uint64(change.SourceUpdated))
				e.ID(w.ID(change.SourceVersion))
				e.ID(w.ID(change.CustomSource))
				e.ID(w.ID(change.CustomVersion))
			}
			e.Bytes(change.Payload)
		}
		_, err := c.callLocked(ctx, op, e.Data, false)
		clear(e.Data)
		if err != nil {
			return err
		}
	}
	return nil
}
