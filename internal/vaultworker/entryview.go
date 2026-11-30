package vaultworker

import (
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"time"
)

func (v *server) readRecord(id f.ID) ([]byte, error) {
	item, err := v.store.Object(id)
	if err != nil {
		return nil, err
	}
	if item.Kind == f.EntryRecord {
		v.entryReads++
	}
	return v.store.ReadRecord(id)
}
func (c *Client) EntryReadCount(ctx context.Context) (uint64, error) {
	b, err := c.call(ctx, opReadStats, nil, false)
	if err != nil {
		return 0, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	n := d.U64()
	_ = d.U64()
	return n, d.Done()
}

// SummaryPageRequests counts page scans separately from a single-row lookup.
func (c *Client) SummaryPageRequests() uint64 { return c.summaryPages.Load() }

func (c *Client) Summaries(ctx context.Context, revision uint64, after f.ID, limit uint16) ([]w.EntrySummary, error) {
	e := w.Encoder{}
	e.U64(revision)
	e.ID(after)
	e.U16(limit)
	c.summaryPages.Add(1)
	b, err := c.call(ctx, opSummaries, e.Data, false)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	n := d.U16()
	if n > limit {
		return nil, w.ErrProtocol
	}
	out := make([]w.EntrySummary, 0, n)
	for i := uint16(0); i < n; i++ {
		out = append(out, w.DecodeSummary(&d))
	}
	return out, d.Done()
}
func (c *Client) ProjectEntry(ctx context.Context, id f.ID, revision uint64, mode, field uint16, when uint64) ([]byte, error) {
	e := w.Encoder{}
	e.ID(id)
	e.U64(revision)
	e.U16(mode)
	e.U16(field)
	e.U64(when)
	e.Bytes(nil)
	return c.call(ctx, opEntryProject, e.Data, false)
}
func (c *Client) PreviewTOTP(ctx context.Context, id f.ID, revision uint64, digits, period uint32, algorithm string, when uint64) ([]byte, error) {
	options := w.Encoder{}
	options.U32(digits)
	options.U32(period)
	options.Bytes([]byte(algorithm))
	e := w.Encoder{}
	e.ID(id)
	e.U64(revision)
	e.U16(w.ProjectTOTP)
	e.U16(0)
	e.U64(when)
	e.Bytes(options.Data)
	return c.call(ctx, opEntryProject, e.Data, false)
}

func (v *server) putEntry(batch *s.EntryBatch, id f.ID, payload []byte) error {
	raw, err := v.parser.Project(context.Background(), id, w.ProjectSummary, 0, payload, nil, 0)
	if err != nil {
		return err
	}
	defer clear(raw)
	d := w.Decoder{Data: raw}
	out, _ := w.DecodeStoredSummary(&d)
	if out.ID != w.ID(id) || out.Damaged || d.Done() != nil {
		return w.ErrProtocol
	}
	return batch.PutEntry(id, raw, payload)
}

// Import inserts new objects only. Never accept caller-supplied summaries or
// bypass compatibility checks on an existing object.
func (v *server) putImportBatch(encoded []byte, d *w.Decoder) error {
	count := d.U16()
	if count == 0 || count > w.MaxSummaryBatchRecords {
		return w.ErrProtocol
	}
	type row struct {
		id   f.ID
		body []byte
	}
	rows := make([]row, 0, count)
	for i := uint16(0); i < count; i++ {
		id, body := f.ID(d.ID()), d.Bytes(f.MaxPayload-16)
		if d.Err != nil || id == (f.ID{}) {
			return w.ErrProtocol
		}
		if _, err := v.store.Object(id); err == nil {
			return s.ErrConflict
		} else if !errors.Is(err, s.ErrNotFound) {
			return err
		}
		rows = append(rows, row{id, body})
	}
	if err := d.Done(); err != nil {
		return err
	}
	result, err := v.parser.ProjectSummaryBatch(context.Background(), encoded)
	if err != nil {
		return err
	}
	defer clear(result)
	summaries := w.Decoder{Data: result}
	if summaries.U16() != count {
		return w.ErrProtocol
	}
	for _, row := range rows {
		raw := summaries.Bytes(f.MaxSummaryPayload)
		check := w.Decoder{Data: raw}
		sm, _ := w.DecodeStoredSummary(&check)
		if summaries.Err != nil || check.Done() != nil || sm.ID != w.ID(row.id) {
			return w.ErrProtocol
		}
		if err := v.batch.PutEntry(row.id, raw, row.body); err != nil {
			return err
		}
		v.batchChanged[row.id] = true
	}
	return summaries.Done()
}

func (v *server) mutateEntry(id f.ID, payload []byte, revision uint64, operation f.ID) error {
	b, err := v.store.BeginEntries(revision, operation)
	if err != nil {
		return err
	}
	defer b.Abort()
	changed := map[f.ID]bool{id: true}
	if payload == nil {
		err = b.Delete(id)
		if err == nil {
			err = v.removeIncomingLinks(b, map[f.ID]bool{id: true}, changed)
		}
	} else {
		err = v.putEntry(b, id, payload)
	}
	if err != nil {
		return err
	}
	if err = b.Commit(); err != nil {
		return err
	}
	v.rememberDelta(changed)
	return nil
}

func (v *server) checkRestoredReferences(id f.ID, body []byte) error {
	raw, err := v.parser.Project(context.Background(), id, w.ProjectEntryReferences, 0, body, nil, 0)
	if err != nil {
		return err
	}
	defer clear(raw)
	d := w.Decoder{Data: raw}
	for _, kind := range []f.Kind{f.EntryRecord, f.BlobMeta} {
		n := d.U16()
		if n > 1024 {
			return w.ErrProtocol
		}
		for i := uint16(0); i < n; i++ {
			ref := f.ID(d.ID())
			if d.Err != nil {
				return d.Err
			}
			obj, err := v.store.Object(ref)
			if err != nil {
				return err
			}
			if obj.Kind != kind {
				return s.ErrNotFound
			}
		}
	}
	return d.Done()
}

func (v *server) removeIncomingLinks(b *s.EntryBatch, deleted, changed map[f.ID]bool) error {
	if len(deleted) == 0 {
		return nil
	}
	if err := b.VisitStagedEntrySummaries(func(id f.ID, raw []byte) error {
		d := w.Decoder{Data: raw}
		sm, links := w.DecodeStoredSummary(&d)
		if d.Done() != nil || sm.ID != w.ID(id) {
			return w.ErrProtocol
		}
		for _, link := range links {
			if deleted[f.ID(link)] {
				return s.ErrConflict
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var after f.ID
	for {
		n := 0
		err := v.store.VisitEntrySummariesAfter(after, 256, func(id f.ID, raw []byte) error {
			after = id
			n++
			if changed[id] {
				return nil
			}
			if raw == nil {
				return s.ErrSummaryDamaged
			}
			d := w.Decoder{Data: raw}
			sm, links := w.DecodeStoredSummary(&d)
			if d.Done() != nil || sm.ID != w.ID(id) {
				return w.ErrProtocol
			}
			e := w.Encoder{}
			e.U32(0)
			var count uint32
			for _, link := range links {
				if deleted[f.ID(link)] {
					e.ID(link)
					count++
				}
			}
			if count == 0 {
				return nil
			}
			binary.LittleEndian.PutUint32(e.Data, count)
			payload, err := v.readRecord(id)
			if err != nil {
				return err
			}
			updated, err := v.parser.Project(context.Background(), id, w.ProjectRemoveLinks, 0, payload, e.Data, uint64(time.Now().UnixMilli()))
			clear(payload)
			defer clear(updated)
			if err != nil {
				return err
			}
			if len(updated) == 0 {
				return ErrInvalid
			}
			if err = v.putEntry(b, id, updated); err != nil {
				return err
			}
			changed[id] = true
			return nil
		})
		if err != nil {
			return err
		}
		if n < 256 {
			return nil
		}
	}
}

func (v *server) rememberDelta(changed map[f.ID]bool) {
	v.deltaRevision = v.store.Revision()
	v.deltaIDs = v.deltaIDs[:0]
	for id := range changed {
		v.deltaIDs = append(v.deltaIDs, id)
	}
	slices.SortFunc(v.deltaIDs, func(a, b f.ID) int { return slices.Compare(a[:], b[:]) })
}

func (v *server) entryDeltas(revision uint64, offset uint32) ([]byte, error) {
	if revision != v.store.Revision() || revision != v.deltaRevision || uint64(offset) > uint64(len(v.deltaIDs)) {
		return nil, s.ErrConflict
	}
	out := w.Encoder{}
	out.U32(uint32(len(v.deltaIDs)))
	out.U16(0)
	var n uint16
	for _, id := range v.deltaIDs[offset:] {
		if n == 256 {
			break
		}
		raw, err := v.store.ReadEntrySummary(id)
		if errors.Is(err, s.ErrNotFound) {
			if len(out.Data)+18 > w.MaxPayload {
				break
			}
			out.U16(1)
			out.ID(w.ID(id))
			n++
			continue
		}
		if err != nil {
			clear(out.Data)
			return nil, err
		}
		if len(out.Data)+2+len(raw) > w.MaxPayload {
			clear(raw)
			break
		}
		d := w.Decoder{Data: raw}
		sm, _ := w.DecodeStoredSummary(&d)
		clear(raw)
		if d.Done() != nil || sm.ID != w.ID(id) {
			clear(out.Data)
			return nil, w.ErrProtocol
		}
		out.U16(0)
		sm.Encode(&out)
		n++
	}
	binary.LittleEndian.PutUint16(out.Data[4:6], n)
	return out.Data, nil
}

type EntryDelta struct {
	Summary w.EntrySummary
	Deleted bool
}

func (c *Client) EntryDeltas(ctx context.Context, revision uint64) ([]EntryDelta, error) {
	var out []EntryDelta
	var expected uint32
	for {
		e := w.Encoder{}
		e.U64(revision)
		e.U32(uint32(len(out)))
		b, err := c.call(ctx, opEntryDeltas, e.Data, false)
		if err != nil {
			return nil, err
		}
		d := w.Decoder{Data: b}
		total, n := d.U32(), d.U16()
		if len(out) == 0 {
			expected = total
		}
		if total != expected || int(n)+len(out) > int(total) || n > 256 || (n == 0 && uint32(len(out)) != total) {
			clear(b)
			return nil, w.ErrProtocol
		}
		for i := uint16(0); i < n; i++ {
			flag := d.U16()
			if flag == 1 {
				id := d.ID()
				if id == (w.ID{}) {
					d.Err = w.ErrProtocol
				}
				out = append(out, EntryDelta{Summary: w.EntrySummary{ID: id}, Deleted: true})
			} else if flag == 0 {
				out = append(out, EntryDelta{Summary: w.DecodeSummary(&d)})
			} else {
				d.Err = w.ErrProtocol
				break
			}
		}
		err = d.Done()
		clear(b)
		if err != nil {
			return nil, err
		}
		if uint32(len(out)) == total {
			return out, nil
		}
	}
}

func (c *Client) RepairSummary(ctx context.Context, id f.ID, revision uint64, op f.ID) (State, error) {
	e := w.Encoder{}
	e.ID(w.ID(id))
	e.U64(revision)
	e.ID(w.ID(op))
	return c.stateCall(ctx, opRepairSummary, e, true)
}

func (c *Client) ParserStartCount(ctx context.Context) (uint64, error) {
	b, err := c.call(ctx, opReadStats, nil, false)
	if err != nil {
		return 0, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	_ = d.U64()
	n := d.U64()
	return n, d.Done()
}

func (c *Client) SummaryByID(ctx context.Context, revision uint64, id f.ID) (w.EntrySummary, error) {
	e := w.Encoder{}
	e.U64(revision)
	e.ID(w.ID(id))
	b, err := c.call(ctx, opSummaryByID, e.Data, false)
	if err != nil {
		return w.EntrySummary{}, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	m := w.DecodeSummary(&d)
	if m.ID != w.ID(id) {
		return w.EntrySummary{}, w.ErrProtocol
	}
	return m, d.Done()
}

// ReadCustomSecret is an explicit one-field request; field names never select secrets.
func (c *Client) ReadCustomSecret(ctx context.Context, entry, field f.ID, rev, sourceCheck uint64) ([]byte, error) {
	e := w.Encoder{}
	e.ID(entry)
	e.U64(rev)
	e.U16(w.ProjectCustomSecret)
	e.U16(0)
	e.U64(sourceCheck)
	e.Bytes(field[:])
	return c.call(ctx, opEntryProject, e.Data, false)
}

func (c *Client) ReadHistorySecret(ctx context.Context, entry f.ID, rev uint64, index int, field uint16) ([]byte, error) {
	if index < 0 {
		return nil, ErrInvalid
	}
	e := w.Encoder{}
	e.ID(entry)
	e.U64(rev)
	e.U16(w.ProjectHistorySecret)
	e.U16(field)
	e.U64(uint64(index))
	e.Bytes(nil)
	return c.call(ctx, opEntryProject, e.Data, false)
}

func (c *Client) RestoreHistory(ctx context.Context, entry f.ID, rev uint64, index int, when uint64, op f.ID) (State, error) {
	if index < 0 || index > 65535 {
		return State{}, ErrInvalid
	}
	e := w.Encoder{}
	e.ID(entry)
	e.U64(rev)
	e.U16(uint16(index))
	e.U64(when)
	e.ID(w.ID(op))
	return c.stateCall(ctx, opRestoreHistory, e, true)
}

func (c *Client) ObjectVersion(ctx context.Context, id f.ID, rev uint64, kind f.Kind) (f.ID, error) {
	e := w.Encoder{}
	e.ID(id)
	e.U64(rev)
	e.U16(uint16(kind))
	b, err := c.call(ctx, opObjectVersion, e.Data, false)
	if err != nil {
		return f.ID{}, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	stamp := f.ID(d.ID())
	if stamp == (f.ID{}) {
		return f.ID{}, w.ErrProtocol
	}
	return stamp, d.Done()
}

type draftSourceKey struct{ id, version f.ID }

func (v *server) readDraftSource(id, version f.ID) ([]byte, error) {
	if ref, ok := v.draftSources[draftSourceKey{id, version}]; ok {
		return v.store.ReadDraftSnapshot(ref)
	}
	ref, err := v.store.DraftSnapshot(id)
	if err != nil {
		return nil, err
	}
	if ref.Version != version {
		return nil, s.ErrConflict
	}
	return v.store.ReadDraftSnapshot(ref)
}

func (v *server) materializeCustom(mode uint16, target f.ID, payload []byte, source, version f.ID, kind f.Kind) ([]byte, error) {
	if version == (f.ID{}) {
		return nil, s.ErrConflict
	}
	var raw []byte
	var err error
	if kind == f.DraftRecord {
		raw, err = v.readDraftSource(source, version)
	} else {
		obj, readErr := v.store.Object(source)
		if readErr != nil {
			return nil, readErr
		}
		if obj.Kind != kind || obj.Version != version {
			return nil, s.ErrConflict
		}
		raw, err = v.readRecord(source)
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	e := w.Encoder{Data: make([]byte, 0, 20+len(raw))}
	e.ID(w.ID(source))
	e.Bytes(raw)
	defer clear(e.Data)
	return v.parser.Project(context.Background(), target, mode, uint16(kind), payload, e.Data, 0)
}

func (c *Client) DraftProjection(ctx context.Context, id f.ID, revision uint64, version f.ID, mode uint16, field []byte) ([]byte, error) {
	e := w.Encoder{}
	e.ID(w.ID(id))
	e.U64(revision)
	e.ID(w.ID(version))
	e.U16(mode)
	e.Bytes(field)
	return c.call(ctx, opDraftProjection, e.Data, false)
}

func (v *server) putDraftToBatch(id f.ID, payload []byte) error {
	if len(payload) > (64<<20)-v.batchDraftBytes {
		return ErrInvalid
	}
	if err := v.batch.PutRecord(id, f.DraftRecord, payload); err != nil {
		return err
	}
	v.batchDraftBytes += len(payload)
	return nil
}
