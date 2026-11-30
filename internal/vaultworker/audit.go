package vaultworker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
)

const maxAuditFindings = 65536

var errAuditTOTPBudget = errors.New("audit exceeds the linked TOTP scan budget")

type auditRunner struct {
	revision  uint64
	started   time.Time
	key       [32]byte
	totpIDs   []w.ID
	ids       []f.ID
	cursor    int
	flagsByID map[f.ID]uint16
	pwBuckets map[[32]byte][]f.ID
}

func (a *auditRunner) close() {
	if a == nil {
		return
	}
	clear(a.key[:])
	clear(a.flagsByID)
	clear(a.pwBuckets)
	a.flagsByID = nil
	a.pwBuckets = nil
	a.totpIDs = nil
	a.ids = nil
}

func (v *server) closeAudit() {
	if v.audit != nil {
		v.audit.close()
		v.audit = nil
	}
}

func (v *server) handleAuditBegin(rev, run uint64) ([]byte, error) {
	if rev != v.store.Revision() || run <= v.auditRun {
		return nil, s.ErrConflict
	}
	v.closeAudit()
	v.auditRun = run
	var candidateIDs []f.ID
	var totpIDs []w.ID
	var after f.ID
	for {
		n := 0
		err := v.store.VisitEntrySummariesAfter(after, 256, func(id f.ID, raw []byte) error {
			after = id
			n++
			if raw == nil {
				return s.ErrSummaryDamaged
			}
			d := w.Decoder{Data: raw}
			sm, _ := w.DecodeStoredSummary(&d)
			if d.Done() != nil || sm.ID != w.ID(id) {
				return w.ErrProtocol
			}
			if sm.Trashed || sm.Archived {
				return nil
			}
			switch sm.Kind {
			case "login", "card":
				candidateIDs = append(candidateIDs, id)
			case "totp":
				if len(totpIDs) == 65536 {
					return errAuditTOTPBudget
				}
				totpIDs = append(totpIDs, w.ID(id))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if n < 256 {
			break
		}
	}
	runner := &auditRunner{
		revision:  rev,
		started:   time.Now(),
		totpIDs:   totpIDs,
		ids:       candidateIDs,
		flagsByID: map[f.ID]uint16{},
		pwBuckets: map[[32]byte][]f.ID{},
	}
	if _, err := rand.Read(runner.key[:]); err != nil {
		return nil, err
	}
	v.audit = runner
	e := w.Encoder{}
	e.U32(uint32(len(candidateIDs)))
	return e.Data, nil
}

func (v *server) handleAuditStep(rev, run uint64, batchSize uint16) ([]byte, error) {
	if v.audit == nil || run != v.auditRun {
		return nil, s.ErrConflict
	}
	if rev != v.store.Revision() || rev != v.audit.revision {
		v.closeAudit()
		return nil, s.ErrConflict
	}
	if batchSize == 0 || batchSize > 64 {
		batchSize = 32
	}
	end := min(len(v.audit.ids), v.audit.cursor+int(batchSize))

	// Build extra options: [32-byte ephemeral HMAC key][u64 scan time][u32 totpCount][totpIDs...]
	extra := w.Encoder{}
	extra.Bytes(v.audit.key[:])
	extra.U64(uint64(v.audit.started.Unix()))
	extra.U32(uint32(len(v.audit.totpIDs)))
	for _, tid := range v.audit.totpIDs {
		extra.ID(tid)
	}
	defer clear(extra.Data)

	flushBatch := func(batchEnc *w.Encoder, count uint16) error {
		if count == 0 {
			return nil
		}
		batchEnc.Data[0] = byte(count)
		batchEnc.Data[1] = byte(count >> 8)
		resp, err := v.parser.Project(context.Background(), f.ID{}, w.ProjectAuditBatch, 0, batchEnc.Data, extra.Data, 0)
		clear(batchEnc.Data)
		batchEnc.Data = batchEnc.Data[:2]
		if err != nil {
			return err
		}
		defer clear(resp)
		rd := w.Decoder{Data: resp}
		n := rd.U16()
		if n > count {
			return w.ErrProtocol
		}
		for i := uint16(0); i < n; i++ {
			eid := f.ID(rd.ID())
			flags := rd.U16()
			hasPW := rd.U16()
			if flags != 0 {
				v.audit.flagsByID[eid] |= flags
			}
			if hasPW == 1 {
				dig := rd.Bytes(32)
				if len(dig) != 32 {
					return w.ErrProtocol
				}
				var key32 [32]byte
				copy(key32[:], dig)
				v.audit.pwBuckets[key32] = append(v.audit.pwBuckets[key32], eid)
			} else if hasPW != 0 {
				return w.ErrProtocol
			}
		}
		return rd.Done()
	}

	batchEnc := w.Encoder{Data: make([]byte, 2, w.MaxPayload)}
	defer func() { clear(batchEnc.Data) }()
	var count uint16
	maxBatchPayload := w.MaxPayload - len(extra.Data) - 64
	for _, id := range v.audit.ids[v.audit.cursor:end] {
		raw, err := v.readRecord(id)
		if err != nil {
			v.closeAudit()
			return nil, err
		}
		if count > 0 && len(batchEnc.Data)+20+len(raw) > maxBatchPayload {
			if err := flushBatch(&batchEnc, count); err != nil {
				clear(raw)
				v.closeAudit()
				return nil, err
			}
			count = 0
		}
		batchEnc.ID(w.ID(id))
		batchEnc.Bytes(raw)
		clear(raw)
		count++
	}
	if err := flushBatch(&batchEnc, count); err != nil {
		v.closeAudit()
		return nil, err
	}

	v.audit.cursor = end
	done := v.audit.cursor >= len(v.audit.ids)
	e := w.Encoder{}
	e.U32(uint32(v.audit.cursor))
	e.U32(uint32(len(v.audit.ids)))
	if done {
		e.U16(1)
		findings := v.audit.finalize()
		v.closeAudit()
		maxItems := min((w.MaxPayload-len(e.Data)-8)/22, maxAuditFindings)
		e.U32(uint32(max(0, len(findings)-maxItems)))
		if len(findings) > maxItems {
			findings = findings[:maxItems]
		}
		e.U32(uint32(len(findings)))
		for _, item := range findings {
			e.ID(item.ID)
			e.U16(item.Flags)
			e.U32(item.ReuseGroup)
		}
	} else {
		e.U16(0)
		e.U32(0)
		e.U32(0)
	}
	return e.Data, nil
}

func (a *auditRunner) finalize() []w.AuditFinding {
	reuseGroupByID := map[f.ID]uint32{}
	var groups [][]f.ID
	for _, ids := range a.pwBuckets {
		if len(ids) < 2 {
			continue
		}
		cp := append([]f.ID(nil), ids...)
		slices.SortFunc(cp, func(x, y f.ID) int { return slices.Compare(x[:], y[:]) })
		groups = append(groups, cp)
	}
	slices.SortFunc(groups, func(x, y []f.ID) int { return slices.Compare(x[0][:], y[0][:]) })
	for i, grp := range groups {
		groupNum := uint32(i + 1)
		for _, id := range grp {
			a.flagsByID[id] |= w.AuditFlagReusedPassword
			reuseGroupByID[id] = groupNum
		}
	}
	out := make([]w.AuditFinding, 0, len(a.flagsByID))
	for id, flags := range a.flagsByID {
		out = append(out, w.AuditFinding{ID: w.ID(id), Flags: flags, ReuseGroup: reuseGroupByID[id]})
	}
	slices.SortFunc(out, func(x, y w.AuditFinding) int {
		return strings.Compare(hex.EncodeToString(x.ID[:]), hex.EncodeToString(y.ID[:]))
	})
	return out
}

type AuditProgress struct {
	Processed uint32
	Total     uint32
	Done      bool
	Omitted   uint32
	Findings  []w.AuditFinding
}

func (c *Client) AuditBegin(ctx context.Context, revision, run uint64) (uint32, error) {
	e := w.Encoder{}
	e.U64(revision)
	e.U64(run)
	b, err := c.call(ctx, opAuditBegin, e.Data, false)
	if err != nil {
		return 0, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	total := d.U32()
	return total, d.Done()
}

func (c *Client) AuditStep(ctx context.Context, revision, run uint64, batchSize uint16) (AuditProgress, error) {
	e := w.Encoder{}
	e.U64(revision)
	e.U64(run)
	e.U16(batchSize)
	b, err := c.call(ctx, opAuditStep, e.Data, false)
	if err != nil {
		return AuditProgress{}, err
	}
	defer clear(b)
	d := w.Decoder{Data: b}
	p := AuditProgress{
		Processed: d.U32(),
		Total:     d.U32(),
	}
	doneFlag := d.U16()
	p.Omitted = d.U32()
	count := d.U32()
	if doneFlag > 1 || count > maxAuditFindings {
		return AuditProgress{}, w.ErrProtocol
	}
	p.Done = doneFlag == 1
	if count > 0 {
		p.Findings = make([]w.AuditFinding, 0, count)
		for i := uint32(0); i < count; i++ {
			p.Findings = append(p.Findings, w.AuditFinding{
				ID:         d.ID(),
				Flags:      d.U16(),
				ReuseGroup: d.U32(),
			})
		}
	}
	return p, d.Done()
}

func (c *Client) AuditCancel(ctx context.Context, run uint64) error {
	e := w.Encoder{}
	e.U64(run)
	b, err := c.call(ctx, opAuditCancel, e.Data, false)
	clear(b)
	return err
}
