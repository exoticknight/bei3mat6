package vaultworker

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/sandbox"
	"bei3mat6.mygo/internal/securemem"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
)

type server struct {
	in              io.Reader
	out             io.Writer
	parser          sandbox.Parser
	session         w.ID
	next            uint64
	store           *s.Store
	locked          *s.LockedFile
	batch           *s.EntryBatch
	hello           bool
	entryReads      uint64
	parserStarts    uint64
	batchChanged    map[f.ID]bool
	batchDeleted    map[f.ID]bool
	batchDraftBytes int
	deltaRevision   uint64
	deltaIDs        []f.ID
	draftSources    map[draftSourceKey]f.Ref
	audit           *auditRunner
	auditRun        uint64
}

func ServeBundled(in io.Reader, out io.Writer, executable string) error {
	return serve(in, out, sandbox.Parser{Executable: executable, Bundled: true})
}

func Serve(in io.Reader, out io.Writer, parserExecutable string) error {
	return serve(in, out, sandbox.Parser{Executable: parserExecutable})
}

func serve(in io.Reader, out io.Writer, parser sandbox.Parser) error {
	if err := processhost.HardenVault(); err != nil {
		return err
	}
	probe, err := securemem.New(make([]byte, 32))
	if err != nil {
		return err
	}
	probe.Close()
	v := &server{in: in, out: out, parser: parser}
	v.parser.OnStart = func() { v.parserStarts++ }
	defer func() {
		if v.audit != nil {
			v.audit.close()
			v.audit = nil
		}
		if v.store != nil {
			v.store.Close()
		}
		if v.locked != nil {
			v.locked.Close()
		}
	}()
	if _, err := rand.Read(v.session[:]); err != nil {
		return err
	}
	for {
		m, err := v.read()
		if err != nil {
			return err
		}
		payload, err := v.handle(m)
		clear(m.Payload)
		if err == errStreamHandled {
			continue
		}
		if err == ErrSession || errors.Is(err, w.ErrProtocol) {
			return err
		}
		response := w.Message{Op: m.Op, Response: true, Request: m.Request, Session: v.session, Status: status(err), Payload: payload}
		writeErr := w.Write(out, response)
		clear(payload)
		if writeErr != nil {
			return writeErr
		}
		if m.Op == opLock || errors.Is(err, s.ErrOutcomeUnknown) || errors.Is(err, securemem.ErrUnavailable) || errors.Is(err, securemem.ErrClosed) {
			return err
		}
	}
}
func (v *server) read() (w.Message, error) {
	m, err := w.Read(v.in)
	if err != nil {
		return m, err
	}
	if m.Response || v.next == math.MaxUint64 || m.Request != v.next+1 || (!v.hello && (m.Op != opHello || m.Session != (w.ID{}))) || (v.hello && m.Session != v.session) {
		clear(m.Payload)
		return w.Message{}, w.ErrProtocol
	}
	v.next++
	return m, nil
}
func (v *server) probe(path string, network bool) error {
	endpoint := ""
	var listener net.Listener
	if network {
		var err error
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return ErrSandbox
		}
		defer listener.Close()
		endpoint = listener.Addr().String()
	}
	p, err := v.parser.Probe(context.Background(), uint32(os.Getpid()), path, endpoint, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSandbox, err)
	}
	if !p.Sandboxed || !p.WitnessDenied || !p.ParentDenied || (path != "" && !p.FileDenied) || (network && !p.NetworkDenied) {
		return fmt.Errorf("%w: %+v", ErrSandbox, p)
	}
	return nil
}
func (v *server) prepareSandbox() error {
	err := v.probe("", true)
	if err != nil {
		// Ensure per-user AppContainer profile exists without modifying the
		// executable's own ACL (required for read-only program directories).
		if profileErr := processhost.EnsureParserProfile(); profileErr != nil {
			return fmt.Errorf("%w: ensure parser profile: %v (initial probe: %v)", ErrSandbox, profileErr, err)
		}
		return v.probe("", true)
	}
	return nil
}

func (v *server) verify() error {
	if err := v.store.Verify(); err != nil {
		return err
	}
	return v.validateRecords(v.store.VisitRecords)
}

// validateRecords sends authenticated (directory ID, kind, body) tuples to a
// bounded LPAC job; visit may also assemble a separately bounded output.
func (v *server) validateRecords(visit func(func(f.ID, f.Kind, []byte) error) error) error {
	e := w.Encoder{Data: make([]byte, 2, w.MaxPayload)}
	defer func() { clear(e.Data) }()
	var n uint16
	flush := func() error {
		if n == 0 {
			return nil
		}
		binary.LittleEndian.PutUint16(e.Data, n)
		err := v.parser.ValidateEncodedBatch(context.Background(), e.Data)
		clear(e.Data)
		e.Data = e.Data[:2]
		n = 0
		return err
	}
	err := visit(func(id f.ID, kind f.Kind, b []byte) error {
		if kind == f.EntryRecord {
			v.entryReads++
		}
		if n == w.MaxValidationRecords || len(e.Data)+22+len(b) > w.MaxPayload {
			if err := flush(); err != nil {
				return err
			}
		}
		e.ID(w.ID(id))
		e.U16(uint16(kind))
		e.Bytes(b)
		n++
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// ensureExistingCompatible prevents an older worker from overwriting or
// deleting an existing record whose schema version or structure is unsupported.
func (v *server) ensureExistingCompatible(id f.ID) error {
	item, err := v.store.Object(id)
	if errors.Is(err, s.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if item.Kind != f.EntryRecord && item.Kind != f.SettingsRecord && item.Kind != f.DraftRecord {
		return nil
	}
	existing, err := v.readRecord(id)
	if err != nil {
		return err
	}
	defer clear(existing)
	if err = v.parser.Validate(context.Background(), id, item.Kind, existing); err != nil {
		return s.ErrUnsupported
	}
	return nil
}
func decodePath(d *w.Decoder) string {
	b := d.Bytes(32768)
	if !utf8.Valid(b) || strings.IndexByte(string(b), 0) >= 0 || !filepath.IsAbs(string(b)) {
		d.Err = w.ErrProtocol
		return ""
	}
	return string(b)
}
func (v *server) handle(m w.Message) ([]byte, error) {
	d := w.Decoder{Data: m.Payload}
	e := w.Encoder{}
	if v.batch != nil && m.Op != opLock && m.Op != opEntriesPatch && m.Op != opEntriesFreezeDraft && m.Op != opEntriesBlobBegin && m.Op != opEntriesImportBatch && (m.Op < opEntriesPut || m.Op > opEntriesAbort) {
		return nil, ErrInvalid
	}
	if m.Op != opHello && m.Op != opCreate && m.Op != opOpen && m.Op != opUnlock && m.Op != opRecover && m.Op != opLock && v.store == nil {
		return nil, f.ErrClosed
	}
	switch m.Op {
	case opReadStats:
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		e.U64(v.entryReads)
		e.U64(v.parserStarts)
		return e.Data, nil
	case opExportTextBody:
		id, revision := f.ID(d.ID()), d.U64()
		mode := d.U16()
		current, password := d.Bytes(MaxTextExportPasswordBytes), d.Bytes(MaxTextExportPasswordBytes)
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return v.exportTextBody(id, revision, mode, current, password)
	case opExportThirdParty:
		path := decodePath(&d)
		format := string(d.Bytes(32))
		current, password := d.Bytes(4096), d.Bytes(4096)
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return nil, v.exportThirdParty(path, format, current, password)
	case opSummaries:
		revision, after, limit := d.U64(), f.ID(d.ID()), d.U16()
		if d.Done() != nil || limit == 0 || limit > 256 {
			return nil, w.ErrProtocol
		}
		if revision != v.store.Revision() {
			return nil, s.ErrConflict
		}
		e.U16(0)
		var n uint16
		pageFull := errors.New("summary reply full")
		err := v.store.VisitEntrySummariesAfter(after, int(limit), func(id f.ID, b []byte) error {
			if b == nil {
				if len(e.Data)+18 > w.MaxPayload {
					return pageFull
				}
				w.EntrySummary{ID: w.ID(id), Damaged: true}.Encode(&e)
				n++
				return nil
			}
			if len(e.Data)+len(b) > w.MaxPayload {
				return pageFull
			}
			sd := w.Decoder{Data: b}
			summary, _ := w.DecodeStoredSummary(&sd)
			if sd.Done() != nil || summary.ID != w.ID(id) || summary.Damaged {
				return w.ErrProtocol
			}
			n++
			summary.Encode(&e)
			return nil
		})
		if err != nil && !errors.Is(err, pageFull) {
			clear(e.Data)
			return nil, err
		}
		e.Data[0] = byte(n)
		e.Data[1] = byte(n >> 8)
		return e.Data, nil
	case opDraftProjection:
		id, rev, version := f.ID(d.ID()), d.U64(), f.ID(d.ID())
		mode := d.U16()
		options := d.Bytes(16)
		if d.Done() != nil || (mode != w.ProjectDraftView && mode != w.ProjectDraftSecret) || (mode == w.ProjectDraftSecret && version == (f.ID{})) {
			return nil, w.ErrProtocol
		}
		if rev != v.store.Revision() {
			return nil, s.ErrConflict
		}
		if mode == w.ProjectDraftSecret {
			raw, err := v.readDraftSource(id, version)
			if err != nil {
				return nil, err
			}
			defer clear(raw)
			return v.parser.Project(context.Background(), id, mode, 0, raw, options, 0)
		}
		if version != (f.ID{}) {
			return nil, w.ErrProtocol
		}
		ref, err := v.store.DraftSnapshot(id)
		if err != nil {
			return nil, err
		}
		raw, err := v.store.ReadDraftSnapshot(ref)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		body, err := v.parser.Project(context.Background(), id, mode, 0, raw, options, 0)
		if err != nil {
			return nil, err
		}
		defer clear(body)
		check := w.Decoder{Data: body}
		frozen := check.U16()
		_ = check.Bytes(f.MaxEntryView)
		if frozen > 1 || check.Done() != nil {
			return nil, w.ErrProtocol
		}
		if frozen == 1 {
			key := draftSourceKey{id, ref.Version}
			if v.draftSources == nil {
				v.draftSources = map[draftSourceKey]f.Ref{}
			}
			if _, ok := v.draftSources[key]; !ok && len(v.draftSources) >= 65536 {
				return nil, ErrInvalid
			}
			v.draftSources[key] = ref
		}
		e.ID(ref.Version)
		e.U32(uint32(len(raw)))
		e.Bytes(body)
		return e.Data, nil
	case opObjectVersion:
		id, rev, kind := f.ID(d.ID()), d.U64(), f.Kind(d.U16())
		if d.Done() != nil || (kind != f.EntryRecord && kind != f.DraftRecord) {
			return nil, w.ErrProtocol
		}
		if rev != v.store.Revision() {
			return nil, s.ErrConflict
		}
		obj, err := v.store.Object(id)
		if err != nil {
			return nil, err
		}
		if obj.Kind != kind {
			return nil, s.ErrNotFound
		}
		e.ID(w.ID(obj.Version))
		return e.Data, nil
	case opSummaryByID:
		revision, id := d.U64(), f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if revision != v.store.Revision() {
			return nil, s.ErrConflict
		}
		raw, err := v.store.ReadEntrySummary(id)
		if errors.Is(err, s.ErrSummaryDamaged) {
			w.EntrySummary{ID: w.ID(id), Damaged: true}.Encode(&e)
			return e.Data, nil
		}
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		sd := w.Decoder{Data: raw}
		sm, _ := w.DecodeStoredSummary(&sd)
		if sd.Done() != nil || sm.ID != w.ID(id) {
			return nil, w.ErrProtocol
		}
		sm.Encode(&e)
		return e.Data, nil
	case opEntryDeltas:
		revision, offset := d.U64(), d.U32()
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return v.entryDeltas(revision, offset)
	case opRepairSummary:
		id, revision, operation := f.ID(d.ID()), d.U64(), f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if revision != v.store.Revision() {
			return nil, s.ErrConflict
		}
		raw, err := v.store.ReadEntrySummary(id)
		clear(raw)
		if !errors.Is(err, s.ErrSummaryDamaged) {
			if err == nil {
				return nil, s.ErrConflict
			}
			return nil, err
		}
		body, err := v.readRecord(id)
		if err != nil {
			return nil, err
		}
		defer clear(body)
		if err = v.mutateEntry(id, body, revision, operation); err != nil {
			return nil, err
		}
		return encodeState(v.store), nil
	case opEntryProject:
		id := f.ID(d.ID())
		revision := d.U64()
		mode, field := d.U16(), d.U16()
		when := d.U64()
		options := d.Bytes(128)
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if revision != v.store.Revision() {
			return nil, s.ErrConflict
		}
		if mode != w.ProjectView && mode != w.ProjectSecret && mode != w.ProjectTOTP && mode != w.ProjectCustomSecret && mode != w.ProjectHistorySecret {
			return nil, ErrInvalid
		}
		item, err := v.store.Object(id)
		if err != nil {
			return nil, err
		}
		if item.Kind != f.EntryRecord {
			return nil, s.ErrNotFound
		}
		b, err := v.readRecord(id)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		if mode != w.ProjectTOTP && mode != w.ProjectCustomSecret && len(options) != 0 {
			return nil, ErrInvalid
		}
		return v.parser.Project(context.Background(), id, mode, field, b, options, when)
	case opRestoreHistory:
		id := f.ID(d.ID())
		revision := d.U64()
		index := d.U16()
		when := d.U64()
		operation := f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if revision != v.store.Revision() {
			return nil, s.ErrConflict
		}
		item, err := v.store.Object(id)
		if err != nil {
			return nil, err
		}
		if item.Kind != f.EntryRecord {
			return nil, s.ErrNotFound
		}
		b, err := v.readRecord(id)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		updated, err := v.parser.Project(context.Background(), id, w.ProjectRestoreHistory, index, b, nil, when)
		if err != nil {
			return nil, err
		}
		defer clear(updated)
		if err = v.checkRestoredReferences(id, updated); err != nil {
			return nil, err
		}
		if err = v.mutateEntry(id, updated, revision, operation); err != nil {
			return nil, err
		}
		return encodeState(v.store), nil
	case opReauthenticate:
		password := d.Bytes(4096)
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return nil, v.store.Reauthenticate(password)
	case opRecover:
		code := string(d.Bytes(128))
		password := d.Bytes(4096)
		kdf := d.U16()
		operation := f.ID(d.ID())
		allowRepair := d.U16()
		if d.Done() != nil || allowRepair > 1 {
			return nil, w.ErrProtocol
		}
		if v.locked == nil || v.store != nil {
			return nil, ErrInvalid
		}
		st, err := v.locked.UnlockRecovery(code)
		if err != nil {
			return nil, err
		}
		v.locked.Close()
		v.locked = nil
		v.store = st
		if err = v.verify(); err != nil {
			return nil, err
		}
		if st.Health().Degraded && allowRepair == 1 {
			if err = st.RepairHead(operation); err != nil {
				return nil, err
			}
		}
		if err = st.RecoverPassword(password, kdf, operation); err != nil {
			return nil, err
		}
		return encodeState(st), nil
	case opRecovery:
		password := d.Bytes(4096)
		enable := d.U16()
		kdf := d.U16()
		operation := f.ID(d.ID())
		if d.Done() != nil || enable > 1 {
			return nil, w.ErrProtocol
		}
		if err := v.verify(); err != nil {
			return nil, err
		}
		code, err := v.store.SetRecovery(password, enable == 1, kdf, operation)
		if err != nil {
			return nil, err
		}
		e.Bytes([]byte(code))
		e.Bytes(encodeState(v.store))
		return e.Data, nil
	case opBackup:
		path := decodePath(&d)
		old, newPassword := d.Bytes(4096), d.Bytes(4096)
		kdf := d.U16()
		independent := d.U16()
		if d.Done() != nil || independent > 1 {
			return nil, w.ErrProtocol
		}
		if err := v.verify(); err != nil {
			return nil, err
		}
		return nil, v.store.ExportNew(path, old, newPassword, kdf, independent == 1)
	case opEntriesBegin:
		revision, operation := d.U64(), f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		var err error
		v.batchChanged = map[f.ID]bool{}
		v.batchDeleted = map[f.ID]bool{}
		v.batchDraftBytes = 0
		v.batch, err = v.store.BeginEntries(revision, operation)
		return nil, err
	case opEntriesPut, opEntriesPatch, opEntriesFreezeDraft, opEntriesDelete, opEntriesCommit, opEntriesAbort, opEntriesImportBatch:
		if v.batch == nil {
			return nil, ErrInvalid
		}
		var err error
		switch m.Op {
		case opEntriesImportBatch:
			err = v.putImportBatch(m.Payload, &d)
		case opEntriesFreezeDraft:
			id, kind := f.ID(d.ID()), f.Kind(d.U16())
			old, version, sourceKind := f.ID(d.ID()), f.ID(d.ID()), f.Kind(d.U16())
			raw := d.Bytes(f.MaxEntryView)
			if d.Done() != nil || kind != f.DraftRecord || (sourceKind != f.EntryRecord && sourceKind != f.DraftRecord) {
				return nil, w.ErrProtocol
			}
			if err = v.ensureExistingCompatible(id); err != nil {
				break
			}
			frozen, e := v.materializeCustom(w.ProjectFreezeDraft, id, raw, old, version, sourceKind)
			if e != nil {
				err = e
				break
			}
			defer clear(frozen)
			err = v.putDraftToBatch(id, frozen)
		case opEntriesPut, opEntriesPatch:
			id := f.ID(d.ID())
			kind := f.Kind(d.U16())
			keep := uint16(0)
			var source f.ID
			var sourceUpdated uint64
			var sourceVersion, customSource, customVersion f.ID
			if m.Op == opEntriesPatch {
				keep = d.U16()
				source = f.ID(d.ID())
				sourceUpdated = d.U64()
				sourceVersion = f.ID(d.ID())
				customSource, customVersion = f.ID(d.ID()), f.ID(d.ID())
				if keep&^w.AllSecrets != 0 || sourceUpdated > math.MaxInt64 || (source == (f.ID{}) && (sourceUpdated != 0 || sourceVersion != (f.ID{}))) {
					return nil, w.ErrProtocol
				}
			}
			limit := uint32(f.MaxPayload - 16)
			if m.Op == opEntriesPatch {
				limit = f.MaxEntryView
			}
			payload := d.Bytes(limit)
			if d.Done() != nil {
				return nil, w.ErrProtocol
			}
			if m.Op == opEntriesPut {
				if err = v.ensureExistingCompatible(id); err != nil {
					break
				}
			}
			if customSource != (f.ID{}) {
				if kind != f.EntryRecord {
					return nil, w.ErrProtocol
				}
				materialized, e := v.materializeCustom(w.ProjectApplyDraftValues, id, payload, customSource, customVersion, f.DraftRecord)
				if e != nil {
					err = e
					break
				}
				defer clear(materialized)
				payload = materialized
				keep &^= w.SecretCustom
				if keep == 0 {
					if err = v.ensureExistingCompatible(id); err != nil {
						break
					}
				}
			} else if customVersion != (f.ID{}) {
				return nil, w.ErrProtocol
			}
			needMerge := m.Op == opEntriesPatch && (keep != 0 || customSource == (f.ID{}))
			if m.Op == opEntriesPatch && !needMerge && source == (f.ID{}) {
				if _, objErr := v.store.Object(id); objErr == nil {
					needMerge = true
				} else if !errors.Is(objErr, s.ErrNotFound) {
					return nil, objErr
				}
			}
			if needMerge {
				if kind != f.EntryRecord {
					return nil, ErrInvalid
				}
				mode := w.ProjectMerge
				readID := id
				extra := payload
				if source != (f.ID{}) {
					if source == id {
						return nil, s.ErrConflict
					}
					if _, err := v.store.Object(id); !errors.Is(err, s.ErrNotFound) {
						if err == nil {
							return nil, s.ErrConflict
						}
						return nil, err
					}
					mode = w.ProjectCopyMerge
					readID = source
					dst := w.Encoder{Data: make([]byte, 0, 28+len(payload))}
					dst.ID(w.ID(id))
					dst.U64(sourceUpdated)
					dst.Bytes(payload)
					extra = dst.Data
					defer clear(extra)
				}
				obj, e := v.store.Object(readID)
				if e != nil {
					return nil, e
				}
				if sourceVersion != (f.ID{}) && obj.Version != sourceVersion {
					return nil, s.ErrConflict
				}
				if obj.Kind != f.EntryRecord {
					return nil, ErrInvalid
				}
				old, e := v.readRecord(readID)
				if e != nil {
					return nil, e
				}
				merged, e := v.parser.Project(context.Background(), readID, mode, keep, old, extra, 0)
				clear(old)
				if e != nil {
					return nil, e
				}
				defer clear(merged)
				payload = merged
			}
			if kind == f.EntryRecord {
				err = v.putEntry(v.batch, id, payload)
			} else if err = v.parser.Validate(context.Background(), id, kind, payload); err == nil {
				if kind == f.DraftRecord {
					err = v.putDraftToBatch(id, payload)
				} else {
					err = v.batch.PutRecord(id, kind, payload)
				}
			}
			if err == nil && kind == f.EntryRecord {
				v.batchChanged[id] = true
			}
		case opEntriesDelete:
			id := f.ID(d.ID())
			if d.Done() != nil {
				return nil, w.ErrProtocol
			}
			item, e := v.store.Object(id)
			if e != nil {
				return nil, e
			}
			if err = v.ensureExistingCompatible(id); err != nil {
				break
			}
			err = v.batch.Delete(id)
			if err == nil && item.Kind == f.EntryRecord {
				v.batchChanged[id] = true
				v.batchDeleted[id] = true
			}
		case opEntriesCommit:
			if d.Done() != nil {
				return nil, w.ErrProtocol
			}
			err = v.removeIncomingLinks(v.batch, v.batchDeleted, v.batchChanged)
			if err == nil {
				err = v.batch.Commit()
				if err == nil {
					v.rememberDelta(v.batchChanged)
				}
			}
		case opEntriesAbort:
			if d.Done() != nil {
				return nil, w.ErrProtocol
			}
			v.batch.Abort()
		}
		if err != nil || m.Op == opEntriesCommit || m.Op == opEntriesAbort {
			v.batch.Abort()
			v.batch = nil
			v.batchChanged = nil
			v.batchDeleted = nil
		}
		if err == nil && m.Op == opEntriesCommit {
			return encodeState(v.store), nil
		}
		return nil, err
	case opHello:
		if v.hello || d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if err := v.prepareSandbox(); err != nil {
			return []byte(err.Error()), err // before secrets: bounded startup diagnostics only
		}
		v.hello = true
		return nil, nil
	case opCreate:
		path := decodePath(&d)
		password := d.Bytes(4096)
		kdf := d.U16()
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if v.store != nil || v.locked != nil {
			return nil, ErrInvalid
		}
		st, err := s.Create(path, password, kdf)
		if err != nil {
			return nil, err
		}
		if err = v.probe(path, false); err != nil {
			st.Close()
			return nil, err
		}
		v.store = st
		return encodeState(st), nil
	case opOpen:
		path := decodePath(&d)
		write := d.U16()
		if d.Done() != nil || write > 1 {
			return nil, w.ErrProtocol
		}
		if v.store != nil || v.locked != nil {
			return nil, ErrInvalid
		}
		l, err := s.Open(path, write == 1)
		if err != nil {
			return nil, err
		}
		if err = v.probe(path, false); err != nil {
			l.Close()
			return nil, err
		}
		v.locked = l
		encodeHealth(&e, l.Health())
		return e.Data, nil
	case opUnlock:
		password := d.Bytes(4096)
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if v.locked == nil || v.store != nil {
			return nil, ErrInvalid
		}
		st, err := v.locked.Unlock(password)
		if err != nil {
			return nil, err
		}
		v.store = st
		v.locked.Close()
		v.locked = nil
		return encodeState(st), nil
	case opPut:
		id := f.ID(d.ID())
		kind := f.Kind(d.U16())
		rev := d.U64()
		operation := f.ID(d.ID())
		b := d.Bytes(f.MaxPayload - 16)
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if err := v.ensureExistingCompatible(id); err != nil {
			return nil, err
		}
		if err := v.parser.Validate(context.Background(), id, kind, b); err != nil {
			return nil, err
		}
		if kind == f.EntryRecord {
			if err := v.mutateEntry(id, b, rev, operation); err != nil {
				return nil, err
			}
			return encodeState(v.store), nil
		}
		if err := v.store.PutRecord(id, kind, b, rev, operation); err != nil {
			return nil, err
		}
		// Low-level callers are retained. Their write invalidates any derived
		// index; the next summary request rebuilds it without sending bodies.
		return encodeState(v.store), nil
	case opRead:
		id := f.ID(d.ID())
		kind := f.Kind(d.U16())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		// Caller kind cannot authorize a different codec: actual catalog kind
		// must agree; the parser also binds the record's own logical identity.
		item, err := v.store.Object(id)
		if err != nil {
			return nil, err
		}
		if item.Kind != kind {
			return nil, s.ErrNotFound
		}
		b, err := v.readRecord(id)
		if err != nil {
			return nil, err
		}
		if err = v.parser.Validate(context.Background(), id, kind, b); err != nil {
			clear(b)
			return nil, err
		}
		return b, nil
	case opList:
		after := f.ID(d.ID())
		limit := d.U16()
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		items, err := v.store.List(after, int(limit))
		if err != nil {
			return nil, err
		}
		e.U16(uint16(len(items)))
		for _, i := range items {
			e.ID(i.ID)
			e.U16(uint16(i.Kind))
		}
		return e.Data, nil
	case opState:
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return encodeState(v.store), nil
	case opVerify:
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return nil, v.verify()
	case opRotate:
		old, new := d.Bytes(4096), d.Bytes(4096)
		kdf := d.U16()
		operation := f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if err := v.verify(); err != nil {
			return nil, err
		}
		if err := v.store.Rotate(old, new, kdf, operation); err != nil {
			return nil, err
		}
		clear(v.draftSources)
		return encodeState(v.store), nil
	case opRepair:
		operation := f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if err := v.verify(); err != nil {
			return nil, err
		}
		if err := v.store.RepairHead(operation); err != nil {
			return nil, err
		}
		return encodeState(v.store), nil
	case opMirror:
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		if err := v.verify(); err != nil {
			return nil, err
		}
		if err := v.store.FinishMirror(); err != nil {
			return nil, err
		}
		return encodeState(v.store), nil
	case opDelete:
		id := f.ID(d.ID())
		rev := d.U64()
		operation := f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		item, err := v.store.Object(id)
		if err != nil {
			return nil, err
		}
		if err = v.ensureExistingCompatible(id); err != nil {
			return nil, err
		}
		if item.Kind == f.EntryRecord {
			if err = v.mutateEntry(id, nil, rev, operation); err != nil {
				return nil, err
			}
			return encodeState(v.store), nil
		}
		if err := v.store.Delete(id, rev, operation); err != nil {
			return nil, err
		}
		return encodeState(v.store), nil
	case opBlobSize:
		id := f.ID(d.ID())
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		size, err := v.store.BlobSize(id)
		e.U64(size)
		return e.Data, err
	case opBlobRead:
		id := f.ID(d.ID())
		offset := d.U64()
		n := d.U32()
		if d.Done() != nil || n > 2*f.MaxPayload {
			return nil, w.ErrProtocol
		}
		b := make([]byte, n)
		count, err := v.store.ReadBlobAt(id, b, offset)
		if err != nil && err != io.EOF {
			clear(b)
			return nil, err
		}
		e.U16(0)
		if err == io.EOF {
			e.Data = nil
			e.U16(1)
		}
		e.Bytes(b[:count])
		clear(b)
		return e.Data, nil
	case opBlobBegin, opEntriesBlobBegin:
		id := f.ID(d.ID())
		size := d.U64()
		var put func(io.Reader) error
		var err error
		if m.Op == opEntriesBlobBegin {
			if v.batch == nil || size > w.MaxTransfer || d.Done() != nil {
				return nil, w.ErrProtocol
			}
			err = v.batch.CheckNewBlob(id, size)
			put = func(src io.Reader) error { return v.batch.PutNewBlob(id, src, size) }
		} else {
			rev, operation := d.U64(), f.ID(d.ID())
			err = v.store.CheckBlobWrite(id, size, rev, operation)
			put = func(src io.Reader) error { return v.store.PutBlob(id, src, size, rev, operation) }
		}
		if d.Done() != nil || size > 64<<30 {
			return nil, w.ErrProtocol
		}
		if err != nil {
			return nil, err
		}
		// Acknowledgements mean received, not saved. Only Finish reports commit.
		if err := w.Write(v.out, w.Message{Op: m.Op, Request: m.Request, Session: v.session, Response: true}); err != nil {
			return nil, err
		}
		stream := &blobStream{server: v}
		defer func() { clear(stream.buffer) }()
		err = put(stream)
		if stream.finish.Request == 0 {
			return nil, ErrSession
		}
		payload := []byte(nil)
		if err == nil && m.Op == opBlobBegin {
			payload = encodeState(v.store)
		}
		writeErr := w.Write(v.out, w.Message{Op: opBlobFinish, Request: stream.finish.Request, Session: v.session, Response: true, Status: status(err), Payload: payload})
		clear(payload)
		if writeErr != nil {
			return nil, writeErr
		}
		if errors.Is(err, s.ErrOutcomeUnknown) {
			return nil, ErrSession
		}
		return nil, errStreamHandled
	case opPreview:
		id := f.ID(d.ID())
		var animate uint16
		if len(m.Payload) > len(id) {
			animate = d.U16()
		}
		if d.Done() != nil || animate > 1 {
			return nil, w.ErrProtocol
		}
		size, err := v.store.BlobSize(id)
		if err != nil {
			return nil, err
		}
		decode := v.parser.DecodeFirstFrame
		if animate == 1 {
			decode = v.parser.DecodeImage
		}
		pixels, err := decode(context.Background(), &blobReader{store: v.store, id: id}, size)
		if err != nil {
			return nil, err
		}
		defer clear(pixels.Data)
		send := func(op uint16, b []byte) error {
			return w.Write(v.out, w.Message{Op: op, Response: true, Request: m.Request, Session: v.session, Payload: b})
		}
		if err = send(opPreview, pixels.Header()); err != nil {
			return nil, ErrSession
		}
		for offset := 0; offset < len(pixels.Data); {
			end := min(len(pixels.Data), offset+f.MaxPayload)
			if err = send(opPreviewPixels, pixels.Data[offset:end]); err != nil {
				return nil, ErrSession
			}
			offset = end
		}
		if err = send(opPreviewEnd, nil); err != nil {
			return nil, ErrSession
		}
		return nil, errStreamHandled
	case opAuditBegin:
		rev, run := d.U64(), d.U64()
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return v.handleAuditBegin(rev, run)
	case opAuditStep:
		rev, run := d.U64(), d.U64()
		batchSize := d.U16()
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		return v.handleAuditStep(rev, run, batchSize)
	case opAuditCancel:
		run := d.U64()
		if d.Done() != nil || run == 0 {
			return nil, w.ErrProtocol
		}
		if run == v.auditRun {
			v.closeAudit()
		}
		return nil, nil
	case opLock:
		if d.Done() != nil {
			return nil, w.ErrProtocol
		}
		v.closeAudit()
		if v.store != nil {
			return nil, v.store.Close()
		}
		return nil, nil
	}
	return nil, w.ErrProtocol
}

type blobReader struct {
	store  *s.Store
	id     f.ID
	offset uint64
}

func (b *blobReader) Read(dst []byte) (int, error) {
	n, err := b.store.ReadBlobAt(b.id, dst, b.offset)
	b.offset += uint64(n)
	return n, err
}

var errStreamHandled = errors.New("stream response already sent")

type blobStream struct {
	server *server
	buffer []byte
	finish w.Message
}

func (b *blobStream) Read(dst []byte) (int, error) {
	if len(b.buffer) > 0 {
		n := copy(dst, b.buffer)
		clear(b.buffer[:n])
		b.buffer = b.buffer[n:]
		return n, nil
	}
	if b.finish.Request != 0 {
		return 0, io.EOF
	}
	m, err := b.server.read()
	if err != nil {
		return 0, err
	}
	if m.Op == opBlobFinish && len(m.Payload) == 0 {
		b.finish = m
		return 0, io.EOF
	}
	if m.Op != opBlobChunk || len(m.Payload) == 0 || len(m.Payload) > f.MaxPayload {
		clear(m.Payload)
		return 0, w.ErrProtocol
	}
	b.buffer = m.Payload
	if err = w.Write(b.server.out, w.Message{Op: m.Op, Request: m.Request, Session: b.server.session, Response: true}); err != nil {
		clear(b.buffer)
		return 0, err
	}
	return b.Read(dst)
}
