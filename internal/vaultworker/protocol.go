package vaultworker

import (
	"errors"
	"os"

	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
)

const (
	opHello uint16 = 1 + iota
	opCreate
	opOpen
	opUnlock
	opPut
	opRead
	opList
	opState
	opVerify
	opRotate
	opRepair
	opMirror
	opLock
	opBlobBegin
	opBlobChunk
	opBlobFinish
	opBlobRead
	opDelete
	opBlobSize
	opPreview
	opPreviewPixels
	opPreviewEnd
	opEntriesBegin
	opEntriesPut
	opEntriesDelete
	opEntriesCommit
	opEntriesAbort
	opRecovery
	opRecover
	opBackup
	opReauthenticate
	opSummaries
	opEntryProject
	opEntriesPatch
	opExportThirdParty
	opReadStats
	opRepairSummary
	opEntryDeltas
	opSummaryByID
	opObjectVersion
	opDraftProjection
	opEntriesFreezeDraft
	opRestoreHistory
	opAuditBegin
	opAuditStep
	opAuditCancel
	opEntriesBlobBegin
	opEntriesImportBatch
	opExportTextBody
)

var ErrSession = errors.New("vault worker session ended")
var ErrInvalid = errors.New("worker rejected request")
var ErrTransferEntryLimit = errors.New("条目超过 65,536 条，无法单次交换；可使用完整加密备份")
var ErrTransferByteLimit = errors.New("条目和附件超过单次交换的 64 MiB 预算；可使用完整加密备份")
var ErrSandbox = errors.New("required sandbox checks failed")

type State struct {
	KDFProfile uint16
	Health     s.Health
	Revision   uint64
	Operation  f.ID
	Counts     s.Counts
	Systems    s.SystemIDs
}

func encodeHealth(e *w.Encoder, h s.Health) {
	var flags uint16
	if h.Degraded {
		flags |= 1
	}
	if h.NeedsRecovery {
		flags |= 2
	}
	if h.RecoveryEnabled {
		flags |= 4
	}
	e.U16(flags)
	e.U64(h.Sequence)
	e.U64(h.Revision)
}
func decodeHealth(d *w.Decoder) s.Health {
	flags := d.U16()
	if flags&^uint16(7) != 0 {
		d.Err = w.ErrProtocol
	}
	return s.Health{RecoveryEnabled: flags&4 != 0, Degraded: flags&1 != 0, NeedsRecovery: flags&2 != 0, Sequence: d.U64(), Revision: d.U64()}
}
func encodeState(st *s.Store) []byte {
	e := w.Encoder{}
	encodeHealth(&e, st.Health())
	e.U64(st.Revision())
	e.ID(st.LastOperation())
	c := st.Counts()
	for _, v := range []uint64{c.Entries, c.Settings, c.Drafts, c.Indexes, c.Blobs, c.BlobBytes, c.BlobChunks, c.RecoveryEvents} {
		e.U64(v)
	}
	sys := st.SystemIDs()
	e.ID(sys.Settings)
	e.ID(sys.Drafts)
	e.ID(sys.Index)
	e.U16(st.KDFProfile())
	return e.Data
}
func decodeState(b []byte) (State, error) {
	d := w.Decoder{Data: b}
	v := State{Health: decodeHealth(&d), Revision: d.U64(), Operation: f.ID(d.ID())}
	v.Counts = s.Counts{Entries: d.U64(), Settings: d.U64(), Drafts: d.U64(), Indexes: d.U64(), Blobs: d.U64(), BlobBytes: d.U64(), BlobChunks: d.U64(), RecoveryEvents: d.U64()}
	v.Systems = s.SystemIDs{Settings: f.ID(d.ID()), Drafts: f.ID(d.ID()), Index: f.ID(d.ID())}
	v.KDFProfile = d.U16()
	if v.KDFProfile != 1 && v.KDFProfile != 2 {
		d.Err = w.ErrProtocol
	}
	return v, d.Done()
}
func status(err error) uint16 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, s.ErrExportIncomplete):
		return 20
	case errors.Is(err, s.ErrExportDestination):
		switch {
		case errors.Is(err, os.ErrExist):
			return 16
		case errors.Is(err, os.ErrNotExist):
			return 17
		case errors.Is(err, os.ErrPermission):
			return 18
		default:
			return 19
		}
	case errors.Is(err, ErrTransferByteLimit):
		return 15
	case errors.Is(err, ErrTransferEntryLimit):
		return 14
	case errors.Is(err, s.ErrSummaryDamaged):
		return 13
	case errors.Is(err, f.ErrAuth):
		return 2
	case errors.Is(err, s.ErrRecoveryRequired):
		return 3
	case errors.Is(err, s.ErrNotFound):
		return 4
	case errors.Is(err, s.ErrConflict):
		return 5
	case errors.Is(err, s.ErrReadOnly):
		return 6
	case errors.Is(err, s.ErrOutcomeUnknown):
		return 8
	case errors.Is(err, f.ErrClosed):
		return 9
	case errors.Is(err, ErrSandbox):
		return 10
	case errors.Is(err, s.ErrUnsupported):
		return 11
	case errors.Is(err, s.ErrLocked):
		return 12
	default:
		return 7
	}
}
func statusError(code uint16) error {
	switch code {
	case 0:
		return nil
	case 20:
		return s.ErrExportIncomplete
	case 19:
		return s.ErrExportDestination
	case 18:
		return os.ErrPermission
	case 17:
		return os.ErrNotExist
	case 16:
		return os.ErrExist
	case 15:
		return ErrTransferByteLimit
	case 14:
		return ErrTransferEntryLimit
	case 13:
		return s.ErrSummaryDamaged
	case 2:
		return f.ErrAuth
	case 3:
		return s.ErrRecoveryRequired
	case 4:
		return s.ErrNotFound
	case 5:
		return s.ErrConflict
	case 6:
		return s.ErrReadOnly
	case 8:
		return s.ErrOutcomeUnknown
	case 9:
		return f.ErrClosed
	case 10:
		return ErrSandbox
	case 11:
		return s.ErrUnsupported
	case 12:
		return s.ErrLocked
	default:
		return ErrInvalid
	}
}
