package workerwire

import f "bei3mat6.mygo/internal/vaultformat"

const (
	ProjectSummary uint16 = 1 + iota
	ProjectView
	ProjectSecret
	ProjectTOTP
	ProjectMerge
	_ // retired persisted index decode
	_ // retired persisted index encode
	ProjectRemoveLinks
	ProjectCustomSecret
	ProjectCopyMerge
	ProjectDraftView
	ProjectDraftSecret
	ProjectFreezeDraft
	ProjectApplyDraftValues
	ProjectHistorySecret
	ProjectRestoreHistory
	ProjectAuditBatch
	ProjectEntryReferences
	ProjectTextBody
)

const (
	AuditFlagWeakPassword   uint16 = 1 << 0
	AuditFlagReusedPassword uint16 = 1 << 1
	AuditFlagHTTPURL        uint16 = 1 << 2
	AuditFlagMissing2FA     uint16 = 1 << 3
	AuditFlagExpiredCard    uint16 = 1 << 4
	AuditFlagUnknownExpiry  uint16 = 1 << 5
)

type AuditFinding struct {
	ID         ID
	Flags      uint16
	ReuseGroup uint32
}

const (
	SecretPassword uint16 = 1 << iota
	SecretCardNumber
	SecretCVV
	SecretPhone
	SecretTOTP
	SecretCustom
)
const AllSecrets = SecretPassword | SecretCardNumber | SecretCVV | SecretPhone | SecretTOTP | SecretCustom

type EntrySummary struct {
	Damaged                        bool
	ID                             ID
	Kind, Title, Subtitle, Keywords string
	Favorite                       bool
	Archived                       bool
	Trashed                        bool
	Created, Updated, Used         int64
	Tags                           []string
}

func (s EntrySummary) Encode(e *Encoder) {
	e.ID(s.ID)
	if s.Damaged {
		e.U16(1)
		return
	}
	e.U16(0)
	e.Bytes([]byte(s.Kind))
	e.Bytes([]byte(s.Title))
	e.Bytes([]byte(s.Subtitle))
	e.Bytes([]byte(s.Keywords))
	var bits uint16
	if s.Favorite {
		bits |= 1
	}
	if s.Archived {
		bits |= 2
	}
	if s.Trashed {
		bits |= 4
	}
	e.U16(bits)
	e.U64(uint64(s.Created))
	e.U64(uint64(s.Updated))
	e.U64(uint64(s.Used))
	e.U16(uint16(len(s.Tags)))
	for _, tag := range s.Tags {
		e.Bytes([]byte(tag))
	}
}
func DecodeSummary(d *Decoder) EntrySummary {
	id, flags := d.ID(), d.U16()
	if flags != 0 {
		if flags != 1 || id == (ID{}) {
			d.Err = ErrProtocol
		}
		return EntrySummary{ID: id, Damaged: true}
	}
	s := EntrySummary{ID: id, Kind: string(d.Bytes(16)), Title: string(d.Bytes(1024)), Subtitle: string(d.Bytes(65536)), Keywords: string(d.Bytes(65536))}
	f := d.U16()
	s.Favorite = f&1 != 0
	s.Archived = f&2 != 0
	s.Trashed = f&4 != 0
	s.Created = int64(d.U64())
	s.Updated = int64(d.U64())
	s.Used = int64(d.U64())
	nTags := d.U16()
	if nTags > 64 {
		d.Err = ErrProtocol
		return s
	}
	if nTags > 0 {
		s.Tags = make([]string, 0, nTags)
		for i := uint16(0); i < nTags; i++ {
			s.Tags = append(s.Tags, string(d.Bytes(64)))
		}
	}
	if f&^uint16(7) != 0 || s.ID == (ID{}) || s.Created < 0 || s.Updated < s.Created || s.Used < 0 {
		d.Err = ErrProtocol
	}
	switch s.Kind {
	case "login", "text", "totp", "card", "phone":
	default:
		d.Err = ErrProtocol
	}
	return s
}

// A stored summary adds worker-only link IDs; GUI summary DTOs omit them.
func DecodeStoredSummary(d *Decoder) (EntrySummary, []ID) {
	s := DecodeSummary(d)
	n := d.U16()
	if n > 1024 || s.Damaged {
		d.Err = ErrProtocol
		return s, nil
	}
	links := make([]ID, 0, n)
	for i := uint16(0); i < n; i++ {
		id := d.ID()
		if id == (ID{}) {
			d.Err = ErrProtocol
			return s, nil
		}
		links = append(links, id)
	}
	return s, links
}

const ParserValidateBatch uint16 = 11
const MaxValidationRecords = 128

const ParserSummaryBatch uint16 = 12

// Independently bound the largest possible response, including length fields.
const MaxSummaryBatchRecords = (MaxPayload - 2) / (4 + f.MaxSummaryPayload)
