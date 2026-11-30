// Package recordcodec is used only by no-key consumers. Vault workers must not
// import it: they validate the fixed envelope, never parse business JSON.
package recordcodec

import (
	w "bei3mat6.mygo/internal/workerwire"
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	f "bei3mat6.mygo/internal/vaultformat"
)

var (
	ErrRecord            = errors.New("invalid business record")
	ErrUnsupportedSchema = errors.New("unsupported record schema version")
)

const (
	CurrentEntrySchemaVersion    uint16 = 1
	CurrentSettingsSchemaVersion uint16 = 1
)

type CustomField struct {
	ID       string `json:",omitempty"`
	Preserve bool   `json:",omitempty"`
	Name     string
	Kind     string // "text", "secret", "url", "boolean"
	Value    string
}

// EnsureCustomFieldIDs assigns a stable identity to older v5 fields on demand,
// without rewriting the record. IDs are scoped to the containing entry.
func (e *Entry) EnsureCustomFieldIDs() {
	used := make(map[string]bool, len(e.CustomFields))
	for _, f := range e.CustomFields {
		if f.ID != "" {
			used[f.ID] = true
		}
	}
	for i := range e.CustomFields {
		if e.CustomFields[i].ID != "" {
			continue
		}
		var seed [48]byte
		copy(seed[:32], e.ID)
		binary.LittleEndian.PutUint64(seed[32:40], uint64(i))
		for attempt := uint64(0); ; attempt++ {
			binary.LittleEndian.PutUint64(seed[40:], attempt)
			digest := sha256.Sum256(seed[:])
			id := hex.EncodeToString(digest[:16])
			if !used[id] && validID(id) {
				used[id] = true
				e.CustomFields[i].ID = id
				break
			}
		}
	}
}

func (e Entry) KeepsCustomSecrets() bool {
	for _, f := range e.CustomFields {
		if f.Preserve {
			return true
		}
	}
	return false
}

// MergeCustomSecrets resolves only explicitly preserved values from the
// authenticated source. Empty unmarked values are intentional clears.
func MergeCustomSecrets(dst, src []CustomField) error {
	old := make(map[string]string, len(src))
	for _, f := range src {
		if f.Kind == "secret" && f.ID != "" {
			old[f.ID] = f.Value
		}
	}
	for i := range dst {
		if !dst[i].Preserve {
			continue
		}
		value, ok := old[dst[i].ID]
		if !ok {
			return ErrRecord
		}
		dst[i].Value, dst[i].Preserve = value, false
	}
	return nil
}

type URLRule struct {
	Value string
	Match string // "", "base_domain", "host", "exact", "starts_with", "never"
}

type HistorySnapshot struct {
	SavedAt         int64
	Title, Notes    string
	Login           *Login            `json:",omitempty"`
	Text            *Text             `json:",omitempty"`
	TOTP            *TOTP             `json:",omitempty"`
	Card            *Card             `json:",omitempty"`
	Phone           *Phone            `json:",omitempty"`
	Tags            []string          `json:",omitempty"`
	CustomFields    []CustomField     `json:",omitempty"`
	URLs            []URLRule         `json:",omitempty"`
	References      bool              `json:",omitempty"` // absent on older snapshots
	Links           []string          `json:",omitempty"`
	Attachments     []string          `json:",omitempty"`
	AttachmentNames map[string]string `json:",omitempty"`
}

const MaxHistorySnapshots = 10

type Login struct{ Username, Password, URL string }
type Text struct{ Body string }
type TOTP struct {
	Provider, Account, Secret, Algorithm, URL, IconURL string
	Digits, Period                                     uint32
}
type Card struct{ Issuer, Holder, Number, Expiry, CVV string }
type Phone struct{ Country, DialCode, Number, Carrier string }
type Entry struct {
	SchemaVersion          uint16 `json:",omitempty"`
	ID, Kind, Title, Notes string
	Favorite               bool
	Created, Updated, Used int64 // Unix milliseconds, UTC
	Links, Attachments     []string
	Tags                   []string          `json:",omitempty"`
	CustomFields           []CustomField     `json:",omitempty"`
	URLs                   []URLRule         `json:",omitempty"`
	Archived               bool              `json:",omitempty"`
	TrashedAt              int64             `json:",omitempty"`
	History                []HistorySnapshot `json:",omitempty"`
	AttachmentNames        map[string]string `json:",omitempty"`
	Login                  *Login            `json:",omitempty"`
	Text                   *Text             `json:",omitempty"`
	TOTP                   *TOTP             `json:",omitempty"`
	Card                   *Card             `json:",omitempty"`
	Phone                  *Phone            `json:",omitempty"`
}
type Settings struct {
	SchemaVersion                     uint16 `json:",omitempty"`
	Theme, Locale                     string
	AutoLockSeconds, ClipboardSeconds uint32
	ExcludeCapture                    bool
}
type Draft struct {
	KeepSecrets         uint16
	FormProfile         uint16
	Entry               Entry
	BaseUpdated         int64
	BaseStamp           string `json:",omitempty"`
	SourceStamp         string `json:",omitempty"`
	SourceID            string `json:",omitempty"`
	SourceUpdated       int64  `json:",omitempty"`
	WasPresent, Deleted bool
	Digits, Period      string
}

// budgets uses the mature tokenizer, rejects deep/wide containers before a
// typed decoder allocates a DTO, and forbids multiple top-level values.
func budgets(b []byte) error { return budgetsLimit(b, f.MaxPayload-16) }

func budgetsLimit(b []byte, limit int) error {
	if len(b) == 0 || len(b) > limit {
		return ErrRecord
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	values := 0
	for {
		_, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrRecord
		}
		depth := d.StackDepth()
		if depth > 8 {
			return ErrRecord
		}
		if depth == 0 {
			values++
		} else {
			k, n := d.StackIndex(depth)
			if (k == '{' && n > 128) || (k == '[' && n > 1024) {
				return ErrRecord
			}
		}
	}
	if values != 1 {
		return ErrRecord
	}
	return nil
}
func decode(b []byte, v any) error { return decodeLimit(b, v, f.MaxPayload-16) }

func decodeLimit(b []byte, v any, limit int) error {
	if err := budgetsLimit(b, limit); err != nil {
		return err
	}
	if err := json.Unmarshal(b, v, json.RejectUnknownMembers(true)); err != nil {
		return ErrRecord
	}
	return nil
}
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && !bytes.Equal(b, make([]byte, 16)) && s == strings.ToLower(s)
}
func (e Entry) Validate(id f.ID) error { return e.validate(id, true) }
func (e Entry) validate(id f.ID, complete bool) error {
	if e.SchemaVersion > CurrentEntrySchemaVersion {
		return ErrUnsupportedSchema
	}
	if e.ID != hex.EncodeToString(id[:]) || !validID(e.ID) || len(e.Title) > 1024 || len(e.Notes) > 512<<10 || e.Created < 0 || e.Updated < e.Created || e.Used < 0 || e.TrashedAt < 0 || len(e.Links) > 1024 || len(e.Attachments) > 1024 || len(e.Tags) > 64 || len(e.CustomFields) > 64 || len(e.URLs) > 32 || len(e.History) > MaxHistorySnapshots {
		return ErrRecord
	}
	seenTag := map[string]bool{}
	for _, tag := range e.Tags {
		trimmed := strings.TrimSpace(tag)
		if trimmed == "" || trimmed != tag || len(tag) > 64 || seenTag[tag] {
			return ErrRecord
		}
		seenTag[tag] = true
	}
	seenField := map[string]bool{}
	for _, cf := range e.CustomFields {
		if cf.ID != "" {
			if !validID(cf.ID) || seenField[cf.ID] {
				return ErrRecord
			}
			seenField[cf.ID] = true
		}
		if cf.Preserve && (complete || cf.ID == "" || cf.Kind != "secret" || cf.Value != "") {
			return ErrRecord
		}
		if complete && (strings.TrimSpace(cf.Name) == "" || len(cf.Name) > 128 || len(cf.Value) > 65536) {
			return ErrRecord
		}
		switch cf.Kind {
		case "text", "secret", "url":
		case "boolean":
			if cf.Value != "" && cf.Value != "true" && cf.Value != "false" {
				return ErrRecord
			}
		default:
			return ErrRecord
		}
	}
	for _, u := range e.URLs {
		if (complete && strings.TrimSpace(u.Value) == "") || len(u.Value) > 2048 {
			return ErrRecord
		}
		switch u.Match {
		case "", "base_domain", "host", "exact", "starts_with", "never":
		default:
			return ErrRecord
		}
	}
	seen := map[string]bool{}
	for _, link := range e.Links {
		if !validID(link) || link == e.ID || seen[link] {
			return ErrRecord
		}
		seen[link] = true
	}
	seen = map[string]bool{}
	for _, a := range e.Attachments {
		if !validID(a) || a == e.ID || seen[a] {
			return ErrRecord
		}
		seen[a] = true
	}
	if !validAttachmentNames(e.Attachments, e.AttachmentNames) {
		return ErrRecord
	}
	for _, h := range e.History {
		if h.SavedAt < 0 || len(h.Title) > 1024 || len(h.Notes) > 512<<10 || len(h.Tags) > 64 || len(h.CustomFields) > 64 || len(h.URLs) > 32 {
			return ErrRecord
		}
		if (!h.References && (len(h.Links) != 0 || len(h.Attachments) != 0)) || !validHistoryRefs(e.ID, h.Links) || !validHistoryRefs(e.ID, h.Attachments) || !validAttachmentNames(h.Attachments, h.AttachmentNames) {
			return ErrRecord
		}
		for _, cf := range h.CustomFields {
			if cf.Preserve || len(cf.Name) > 128 || len(cf.Value) > 65536 {
				return ErrRecord
			}
		}
		for _, u := range h.URLs {
			if len(u.Value) > 2048 {
				return ErrRecord
			}
		}
		hn := 0
		for _, ok := range []bool{h.Login != nil, h.Text != nil, h.TOTP != nil, h.Card != nil, h.Phone != nil} {
			if ok {
				hn++
			}
		}
		if hn != 1 {
			return ErrRecord
		}
		switch e.Kind {
		case "login":
			if h.Login == nil {
				return ErrRecord
			}
		case "text":
			if h.Text == nil || len(h.Text.Body) > 512<<10 {
				return ErrRecord
			}
		case "totp":
			if h.TOTP == nil {
				return ErrRecord
			}
		case "card":
			if h.Card == nil {
				return ErrRecord
			}
		case "phone":
			if h.Phone == nil {
				return ErrRecord
			}
		default:
			return ErrRecord
		}
	}
	n := 0
	for _, ok := range []bool{e.Login != nil, e.Text != nil, e.TOTP != nil, e.Card != nil, e.Phone != nil} {
		if ok {
			n++
		}
	}
	if n != 1 {
		return ErrRecord
	}
	var fields []string
	switch e.Kind {
	case "login":
		if e.Login == nil {
			return ErrRecord
		}
		fields = []string{e.Login.Username, e.Login.Password, e.Login.URL}
	case "text":
		if e.Text == nil || len(e.Text.Body) > 512<<10 {
			return ErrRecord
		}
	case "totp":
		if e.TOTP == nil {
			return ErrRecord
		}
		t := e.TOTP
		if complete && ((t.Algorithm != "SHA1" && t.Algorithm != "SHA256" && t.Algorithm != "SHA512") || (t.Digits != 6 && t.Digits != 8) || t.Period == 0 || t.Period > 86400 || len(t.Secret) == 0 || len(t.Secret) > 4096) {
			return ErrRecord
		}
		if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(t.Secret); complete && err != nil {
			return ErrRecord
		}
		if len(t.Secret) > 4096 {
			return ErrRecord
		}
		fields = []string{t.Provider, t.Account, t.Algorithm, t.URL, t.IconURL}
	case "card":
		if e.Card == nil {
			return ErrRecord
		}
		fields = []string{e.Card.Issuer, e.Card.Holder, e.Card.Number, e.Card.Expiry, e.Card.CVV}
	case "phone":
		if e.Phone == nil {
			return ErrRecord
		}
		fields = []string{e.Phone.Country, e.Phone.DialCode, e.Phone.Number, e.Phone.Carrier}
	default:
		return ErrRecord
	}
	for _, s := range fields {
		if len(s) > 65536 {
			return ErrRecord
		}
	}
	return nil
}
func validHistoryRefs(owner string, refs []string) bool {
	if len(refs) > 1024 {
		return false
	}
	seen := make(map[string]bool, len(refs))
	for _, id := range refs {
		if !validID(id) || id == owner || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func validAttachmentNames(refs []string, names map[string]string) bool {
	if len(names) > len(refs) {
		return false
	}
	for id, name := range names {
		if len(name) == 0 || len(name) > 512 || !slices.Contains(refs, id) {
			return false
		}
	}
	return true
}
func (e Entry) Snapshot() HistorySnapshot {
	s := HistorySnapshot{
		SavedAt:         e.Updated,
		Title:           e.Title,
		Notes:           e.Notes,
		Tags:            append([]string(nil), e.Tags...),
		URLs:            append([]URLRule(nil), e.URLs...),
		References:      true,
		Links:           append([]string(nil), e.Links...),
		Attachments:     append([]string(nil), e.Attachments...),
		AttachmentNames: maps.Clone(e.AttachmentNames),
	}
	if len(e.CustomFields) > 0 {
		s.CustomFields = make([]CustomField, len(e.CustomFields))
		for i, cf := range e.CustomFields {
			cf.Preserve = false
			s.CustomFields[i] = cf
		}
	}
	if e.Login != nil {
		x := *e.Login
		s.Login = &x
	}
	if e.Text != nil {
		x := *e.Text
		s.Text = &x
	}
	if e.TOTP != nil {
		x := *e.TOTP
		s.TOTP = &x
	}
	if e.Card != nil {
		x := *e.Card
		s.Card = &x
	}
	if e.Phone != nil {
		x := *e.Phone
		s.Phone = &x
	}
	return s
}

// ApplySnapshot restores business content without changing the entry's
// identity, collection state, or existing history.
func (e *Entry) ApplySnapshot(s HistorySnapshot) {
	e.Title, e.Notes = s.Title, s.Notes
	e.Tags, e.URLs = slices.Clone(s.Tags), slices.Clone(s.URLs)
	e.CustomFields = slices.Clone(s.CustomFields)
	e.Login, e.Text, e.TOTP, e.Card, e.Phone = s.Login, s.Text, s.TOTP, s.Card, s.Phone
	if s.References {
		e.Links, e.Attachments = slices.Clone(s.Links), slices.Clone(s.Attachments)
		e.AttachmentNames = maps.Clone(s.AttachmentNames)
	}
}

func (e *Entry) PushHistory(prev HistorySnapshot) {
	e.History = append([]HistorySnapshot{prev}, e.History...)
	if len(e.History) > MaxHistorySnapshots {
		e.History = e.History[:MaxHistorySnapshots]
	}
	for len(e.History) > 0 {
		b, err := json.Marshal(*e)
		if err == nil && len(b) <= 768<<10 {
			clear(b)
			break
		}
		clear(b)
		e.History = e.History[:len(e.History)-1]
	}
}

func (e Entry) ContentDiffers(other Entry) bool {
	a, b := e.Snapshot(), other.Snapshot()
	a.SavedAt, b.SavedAt = 0, 0
	ba, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	defer clear(ba)
	defer clear(bb)
	if err1 != nil || err2 != nil {
		return true
	}
	return !bytes.Equal(ba, bb)
}

func Validate(id f.ID, kind f.Kind, b []byte) error {
	switch kind {
	case f.EntryRecord:
		var e Entry
		if err := decode(b, &e); err != nil {
			return err
		}
		return e.Validate(id)
	case f.SettingsRecord:
		var s Settings
		if err := decode(b, &s); err != nil {
			return err
		}
		if s.SchemaVersion > CurrentSettingsSchemaVersion {
			return ErrUnsupportedSchema
		}
		if (s.Theme != "light" && s.Theme != "dark" && s.Theme != "system") || len(s.Locale) > 32 || s.AutoLockSeconds > 86400 || s.ClipboardSeconds > 3600 {
			return ErrRecord
		}
		return nil
	case f.DraftRecord:
		var d Draft
		if err := decode(b, &d); err != nil {
			return err
		}
		return validateDraft(d)

	}
	return ErrRecord
}

func validateDraft(d Draft) error {
	raw, err := hex.DecodeString(d.Entry.ID)
	if err != nil || len(raw) != 16 {
		return ErrRecord
	}
	var target f.ID
	copy(target[:], raw)
	if d.KeepSecrets&^w.AllSecrets != 0 || d.FormProfile > 1 || d.BaseUpdated < 0 || len(d.Digits) > 64 || len(d.Period) > 64 {
		return ErrRecord
	}
	if d.SourceID != "" && (!validID(d.SourceID) || d.SourceID == d.Entry.ID || d.SourceUpdated < 0 || d.KeepSecrets == 0 || d.WasPresent || d.Deleted) {
		return ErrRecord
	}
	if (d.BaseStamp != "" && (!d.WasPresent || !validID(d.BaseStamp))) || (d.SourceStamp != "" && (d.SourceID == "" || !validID(d.SourceStamp))) {
		return ErrRecord
	}
	if d.SourceID == "" && d.SourceUpdated != 0 {
		return ErrRecord
	}
	if d.Entry.KeepsCustomSecrets() && d.KeepSecrets&w.SecretCustom == 0 {
		return ErrRecord
	}
	return d.Entry.validate(target, false)
}

// Draft projections can grow when identity and redaction metadata is added.
// The committed draft still uses the normal record limit.
func EncodeDraftView(d Draft) ([]byte, error) {
	if err := validateDraft(d); err != nil {
		return nil, err
	}
	b, err := json.Marshal(d)
	if err == nil {
		err = budgetsLimit(b, f.MaxEntryView)
	}
	if err != nil {
		clear(b)
		return nil, err
	}
	return b, nil
}
func DecodeDraftView(b []byte) (Draft, error) {
	var d Draft
	if err := decodeLimit(b, &d, f.MaxEntryView); err != nil {
		return d, err
	}
	return d, validateDraft(d)
}

// EncodePatch/DecodeView are only for explicitly incomplete no-key views.
// Stored EntryRecords still pass the complete validation path after merging.
func EncodePatch(e Entry) ([]byte, error) {
	raw, err := hex.DecodeString(e.ID)
	if err != nil || len(raw) != 16 {
		return nil, ErrRecord
	}
	if err = e.validate(f.ID(raw), false); err != nil {
		return nil, err
	}
	b, err := json.Marshal(e)
	if err == nil {
		err = budgetsLimit(b, f.MaxEntryView)
	}
	if err != nil {
		clear(b)
		return nil, err
	}
	return b, nil
}
func DecodeView(id f.ID, b []byte) (Entry, error) {
	var e Entry
	if err := decodeLimit(b, &e, f.MaxEntryView); err != nil {
		return e, err
	}
	return e, e.validate(id, false)
}
func Encode(e Entry) ([]byte, error) {
	raw, err := hex.DecodeString(e.ID)
	if err != nil || len(raw) != 16 {
		return nil, ErrRecord
	}
	var id f.ID
	copy(id[:], raw)
	if err = e.Validate(id); err != nil {
		return nil, err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if err = budgets(b); err != nil {
		return nil, err
	}
	return b, nil
}

// DecodeEntry is for no-key consumers. The keyed worker validates records in
// its separate sandbox before returning them; the GUI still uses strict bounds.
func DecodeEntry(id f.ID, b []byte) (Entry, error) {
	var e Entry
	if err := decode(b, &e); err != nil {
		return e, err
	}
	return e, e.Validate(id)
}

func DecodeSettings(id f.ID, b []byte) (Settings, error) {
	var v Settings
	if err := Validate(id, f.SettingsRecord, b); err != nil {
		return v, err
	}
	return v, decode(b, &v)
}
func DecodeDraft(id f.ID, b []byte) (Draft, error) {
	var v Draft
	if err := Validate(id, f.DraftRecord, b); err != nil {
		return v, err
	}
	return v, decode(b, &v)
}
func EncodeAuxiliary(id f.ID, kind f.Kind, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if err = Validate(id, kind, b); err != nil {
		clear(b)
		return nil, err
	}
	return b, nil
}

// DecodeEntryList accepts only canonical typed worker results, not third-party
// documents. Token quotas apply before allocating the DTO slice.
func DecodeEntryList(b []byte) ([]Entry, error) {
	if len(b) > 64<<20 {
		return nil, ErrRecord
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		_, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrRecord
		}
		depth := d.StackDepth()
		if depth > 8 {
			return nil, ErrRecord
		}
		if depth > 0 {
			k, n := d.StackIndex(depth)
			if k == '[' && n > w.MaxTransferEntries || k == '{' && n > 128 {
				return nil, ErrRecord
			}
		}
	}
	var entries []Entry
	if err := json.Unmarshal(b, &entries, json.RejectUnknownMembers(true)); err != nil {
		return nil, ErrRecord
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if seen[e.ID] {
			return nil, ErrRecord
		}
		seen[e.ID] = true
		if _, err := Encode(e); err != nil {
			return nil, err
		}
	}
	return entries, nil
}
