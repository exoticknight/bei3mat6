package transfercodec

import (
	w "bei3mat6.mygo/internal/workerwire"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	k "github.com/tobischo/gokeepasslib/v3"
	kw "github.com/tobischo/gokeepasslib/v3/wrappers"
)

var ErrAttachments = errors.New("embedded attachments require full vault backup or a separate attachment import")
var ErrKDFBudget = errors.New("KDBX KDF parameters exceed the supported budget")
var ErrKDBXHistoryBudget = errors.New("KDBX history exceeds the supported entry budget")

const metadataKey = "bei3mat6.Metadata.v1"

type kdbxMeta struct {
	ID, Kind               string
	Created, Updated, Used int64
	Links, Attachments     []string
	LegacyHistory          bool  `json:",omitempty"`
	Archived               bool  `json:",omitempty"`
	TrashedAt              int64 `json:",omitempty"`
}

func protectedValue(name, value string) k.ValueData {
	return k.ValueData{Key: name, Value: k.V{Content: value, Protected: kw.NewBoolWrapper(true)}}
}
func timestamp(value int64) *kw.TimeWrapper {
	return &kw.TimeWrapper{Time: time.UnixMilli(value).UTC()}
}

func exportKDBX(password []byte, entries []r.Entry) ([]byte, error) {
	return exportKDBXBundle(password, entries, nil)
}

func exportKDBXBundle(password []byte, entries []r.Entry, blobs []w.TransferBlob) ([]byte, error) {
	if len(password) == 0 || len(password) > 4096 || !utf8.Valid(password) {
		return nil, fmt.Errorf("KDBX export requires a valid non-empty password")
	}
	db := k.NewDatabase(k.WithDatabaseKDBXVersion41())
	db.Credentials = k.NewPasswordCredentials(string(password))
	defer clear(db.Credentials.Passphrase)
	params := db.Header.FileHeaders.KdfParameters
	params.UUID = append([]byte(nil), k.KdfArgon2id...)
	params.Memory = 64 << 20
	params.Iterations = 3
	params.Parallelism = 4
	params.Version = 19
	group := k.NewGroup()
	group.Name = "bei3mat6"
	trash := k.NewGroup()
	trash.Name = "Recycle Bin"
	binaryIndex := make(map[string]int, len(blobs))
	usedBlobs := make(map[string]bool, len(blobs))
	for i, b := range blobs {
		key := hex.EncodeToString(b.ID[:])
		bin := k.Binary{ID: i, Content: b.Data}
		k.WithKDBXv4Binary(&bin)
		db.Content.InnerHeader.Binaries = append(db.Content.InnerHeader.Binaries, bin)
		binaryIndex[key] = i
	}
	encodeItem := func(e r.Entry, legacyHistory bool) (k.Entry, error) {
		var item k.Entry
		if raw, err := r.Encode(e); err != nil {
			return item, err
		} else {
			clear(raw)
		}
		item = k.NewEntry()
		raw, _ := hex.DecodeString(e.ID)
		copy(item.UUID[:], raw)
		item.Times.CreationTime = timestamp(e.Created)
		item.Times.LastModificationTime = timestamp(e.Updated)
		item.Times.LastAccessTime = timestamp(e.Used)
		if e.Favorite {
			item.Tags = "Favorite"
		}
		meta := kdbxMeta{ID: e.ID, Kind: e.Kind, Created: e.Created, Updated: e.Updated, Used: e.Used, Links: e.Links, LegacyHistory: legacyHistory, Archived: e.Archived, TrashedAt: e.TrashedAt}
		encoded, err := json.Marshal(meta)
		if err != nil {
			return item, err
		}
		fields := map[string]string{"Title": e.Title, "Notes": e.Notes, metadataKey: string(encoded)}
		clear(encoded)
		switch e.Kind {
		case "login":
			fields["UserName"], fields["Password"], fields["URL"] = e.Login.Username, e.Login.Password, e.Login.URL
		case "text":
			fields["Notes"], fields["bei3mat6.Notes"] = e.Text.Body, e.Notes
		case "totp":
			fields["otp"], fields["UserName"], fields["URL"], fields["bei3mat6.IconURL"] = otpservice.URI(*e.TOTP), e.TOTP.Account, e.TOTP.URL, e.TOTP.IconURL
		case "card":
			v := e.Card
			fields["UserName"], fields["Password"], fields["bei3mat6.Issuer"], fields["bei3mat6.Number"], fields["bei3mat6.Expiry"] = v.Holder, v.CVV, v.Issuer, v.Number, v.Expiry
		case "phone":
			v := e.Phone
			fields["UserName"], fields["bei3mat6.Country"], fields["bei3mat6.DialCode"], fields["bei3mat6.Carrier"] = v.Number, v.Country, v.DialCode, v.Carrier
		}
		// Fixed order is important for the inner protection stream and reproducible
		// interoperability. Every application field is protected, not just Password.
		for _, name := range []string{"Title", "UserName", "Password", "URL", "Notes", "otp", metadataKey, "bei3mat6.Notes", "bei3mat6.IconURL", "bei3mat6.Issuer", "bei3mat6.Number", "bei3mat6.Expiry", "bei3mat6.Country", "bei3mat6.DialCode", "bei3mat6.Carrier"} {
			if value, ok := fields[name]; ok {
				item.Values = append(item.Values, protectedValue(name, value))
			}
		}
		for _, id := range e.Attachments {
			index, ok := binaryIndex[id]
			if !ok {
				return item, ErrAttachments
			}
			usedBlobs[id] = true
			ref := k.BinaryReference{Name: e.AttachmentNames[id]}
			if ref.Name == "" {
				ref.Name = "attachment-" + id[:8]
			}
			ref.Value.ID = index
			item.Binaries = append(item.Binaries, ref)
		}
		return item, nil
	}
	for _, e := range entries {
		item, err := encodeItem(e, false)
		if err != nil {
			return nil, err
		}
		if len(e.History) != 0 {
			var versions k.History
			for _, snap := range e.History {
				old := r.Entry{ID: e.ID, Kind: e.Kind, Updated: snap.SavedAt}
				old.ApplySnapshot(snap)
				prev, err := encodeItem(old, !snap.References)
				if err != nil {
					return nil, err
				}
				versions.Entries = append(versions.Entries, prev)
			}
			item.Histories = []k.History{versions}
		}
		if e.TrashedAt != 0 {
			trash.Entries = append(trash.Entries, item)
		} else {
			group.Entries = append(group.Entries, item)
		}
	}
	if len(usedBlobs) != len(binaryIndex) {
		return nil, ErrTransfer
	}
	if len(trash.Entries) != 0 {
		group.Groups = append(group.Groups, trash)
		db.Content.Meta.RecycleBinEnabled = kw.NewBoolWrapper(true)
		db.Content.Meta.RecycleBinUUID = trash.UUID
	}
	db.Content.Root.Groups = []k.Group{group}
	if err := db.LockProtectedEntries(); err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := k.NewEncoder(&output).Encode(db); err != nil {
		return nil, err
	}
	if output.Len() > 64<<20 {
		return nil, ErrTransfer
	}
	return output.Bytes(), nil
}

func importKDBX(password, input []byte) ([]r.Entry, error) {
	return readKDBX(password, input, nil)
}

func readKDBX(password, input []byte, attachments *[]w.TransferBlob) ([]r.Entry, error) {
	if err := checkKDBX(input); err != nil {
		return nil, err
	}
	db := k.NewDatabase()
	db.Credentials = k.NewPasswordCredentials(string(password))
	defer clear(db.Credentials.Passphrase)
	if err := k.NewDecoder(bytes.NewReader(input)).Decode(db); err != nil {
		return nil, err
	}
	defer clear(db.Content.RawData)
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, err
	}
	set := kdbxAttachmentSet{db: db, ids: map[k.BinaryReference]w.ID{}, blobs: attachments}
	success := false
	defer func() {
		if !success && attachments != nil {
			for _, b := range *attachments {
				clear(b.Data)
			}
			*attachments = nil
		}
	}()
	var entries []r.Entry
	seen := map[string]bool{}
	total := 0
	groups := 0
	var recycleID k.UUID
	if db.Content != nil && db.Content.Meta != nil {
		recycleID = db.Content.Meta.RecycleBinUUID
	}
	var walk func([]k.Group, string, int, bool) error
	walk = func(list []k.Group, path string, depth int, inTrash bool) error {
		if depth > 16 {
			return ErrTransfer
		}
		for _, group := range list {
			isTrash := inTrash || (!recycleID.IsZero() && group.UUID == recycleID)
			groups++
			if groups > 65536 {
				return ErrTransfer
			}
			current := group.Name
			if path != "" {
				current = path + "/" + current
			}
			for _, item := range group.Entries {
				if len(entries) >= w.MaxTransferEntries || len(item.Values) > 64 {
					return ErrTransfer
				}
				e, otp, _, err := decodeKDBXEntry(item, current, group.Notes, "")
				if err != nil {
					return err
				}
				if isTrash {
					if e.TrashedAt == 0 {
						e.TrashedAt = max(1, e.Updated)
					}
				} else {
					e.TrashedAt = 0 // Respect restore/move edits made by another KeePass client.
				}
				if err = set.attach(&e, item.Binaries); err != nil {
					return err
				}
				for _, history := range item.Histories {
					for _, historical := range history.Entries {
						if len(e.History) >= r.MaxHistorySnapshots || len(historical.Histories) != 0 {
							return ErrKDBXHistoryBudget
						}
						old, historicalOTP, legacyHistory, err := decodeKDBXEntry(historical, "", "", e.ID)
						if err != nil || old.Kind != e.Kind {
							return ErrTransfer
						}
						// Foreign login history can contain a historical OTP URI even
						// though login and TOTP are separate records in MyGo.
						if old.Kind == "login" && historicalOTP != "" {
							old.CustomFields = append(old.CustomFields, r.CustomField{Name: "旧版动态口令", Kind: "secret", Value: historicalOTP})
						}
						if err = set.attach(&old, historical.Binaries); err != nil {
							return err
						}
						if b, err := r.Encode(old); err != nil {
							return err
						} else {
							clear(b)
						}
						snap := old.Snapshot()
						if legacyHistory {
							snap.References = false
							snap.Links, snap.Attachments, snap.AttachmentNames = nil, nil, nil
						}
						e.History = append(e.History, snap)
					}
				}
				slices.SortStableFunc(e.History, func(a, b r.HistorySnapshot) int {
					if a.SavedAt > b.SavedAt {
						return -1
					}
					if a.SavedAt < b.SavedAt {
						return 1
					}
					return 0
				})
				if e.Kind == "login" && otp != "" {
					otpValue, err := otpservice.Parse(otp, e.Title, e.Login.Username)
					if err != nil {
						return err
					}
					extra := newEntry("totp")
					extra.Title = e.Title + " · TOTP"
					extra.TOTP = &otpValue
					extra.Archived, extra.TrashedAt = e.Archived, e.TrashedAt
					extra.TOTP.URL = e.Login.URL
					extra.Links = []string{e.ID}
					e.Links = append(e.Links, extra.ID)
					b, err := r.Encode(extra)
					if err != nil {
						return err
					}
					total += len(b)
					clear(b)
					if seen[extra.ID] {
						return ErrTransfer
					}
					seen[extra.ID] = true
					entries = append(entries, extra)
				}
				if seen[e.ID] {
					return ErrTransfer
				}
				seen[e.ID] = true
				b, err := r.Encode(e)
				if err != nil {
					return err
				}
				total += len(b)
				clear(b)
				if len(e.History) > 0 && len(b) > 768<<10 {
					return ErrKDBXHistoryBudget
				}
				if total > w.MaxTransfer-set.size || len(entries) >= w.MaxTransferEntries {
					return ErrTransfer
				}
				entries = append(entries, e)
			}
			if err := walk(group.Groups, current, depth+1, isTrash); err != nil {
				return err
			}
		}
		return nil
	}
	if db.Content == nil || db.Content.Root == nil {
		return nil, ErrTransfer
	}
	if err := walk(db.Content.Root.Groups, "", 0, false); err != nil {
		return nil, err
	}
	success = true
	return entries, nil
}

type kdbxAttachmentSet struct {
	db    *k.Database
	blobs *[]w.TransferBlob
	ids   map[k.BinaryReference]w.ID
	size  int
}

func (s *kdbxAttachmentSet) attach(e *r.Entry, refs []k.BinaryReference) error {
	if len(refs) == 0 {
		return nil
	}
	if s.blobs == nil {
		return ErrAttachments
	}
	if len(refs) > 1024 {
		return ErrTransfer
	}
	e.Attachments, e.AttachmentNames = nil, map[string]string{}
	for _, ref := range refs {
		if ref.Value.ID < 0 || len(ref.Name) == 0 || len(ref.Name) > 512 {
			return ErrTransfer
		}
		id, ok := s.ids[ref]
		if !ok {
			if len(*s.blobs) >= w.MaxTransferEntries {
				return ErrTransfer
			}
			bin := s.db.FindBinary(ref.Value.ID)
			if bin == nil {
				return ErrTransfer
			}
			data, err := kdbxBinaryBytes(bin, s.db.Header.IsKdbx4(), w.MaxTransfer-s.size-20)
			if err != nil {
				return err
			}
			if _, err = rand.Read(id[:]); err != nil {
				clear(data)
				return err
			}
			s.size += len(data) + 20
			s.ids[ref] = id
			*s.blobs = append(*s.blobs, w.TransferBlob{ID: id, Data: data})
		}
		key := hex.EncodeToString(id[:])
		if _, duplicate := e.AttachmentNames[key]; duplicate {
			return ErrTransfer
		}
		e.Attachments = append(e.Attachments, key)
		e.AttachmentNames[key] = ref.Name
	}
	return nil
}

func kdbxBinaryBytes(bin *k.Binary, raw bool, limit int) ([]byte, error) {
	if limit < 0 {
		return nil, ErrTransfer
	}
	if raw {
		if len(bin.Content) > limit {
			return nil, ErrTransfer
		}
		return bytes.Clone(bin.Content), nil
	}
	var input io.Reader = base64.NewDecoder(base64.StdEncoding, bytes.NewReader(bin.Content))
	if bin.Compressed.Bool && (bin.Protected == nil || !bin.Protected.Bool) {
		z, err := gzip.NewReader(input)
		if err != nil {
			return nil, ErrTransfer
		}
		defer z.Close()
		input = z
	}
	data, err := io.ReadAll(io.LimitReader(input, int64(limit)+1))
	if err != nil || len(data) > limit {
		clear(data)
		return nil, ErrTransfer
	}
	return data, nil
}

func decodeKDBXEntry(item k.Entry, current, groupNotes, fallbackID string) (r.Entry, string, bool, error) {
	var e r.Entry
	if len(item.Values) > 64 {
		return e, "", false, ErrTransfer
	}
	fields := map[string]string{}
	for _, value := range item.Values {
		if len(value.Key) > 1024 || len(value.Value.Content) > 1<<20 {
			return e, "", false, ErrTransfer
		}
		if _, duplicate := fields[value.Key]; duplicate {
			return e, "", false, ErrTransfer
		}
		fields[value.Key] = value.Value.Content
	}
	e = newEntry("login")
	if fallbackID != "" {
		e.ID = fallbackID
	} else if !item.UUID.IsZero() {
		e.ID = hex.EncodeToString(item.UUID[:])
	}
	native, legacyHistory := false, false
	if encoded, ok := fields[metadataKey]; ok {
		if len(encoded) > 1<<20 || jsonBudget([]byte(encoded)) != nil {
			return e, "", false, ErrTransfer
		}
		var meta kdbxMeta
		if err := json.Unmarshal([]byte(encoded), &meta, json.RejectUnknownMembers(true)); err != nil {
			return e, "", false, err
		}
		if meta.ID != e.ID {
			return e, "", false, ErrTransfer
		}
		e.Kind = meta.Kind
		e.Created, e.Updated, e.Used = meta.Created, meta.Updated, meta.Used
		e.Links = meta.Links // actual Binary references determine attachment ownership
		e.Archived, e.TrashedAt = meta.Archived, meta.TrashedAt
		native = true
		legacyHistory = meta.LegacyHistory
	}
	// Use current standard fields even for native exports; another KeePass
	// client may have edited them. Never let a hidden snapshot override edits.
	applyTime := func(w *kw.TimeWrapper, target *int64) {
		if w != nil && (!native || w.Time.Unix() != *target/1000) {
			*target = max(int64(0), w.Time.UnixMilli())
		}
	}
	applyTime(item.Times.CreationTime, &e.Created)
	applyTime(item.Times.LastModificationTime, &e.Updated)
	applyTime(item.Times.LastAccessTime, &e.Used)
	e.Title, e.Notes = fields["Title"], fields["Notes"]
	var tags []string
	for _, tag := range strings.FieldsFunc(item.Tags, func(c rune) bool { return c == ';' || c == ',' }) {
		tag = strings.TrimSpace(tag)
		if strings.EqualFold(tag, "Favorite") {
			e.Favorite = true
		} else if tag != "" {
			tags = append(tags, tag)
		}
	}

	switch e.Kind {
	case "login":
		e.Login = &r.Login{Username: fields["UserName"], Password: fields["Password"], URL: fields["URL"]}
	case "text":
		e.Text = &r.Text{Body: fields["Notes"]}
		e.Notes = fields["bei3mat6.Notes"]
	case "totp":
		v, err := otpservice.Parse(fields["otp"], e.Title, fields["UserName"])
		if err != nil {
			return e, "", false, err
		}
		v.URL = fields["URL"]
		v.IconURL = fields["bei3mat6.IconURL"]
		e.TOTP = &v
	case "card":
		e.Card = &r.Card{Issuer: fields["bei3mat6.Issuer"], Holder: fields["UserName"], Number: fields["bei3mat6.Number"], Expiry: fields["bei3mat6.Expiry"], CVV: fields["Password"]}
	case "phone":
		e.Phone = &r.Phone{Country: fields["bei3mat6.Country"], DialCode: fields["bei3mat6.DialCode"], Number: fields["UserName"], Carrier: fields["bei3mat6.Carrier"]}
	default:
		return e, "", false, ErrTransfer
	}
	consumed := map[string]bool{"Title": true, "Notes": true, metadataKey: true}
	var names []string
	switch e.Kind {
	case "login":
		names = []string{"UserName", "Password", "URL", "otp"}
	case "text":
		names = []string{"bei3mat6.Notes"}
	case "totp":
		names = []string{"otp", "URL", "bei3mat6.IconURL"}
		if fields["UserName"] == e.TOTP.Account {
			consumed["UserName"] = true
		}
	case "card":
		names = []string{"UserName", "Password", "bei3mat6.Issuer", "bei3mat6.Number", "bei3mat6.Expiry"}
	case "phone":
		names = []string{"UserName", "bei3mat6.Country", "bei3mat6.DialCode", "bei3mat6.Carrier"}
	}
	for _, name := range names {
		consumed[name] = true
	}
	for _, value := range item.Values {
		if consumed[value.Key] || value.Value.Content == "" {
			continue
		}
		if value.Value.Protected.Bool {
			e.CustomFields = append(e.CustomFields, r.CustomField{Name: value.Key, Kind: "secret", Value: value.Value.Content})
		} else {
			e.Notes += "\n[" + value.Key + "] " + value.Value.Content
		}
	}
	if current != "" && (!native || (current != "bei3mat6" && current != "bei3mat6/Recycle Bin")) {
		e.Notes += "\n[KeePass group] " + current
	}
	if groupNotes != "" {
		e.Notes += "\n[KeePass group notes] " + groupNotes
	}
	if len(tags) > 0 {
		e.Notes += "\n[KeePass tags] " + strings.Join(tags, ";")
	}
	return e, fields["otp"], legacyHistory, nil
}

// Diagnostic is deliberately independent of attacker-supplied XML/CSV values.
// Only these fixed messages can cross the sandbox failure channel.
func Diagnostic(err error) string {
	if errors.Is(err, ErrOnePuxVersion) {
		return "1PUX 版本不支持或版本信息无效；本次未导入任何数据"
	}
	if errors.Is(err, ErrKDBXHistoryBudget) {
		return "KDBX 历史超过每条 10 版或条目字节预算；本次未导入任何数据"
	}
	if errors.Is(err, ErrAttachments) {
		return "文件含内嵌附件，当前条目交换未导入任何数据；请在来源程序处理附件后重试"
	}
	if errors.Is(err, errBitwardenItemType) {
		return "Bitwarden 文件含不支持的资料类型（如身份或 SSH 密钥）；本次未导入任何数据"
	}
	if errors.Is(err, ErrKDFBudget) {
		return "KDBX 的 KDF 参数超出预算或不受支持，未开始密钥派生"
	}
	return "格式、密码、文件完整性或资源预算校验失败；未输出部分结果"
}
