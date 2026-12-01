package transfercodec

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"io"
	"math"
	"path"
	"strings"
	"unicode/utf8"

	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	w "bei3mat6.mygo/internal/workerwire"
)

const (
	maxZipEntries           = 1024
	maxZipUncompressedBytes = 64 << 20
)

func readZipMember(data []byte, selectMember func(name string) (bool, error)) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(zr.File) > maxZipEntries {
		return nil, ErrTransfer
	}
	var total uint64
	var matched *zip.File
	matchCount := 0
	for _, f := range zr.File {
		if strings.Contains(f.Name, ":") {
			return nil, ErrTransfer
		}
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			return nil, ErrTransfer
		}
		if f.UncompressedSize64 > maxZipUncompressedBytes || total+f.UncompressedSize64 > maxZipUncompressedBytes {
			return nil, ErrTransfer
		}
		total += f.UncompressedSize64
		if f.FileInfo().IsDir() {
			continue
		}
		match, err := selectMember(clean)
		if err != nil {
			return nil, err
		}
		if match {
			matched = f
			matchCount++
		}
	}
	if matchCount != 1 || matched == nil {
		return nil, ErrTransfer
	}
	rc, err := matched.Open()
	if err != nil {
		return nil, ErrTransfer
	}
	b, err := io.ReadAll(io.LimitReader(rc, maxZipUncompressedBytes+1))
	rc.Close()
	if err != nil || len(b) > maxZipUncompressedBytes {
		clear(b)
		return nil, ErrTransfer
	}
	return b, nil
}

type onePuxData struct {
	Accounts []struct {
		Vaults []struct {
			Items []onePuxItem `json:"items"`
		} `json:"vaults"`
	} `json:"accounts"`
}

type onePuxFile struct {
	ID   string  `json:"documentId"`
	Name string  `json:"fileName"`
	Size *uint64 `json:"decryptedSize"`
}

type onePuxItem struct {
	Category  string `json:"categoryUuid"`
	State     string `json:"state"`
	Favorite  int    `json:"favIndex"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
	Overview  struct {
		Title string   `json:"title"`
		URL   string   `json:"url"`
		Tags  []string `json:"tags"`
		URLs  []struct {
			URL string `json:"url"`
		} `json:"urls"`
	} `json:"overview"`
	Details struct {
		Notes       string           `json:"notesPlain"`
		Password    string           `json:"password"`
		Document    *onePuxFile      `json:"documentAttributes"`
		History     []jsontext.Value `json:"passwordHistory"`
		LoginFields []struct {
			Value       string `json:"value"`
			Name        string `json:"name"`
			Designation string `json:"designation"`
			FieldType   string `json:"fieldType"`
			Type        string `json:"type"`
			Guarded     bool   `json:"guarded"`
		} `json:"loginFields"`
		Sections []struct {
			Fields []struct {
				Title   string                    `json:"title"`
				Guarded bool                      `json:"guarded"`
				Value   map[string]jsontext.Value `json:"value"`
			} `json:"fields"`
		} `json:"sections"`
	} `json:"details"`
	File *struct {
		Attrs onePuxFile `json:"attrs"`
		Path  string     `json:"path"`
	} `json:"file"`
}

type onePuxArchive struct {
	files       map[string]*zip.File
	budget      int
	blobs       []w.TransferBlob
	resolved    map[string]w.ID
	unversioned bool
}

func openOnePuxArchive(input []byte) (*onePuxArchive, []byte, error) {
	a := &onePuxArchive{files: map[string]*zip.File{}, budget: w.MaxTransfer, resolved: map[string]w.ID{}}
	// Keep the existing internal export.data-only input usable; it has no originals.
	if !bytes.HasPrefix(input, []byte("PK")) {
		return a, input, nil
	}
	z, err := zip.NewReader(bytes.NewReader(input), int64(len(input)))
	if err != nil || len(z.File) > maxZipEntries {
		return nil, nil, ErrTransfer
	}
	var total uint64
	seen := map[string]bool{}
	for _, f := range z.File {
		name := strings.TrimSuffix(f.Name, "/")
		if name == "" || strings.ContainsAny(f.Name, "\\:\x00") || name != path.Clean(name) || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || seen[name] {
			return nil, nil, ErrTransfer
		}
		seen[name] = true
		if f.UncompressedSize64 > maxZipUncompressedBytes-total {
			return nil, nil, ErrTransfer
		}
		total += f.UncompressedSize64
		if f.FileInfo().IsDir() {
			continue
		}
		if !f.Mode().IsRegular() {
			return nil, nil, ErrTransfer
		}
		a.files[name] = f
	}
	if attrs := a.files["export.attributes"]; attrs != nil {
		if attrs.UncompressedSize64 > 64<<10 {
			return nil, nil, ErrTransfer
		}
		data, err := a.read(attrs)
		if err != nil {
			return nil, nil, err
		}
		var header struct {
			Version int `json:"version"`
		}
		err = json.Unmarshal(data, &header)
		clear(data)
		if err != nil || header.Version != 3 {
			return nil, nil, ErrOnePuxVersion
		}
	} else {
		// Older data-only fixtures are still accepted by the established importer.
		a.unversioned = true
	}
	raw, err := a.read(a.files["export.data"])
	if err != nil {
		return nil, nil, err
	}
	return a, raw, nil
}

func (a *onePuxArchive) read(f *zip.File) ([]byte, error) {
	if f == nil || a.budget < 0 || f.UncompressedSize64 > uint64(a.budget) {
		return nil, ErrTransfer
	}
	rd, err := f.Open()
	if err != nil {
		return nil, ErrTransfer
	}
	defer rd.Close()
	data, err := io.ReadAll(io.LimitReader(rd, int64(f.UncompressedSize64)+1))
	if err != nil || uint64(len(data)) != f.UncompressedSize64 {
		clear(data)
		return nil, ErrTransfer
	}
	a.budget -= len(data)
	return data, nil
}

func validDocumentID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func (a *onePuxArchive) attachment(e *r.Entry, f onePuxFile, exactPath string, report *w.OnePuxReport) error {
	report.DeclaredFiles++
	if !validDocumentID(f.ID) || len(f.Name) == 0 || len(f.Name) > 512 || !utf8.ValidString(f.Name) {
		report.Unsupported++
		return nil
	}
	two, three := "files/"+f.ID+"__"+f.Name, "files/"+f.ID+"___"+f.Name
	if exactPath != "" && exactPath != two && exactPath != three {
		return ErrTransfer
	}
	name := two
	member := a.files[two]
	if a.files[three] != nil {
		if member != nil {
			return ErrTransfer
		}
		name, member = three, a.files[three]
	}
	if member != nil && exactPath != "" && name != exactPath {
		return ErrTransfer
	}
	if member == nil {
		report.MissingFiles++
		return nil
	}
	if f.Size != nil && *f.Size != member.UncompressedSize64 {
		return ErrTransfer
	}
	id, ok := a.resolved[name]
	if !ok {
		if len(a.blobs) >= w.MaxTransferEntries {
			return ErrTransfer
		}
		data, err := a.read(member)
		if err != nil {
			return err
		}
		if _, err = rand.Read(id[:]); err != nil {
			clear(data)
			return err
		}
		a.resolved[name] = id
		a.blobs = append(a.blobs, w.TransferBlob{ID: id, Data: data})
	}
	key := hex.EncodeToString(id[:])
	if e.AttachmentNames == nil {
		e.AttachmentNames = map[string]string{}
	}
	if _, ok := e.AttachmentNames[key]; !ok {
		if len(e.Attachments) >= 1024 {
			return ErrTransfer
		}
		e.Attachments = append(e.Attachments, key)
		e.AttachmentNames[key] = f.Name
	}
	return nil
}

func stringValue(raw jsontext.Value) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func addOnePuxField(e *r.Entry, name, kind, value string, report *w.OnePuxReport) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		name = fmt.Sprintf("字段 %d", len(e.CustomFields)+1)
	}
	if len(name) > 128 || len(value) > 65536 || len(e.CustomFields) >= 64 {
		report.Unsupported++
		return false
	}
	e.CustomFields = append(e.CustomFields, r.CustomField{Name: name, Kind: kind, Value: value})
	return true
}

func parseOnePux(input []byte) ([]r.Entry, []w.TransferBlob, w.OnePuxReport, error) {
	var report w.OnePuxReport
	a, raw, err := openOnePuxArchive(input)
	if err != nil {
		return nil, nil, report, err
	}
	if a.unversioned || !bytes.HasPrefix(input, []byte("PK")) {
		report.Unversioned = 1
	}
	if bytes.HasPrefix(input, []byte("PK")) {
		defer clear(raw)
	}
	success := false
	defer func() {
		if !success {
			for _, b := range a.blobs {
				clear(b.Data)
			}
		}
	}()
	var doc onePuxData
	if len(raw) > w.MaxTransfer || jsonBudget(raw) != nil || json.Unmarshal(raw, &doc) != nil || doc.Accounts == nil {
		return nil, nil, report, ErrTransfer
	}
	var entries []r.Entry
	total := 0
	save := func(e r.Entry) error {
		b, err := r.Encode(e)
		if err != nil {
			return err
		}
		total += len(b) + 1
		clear(b)
		if len(entries) >= w.MaxTransferEntries || total > w.MaxTransfer {
			return ErrTransfer
		}
		entries = append(entries, e)
		return nil
	}
	for _, acc := range doc.Accounts {
		for _, vault := range acc.Vaults {
			for _, item := range vault.Items {
				var e r.Entry
				kind := "text"
				switch item.Category {
				case "001", "005", "":
					kind = "login"
				case "002":
					kind = "card"
				case "003", "006":
				default:
					report.DowngradedItems++
				}
				e = newEntry(kind)
				created, updated := item.CreatedAt, item.UpdatedAt
				if created < 0 || created > math.MaxInt64/1000 {
					report.Unsupported++
					created = 0
				}
				if updated < 0 || updated > math.MaxInt64/1000 {
					report.Unsupported++
					updated = 0
				}
				if created != 0 || updated != 0 {
					if created == 0 {
						created = updated
					}
					if updated != 0 && updated < created {
						report.Unsupported++
					}
					e.Created, e.Updated = created*1000, max(created, updated)*1000
				}
				e.Title = strings.TrimSpace(item.Overview.Title)
				if e.Title == "" {
					e.Title = "未命名 1Password 条目"
				}
				if len(e.Title) > 1024 {
					return nil, nil, report, ErrTransfer
				}
				e.Favorite = item.Favorite > 0
				e.Archived = strings.EqualFold(item.State, "archived")
				if strings.EqualFold(item.State, "trashed") || strings.EqualFold(item.State, "deleted") {
					e.TrashedAt = e.Updated
				}
				switch kind {
				case "login":
					e.Login = &r.Login{URL: strings.TrimSpace(item.Overview.URL), Password: item.Details.Password}
					e.Notes = item.Details.Notes
				case "card":
					e.Card = &r.Card{}
					e.Notes = item.Details.Notes
				default:
					e.Text = &r.Text{Body: item.Details.Notes}
				}
				if e.Login == nil && item.Details.Password != "" {
					addOnePuxField(&e, "密码", "secret", item.Details.Password, &report)
				}
				report.History += uint32(len(item.Details.History))
				for _, tag := range item.Overview.Tags {
					tag = strings.TrimSpace(tag)
					if tag == "" || containsStr(e.Tags, tag) {
						continue
					}
					if len(tag) > 64 || len(e.Tags) >= 64 {
						report.Unsupported++
						continue
					}
					e.Tags = append(e.Tags, tag)
				}
				if item.Details.Document != nil {
					if err = a.attachment(&e, *item.Details.Document, "", &report); err != nil {
						return nil, nil, report, err
					}
				}
				if item.File != nil {
					if err = a.attachment(&e, item.File.Attrs, item.File.Path, &report); err != nil {
						return nil, nil, report, err
					}
				}
				for _, lf := range item.Details.LoginFields {
					protected := lf.Guarded || strings.EqualFold(lf.FieldType, "P") || strings.EqualFold(lf.Type, "P") || strings.EqualFold(lf.Designation, "password")
					switch {
					case lf.Value == "":
						continue
					case e.Login != nil && strings.EqualFold(lf.Designation, "username") && e.Login.Username == "" && !protected:
						e.Login.Username = lf.Value
					case e.Login != nil && strings.EqualFold(lf.Designation, "password") && (e.Login.Password == "" || e.Login.Password == lf.Value):
						e.Login.Password = lf.Value
					case protected:
						addOnePuxField(&e, lf.Name, "secret", lf.Value, &report)
					default:
						addOnePuxField(&e, lf.Name, "text", lf.Value, &report)
					}
				}
				if e.Login != nil {
					var seen []string
					for _, u := range item.Overview.URLs {
						val := strings.TrimSpace(u.URL)
						if val == "" || val == e.Login.URL || containsStr(seen, val) {
							continue
						}
						if e.Login.URL == "" {
							e.Login.URL = val
							continue
						}
						if len(e.URLs) >= 32 || len(val) > 2048 {
							report.Unsupported++
							continue
						}
						e.URLs = append(e.URLs, r.URLRule{Value: val})
						seen = append(seen, val)
					}
				}
				for _, sec := range item.Details.Sections {
					for _, f := range sec.Fields {
						if len(f.Value) != 1 {
							if len(f.Value) > 1 {
								report.Unsupported++
							}
							continue
						}
						for key, raw := range f.Value {
							value := stringValue(raw)
							switch {
							case key == "file":
								var file onePuxFile
								if json.Unmarshal(raw, &file) != nil {
									report.DeclaredFiles++
									report.Unsupported++
									continue
								}
								if err = a.attachment(&e, file, "", &report); err != nil {
									return nil, nil, report, err
								}
							case key == "totp" && value != "" && e.Login != nil && len(e.Links) == 0:
								tv, x := otpservice.Parse(value, e.Title, e.Login.Username)
								if x != nil {
									if addOnePuxField(&e, f.Title, "secret", value, &report) {
										report.Reformatted++
									}
									continue
								}
								extra := newEntry("totp")
								extra.Title = e.Title
								if len(extra.Title)+len(" · TOTP") <= 1024 {
									extra.Title += " · TOTP"
								}
								extra.TOTP = &tv
								extra.Links = []string{e.ID}
								extra.Archived, extra.TrashedAt = e.Archived, e.TrashedAt
								if err = save(extra); err != nil {
									return nil, nil, report, err
								}
								e.Links = append(e.Links, extra.ID)
							case key == "passkey":
								report.Unsupported++
							case key == "creditCardNumber" && value != "" && e.Card != nil && e.Card.Number == "":
								e.Card.Number = value
							case key == "concealed" && value != "" && e.Card != nil && e.Card.CVV == "" && (strings.EqualFold(f.Title, "CVV") || strings.EqualFold(f.Title, "verification number")):
								e.Card.CVV = value
							case key == "concealed" || key == "totp" || key == "creditCardNumber" || f.Guarded:
								reformatted := value == "" && len(raw) > 0 && raw[0] != '"' && string(raw) != "null"
								if reformatted {
									value = string(raw)
								}
								if addOnePuxField(&e, f.Title, "secret", value, &report) && reformatted {
									report.Reformatted++
								}
							case key == "string" || key == "url":
								k := "text"
								if key == "url" {
									k = "url"
								}
								addOnePuxField(&e, f.Title, k, value, &report)
							case key == "phone" || key == "email" || key == "date" || key == "monthYear" || key == "menu" || key == "address" || key == "creditCardType":
								if value == "" && len(raw) > 0 && raw[0] != '"' && string(raw) != "null" {
									value = string(raw)
								}
								if value != "" && addOnePuxField(&e, f.Title, "text", value, &report) {
									report.Reformatted++
								}
							default:
								report.Unsupported++ // Do not project unfamiliar potentially sensitive types as ordinary text.
							}
						}
					}
				}
				if err = save(e); err != nil {
					return nil, nil, report, err
				}
			}
		}
	}
	success = true
	return entries, a.blobs, report, nil
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
