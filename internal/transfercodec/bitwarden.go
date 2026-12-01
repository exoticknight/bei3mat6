package transfercodec

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"path"
	"slices"
	"strings"

	"bei3mat6.mygo/internal/otpservice"
	"bei3mat6.mygo/internal/qrotp"
	r "bei3mat6.mygo/internal/recordcodec"
	w "bei3mat6.mygo/internal/workerwire"
)

var errBitwardenItemType = errors.New("unsupported Bitwarden item type")

type bitwardenFullExport struct {
	Encrypted bool `json:"encrypted"`
	Folders   []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
	Items []bitwardenFullItem `json:"items"`
}

type bitwardenFullItem struct {
	Type        int    `json:"type"`
	FolderID    string `json:"folderId,omitempty"`
	Name        string `json:"name"`
	Notes       string `json:"notes,omitempty"`
	Favorite    bool   `json:"favorite,omitempty"`
	DeletedDate string `json:"deletedDate,omitempty"`
	Login       *struct {
		Username string `json:"username,omitempty"`
		Password string `json:"password,omitempty"`
		Totp     string `json:"totp,omitempty"`
		Uris     []struct {
			Match *int   `json:"match,omitempty"`
			URI   string `json:"uri"`
		} `json:"uris,omitempty"`
	} `json:"login,omitzero"`
	Card *struct {
		CardholderName string `json:"cardholderName,omitempty"`
		Brand          string `json:"brand,omitempty"`
		Number         string `json:"number,omitempty"`
		ExpMonth       string `json:"expMonth,omitempty"`
		ExpYear        string `json:"expYear,omitempty"`
		Code           string `json:"code,omitempty"`
	} `json:"card,omitzero"`
	Fields []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Type  int    `json:"type"`
	} `json:"fields,omitempty"`
	Attachments []any `json:"attachments,omitempty"`
}

func bwMatchToRule(m *int) string {
	if m == nil {
		return ""
	}
	switch *m {
	case 0:
		return "base_domain"
	case 1:
		return "host"
	case 2:
		return "starts_with"
	case 3:
		return "exact"
	case 5:
		return "never"
	default:
		return ""
	}
}

func ruleToBWMatch(mode string) *int {
	v := 5 // an absent/unsupported rule must not widen matching in Bitwarden
	switch mode {
	case "base_domain":
		v = 0
	case "host":
		v = 1
	case "starts_with":
		v = 2
	case "exact":
		v = 3
	case "never":
		v = 5
	}
	return &v
}

func importBitwardenAny(input []byte) ([]r.Entry, error) {
	raw := input
	if len(input) >= 2 && input[0] == 'P' && input[1] == 'K' {
		var err error
		raw, err = readZipMember(input, func(name string) (bool, error) {
			// The official ZIP writes files under attachments/<item ID>/
			// without adding attachment descriptors to data.json.
			for dir := range strings.SplitSeq(path.Dir(name), "/") {
				if strings.EqualFold(dir, "attachments") {
					return false, ErrAttachments
				}
			}
			return strings.EqualFold(path.Base(name), "data.json"), nil
		})
		if err != nil {
			return nil, err
		}
		defer clear(raw)
	}
	if len(raw) > 64<<20 || jsonBudget(raw) != nil {
		return nil, ErrTransfer
	}
	var doc bitwardenFullExport
	if err := json.Unmarshal(raw, &doc, json.MatchCaseInsensitiveNames(true)); err != nil || doc.Encrypted || doc.Items == nil {
		return nil, ErrTransfer
	}
	folderName := map[string]string{}
	for _, fl := range doc.Folders {
		if fl.ID != "" && strings.TrimSpace(fl.Name) != "" {
			folderName[fl.ID] = strings.TrimSpace(fl.Name)
		}
	}
	var entries []r.Entry
	for _, item := range doc.Items {
		if len(item.Attachments) > 0 {
			return nil, ErrAttachments
		}
		e := newEntry("login")
		e.Title, e.Notes, e.Favorite = item.Name, item.Notes, item.Favorite
		if item.FolderID != "" {
			if tag := folderName[item.FolderID]; tag != "" && len(tag) <= 64 {
				e.Tags = append(e.Tags, tag)
			}
		}
		if strings.TrimSpace(item.DeletedDate) != "" {
			e.TrashedAt = e.Updated
		}
		switch item.Type {
		case 1:
			if item.Login == nil {
				return nil, ErrTransfer
			}
			e.Login = &r.Login{Username: item.Login.Username, Password: item.Login.Password}
			for i, u := range item.Login.Uris {
				val := strings.TrimSpace(u.URI)
				if val == "" {
					continue
				}
				if e.Login.URL == "" {
					e.Login.URL = val
				}
				// A leading launch-only URI is already represented by Login.URL.
				// This also allows an export with 32 explicit rules plus that URI.
				if i == 0 && len(item.Login.Uris) == 33 && bwMatchToRule(u.Match) == "never" {
					continue
				}
				if len(e.URLs) >= 32 {
					return nil, ErrTransfer
				}
				e.URLs = append(e.URLs, r.URLRule{Value: val, Match: bwMatchToRule(u.Match)})
			}
		case 2:
			e.Kind = "text"
			e.Text = &r.Text{Body: item.Notes}
			e.Notes = ""
		case 3:
			if item.Card == nil {
				return nil, ErrTransfer
			}
			v := item.Card
			e.Kind = "card"
			expiry := ""
			if v.ExpMonth != "" || v.ExpYear != "" {
				expiry = v.ExpMonth + "/" + v.ExpYear
			}
			e.Card = &r.Card{Issuer: v.Brand, Holder: v.CardholderName, Number: v.Number, Expiry: expiry, CVV: v.Code}
		default:
			return nil, errBitwardenItemType
		}
		for _, field := range item.Fields {
			name := strings.TrimSpace(field.Name)
			if name == "" || len(name) > 128 || len(e.CustomFields) >= 64 {
				continue
			}
			kind := "text"
			val := field.Value
			switch field.Type {
			case 1:
				kind = "secret"
			case 2:
				kind = "boolean"
				if val != "true" && val != "false" {
					val = ""
				}
			}
			e.CustomFields = append(e.CustomFields, r.CustomField{Name: name, Kind: kind, Value: val})
		}
		if _, err := r.Encode(e); err != nil {
			return nil, err
		}
		if item.Type == 1 && item.Login.Totp != "" {
			value, err := otpservice.Parse(item.Login.Totp, e.Title, e.Login.Username)
			if err != nil {
				return nil, err
			}
			extra := newEntry("totp")
			extra.Title = e.Title + " · TOTP"
			extra.TOTP = &value
			extra.Links = []string{e.ID}
			e.Links = append(e.Links, extra.ID)
			if _, err := r.Encode(extra); err != nil {
				return nil, err
			}
			entries = append(entries, extra)
		}
		if len(entries) >= w.MaxTransferEntries {
			return nil, ErrTransfer
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func exportBitwardenJSON(entries []r.Entry) ([]byte, error) {
	totpByID := map[string]r.TOTP{}
	for _, e := range entries {
		if e.Kind == "totp" && e.TOTP != nil {
			totpByID[e.ID] = *e.TOTP
		}
	}
	// Pre-identify TOTP entries that will be embedded into a linked login item so we
	// don't emit duplicate standalone items on roundtrip.
	embeddedTOTP := map[string]bool{}
	for _, e := range entries {
		if e.Kind == "login" {
			for _, lid := range e.Links {
				if _, ok := totpByID[lid]; ok {
					embeddedTOTP[lid] = true
					break
				}
			}
		}
	}
	folderIDByName := map[string]string{}
	out := bitwardenFullExport{
		Encrypted: false,
		Items:     make([]bitwardenFullItem, 0, len(entries)),
	}
	ensureFolder := func(name string) string {
		if id, ok := folderIDByName[name]; ok {
			return id
		}
		id := "folder-" + name
		folderIDByName[name] = id
		out.Folders = append(out.Folders, struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}{ID: id, Name: name})
		return id
	}
	for _, e := range entries {
		if e.Kind == "totp" && embeddedTOTP[e.ID] {
			continue
		}
		item := bitwardenFullItem{
			Name:     e.Title,
			Notes:    e.Notes,
			Favorite: e.Favorite,
		}
		if len(e.Tags) > 0 && strings.TrimSpace(e.Tags[0]) != "" {
			item.FolderID = ensureFolder(strings.TrimSpace(e.Tags[0]))
		}
		if e.TrashedAt > 0 {
			item.DeletedDate = "1970-01-01T00:00:00Z"
		}
		for _, cf := range e.CustomFields {
			ft := 0
			switch cf.Kind {
			case "secret":
				ft = 1
			case "boolean":
				ft = 2
			}
			item.Fields = append(item.Fields, struct {
				Name  string `json:"name"`
				Value string `json:"value"`
				Type  int    `json:"type"`
			}{Name: cf.Name, Value: cf.Value, Type: ft})
		}
		switch e.Kind {
		case "login":
			item.Type = 1
			login := &struct {
				Username string `json:"username,omitempty"`
				Password string `json:"password,omitempty"`
				Totp     string `json:"totp,omitempty"`
				Uris     []struct {
					Match *int   `json:"match,omitempty"`
					URI   string `json:"uri"`
				} `json:"uris,omitempty"`
			}{}
			if e.Login != nil {
				login.Username = e.Login.Username
				login.Password = e.Login.Password
				if e.Login.URL != "" && !slices.ContainsFunc(e.URLs, func(u r.URLRule) bool { return u.Value == e.Login.URL }) {
					login.Uris = append(login.Uris, struct {
						Match *int   `json:"match,omitempty"`
						URI   string `json:"uri"`
					}{Match: ruleToBWMatch("never"), URI: e.Login.URL})
				}
			}
			appendRule := func(u r.URLRule) {
				login.Uris = append(login.Uris, struct {
					Match *int   `json:"match,omitempty"`
					URI   string `json:"uri"`
				}{Match: ruleToBWMatch(u.Match), URI: u.Value})
			}
			for _, u := range e.URLs {
				if e.Login != nil && u.Value == e.Login.URL {
					appendRule(u)
				}
			}
			for _, u := range e.URLs {
				if e.Login == nil || u.Value != e.Login.URL {
					appendRule(u)
				}
			}
			for _, lid := range e.Links {
				if tv, ok := totpByID[lid]; ok {
					if uri, err := qrotp.BuildOTPAuthURI(tv); err == nil {
						login.Totp = uri
						break
					}
				}
			}
			item.Login = login
		case "text":
			item.Type = 2
			if e.Text != nil {
				item.Notes = e.Text.Body
			}
		case "card":
			item.Type = 3
			if e.Card != nil {
				expM, expY := "", ""
				if date, ok := r.ParseCardExpiry(e.Card.Expiry); ok {
					expM, expY = date.Format("01"), date.Format("2006")
				} else if e.Card.Expiry != "" {
					if item.Notes != "" {
						item.Notes += "\n"
					}
					item.Notes += "有效期：" + e.Card.Expiry
				}
				item.Card = &struct {
					CardholderName string `json:"cardholderName,omitempty"`
					Brand          string `json:"brand,omitempty"`
					Number         string `json:"number,omitempty"`
					ExpMonth       string `json:"expMonth,omitempty"`
					ExpYear        string `json:"expYear,omitempty"`
					Code           string `json:"code,omitempty"`
				}{
					CardholderName: e.Card.Holder,
					Brand:          e.Card.Issuer,
					Number:         e.Card.Number,
					ExpMonth:       expM,
					ExpYear:        expY,
					Code:           e.Card.CVV,
				}
			}
		case "totp":
			item.Type = 1
			uri, account := "", ""
			if e.TOTP != nil {
				uri, _ = qrotp.BuildOTPAuthURI(*e.TOTP)
				account = e.TOTP.Account
			}
			item.Login = &struct {
				Username string `json:"username,omitempty"`
				Password string `json:"password,omitempty"`
				Totp     string `json:"totp,omitempty"`
				Uris     []struct {
					Match *int   `json:"match,omitempty"`
					URI   string `json:"uri"`
				} `json:"uris,omitempty"`
			}{
				Username: account,
				Totp:     uri,
			}
		default:
			item.Type = 2
			if e.Phone != nil {
				item.Notes = strings.TrimSpace(e.Phone.Country+" "+e.Phone.DialCode+" "+e.Phone.Number+" "+e.Phone.Carrier) + "\n" + e.Notes
			}
		}
		out.Items = append(out.Items, item)
	}
	return json.Marshal(out, jsontext.WithIndent("  "))
}
