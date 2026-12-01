package transfercodec

import (
	json "encoding/json/v2"
	"path"
	"strings"

	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	w "bei3mat6.mygo/internal/workerwire"
)

type protonPassExport struct {
	Vaults map[string]struct {
		Name  string `json:"name"`
		Items []struct {
			State int `json:"state"` // 1=active, 2=trashed
			Data  struct {
				Metadata struct {
					Name string `json:"name"`
					Note string `json:"note"`
				} `json:"metadata"`
				Type    string `json:"type"`
				Content struct {
					ItemEmail      string   `json:"itemEmail"`
					ItemUsername   string   `json:"itemUsername"`
					LegacyUsername string   `json:"username"`
					Password       string   `json:"password"`
					URLs           []string `json:"urls"`
					TotpURI        string   `json:"totpUri"`
					CardholderName string   `json:"cardholderName"`
					Number         string   `json:"number"`
					ExpirationDate string   `json:"expirationDate"`
					Verification   string   `json:"verificationNumber"`
					PIN            string   `json:"pin"`
				} `json:"content"`
				ExtraFields []struct {
					FieldName string `json:"fieldName"`
					Type      string `json:"type"`
					Data      struct {
						Content string `json:"content"`
						TotpURI string `json:"totpUri"`
					} `json:"data"`
				} `json:"extraFields"`
			} `json:"data"`
		} `json:"items"`
	} `json:"vaults"`
}

func importProtonPass(input []byte) ([]r.Entry, error) {
	raw := input
	if len(input) >= 2 && input[0] == 'P' && input[1] == 'K' {
		var err error
		raw, err = readZipMember(input, func(name string) (bool, error) {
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
	var doc protonPassExport
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Vaults) == 0 {
		return nil, ErrTransfer
	}
	var entries []r.Entry
	for _, vault := range doc.Vaults {
		vaultTag := strings.TrimSpace(vault.Name)
		for _, item := range vault.Items {
			var e r.Entry
			switch strings.ToLower(item.Data.Type) {
			case "note":
				e = newEntry("text")
				e.Text = &r.Text{Body: item.Data.Metadata.Note}
			case "creditcard":
				e = newEntry("card")
				e.Card = &r.Card{
					Holder: item.Data.Content.CardholderName,
					Number: item.Data.Content.Number,
					Expiry: item.Data.Content.ExpirationDate,
					CVV:    item.Data.Content.Verification,
				}
				e.Notes = item.Data.Metadata.Note
			default:
				e = newEntry("login")
				user := item.Data.Content.ItemUsername
				if user == "" {
					user = item.Data.Content.ItemEmail
				}
				if user == "" {
					user = item.Data.Content.LegacyUsername
				}
				e.Login = &r.Login{
					Username: user,
					Password: item.Data.Content.Password,
				}
				for _, u := range item.Data.Content.URLs {
					u = strings.TrimSpace(u)
					if u == "" {
						continue
					}
					if e.Login.URL == "" {
						e.Login.URL = u
					} else if u != e.Login.URL && len(e.URLs) < 32 {
						e.URLs = append(e.URLs, r.URLRule{Value: u, Match: "base_domain"})
					}
				}
				e.Notes = item.Data.Metadata.Note
			}
			e.Title = strings.TrimSpace(item.Data.Metadata.Name)
			if e.Title == "" {
				e.Title = "未命名 Proton Pass 条目"
			}
			if vaultTag != "" && len(vaultTag) <= 64 {
				e.Tags = append(e.Tags, vaultTag)
			}
			if item.State == 2 {
				e.TrashedAt = e.Updated
			}
			totpRaw := strings.TrimSpace(item.Data.Content.TotpURI)
			for _, ef := range item.Data.ExtraFields {
				if ef.Type == "totp" && ef.Data.TotpURI != "" && totpRaw == "" {
					totpRaw = ef.Data.TotpURI
					continue
				}
				name := strings.TrimSpace(ef.FieldName)
				if name == "" || len(name) > 128 || len(e.CustomFields) >= 64 {
					continue
				}
				kind := "text"
				if strings.EqualFold(ef.Type, "hidden") {
					kind = "secret"
				}
				e.CustomFields = append(e.CustomFields, r.CustomField{Name: name, Kind: kind, Value: ef.Data.Content})
			}
			if pin := item.Data.Content.PIN; e.Card != nil && pin != "" {
				if len(e.CustomFields) >= 64 {
					return nil, ErrTransfer
				}
				e.CustomFields = append(e.CustomFields, r.CustomField{Name: "PIN", Kind: "secret", Value: pin})
			}
			if totpRaw != "" && e.Kind == "login" {
				tv, err := otpservice.Parse(totpRaw, e.Title, e.Login.Username)
				if err != nil {
					if len(e.CustomFields) < 64 {
						e.CustomFields = append(e.CustomFields, r.CustomField{Name: "未解析的 TOTP", Kind: "secret", Value: totpRaw})
					}
				} else {
					extra := newEntry("totp")
					extra.Title = e.Title + " · TOTP"
					extra.TOTP = &tv
					extra.Links = []string{e.ID}
					if _, err := r.Encode(extra); err != nil {
						return nil, err
					}
					e.Links = append(e.Links, extra.ID)
					entries = append(entries, extra)
				}
			}
			if _, err := r.Encode(e); err != nil {
				return nil, err
			}
			entries = append(entries, e)
			if len(entries) > w.MaxTransferEntries {
				return nil, ErrTransfer
			}
		}
	}
	return entries, nil
}
