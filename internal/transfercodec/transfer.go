// Package transfercodec is linked only into the no-key parser executable.
package transfercodec

import (
	w "bei3mat6.mygo/internal/workerwire"
	"bytes"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"bei3mat6.mygo/internal/otpservice"
	"bei3mat6.mygo/internal/qrotp"
	r "bei3mat6.mygo/internal/recordcodec"
)

var ErrTransfer = errors.New("invalid or unsupported transfer data")
var ErrOnePuxVersion = errors.New("unsupported 1PUX version")
var columns = []string{"ID", "Type", "Title", "Username", "Password", "URL", "Notes", "Body", "Provider", "Account", "Secret", "Algorithm", "Digits", "Period", "IconURL", "Issuer", "Holder", "Number", "Expiry", "CVV", "Country", "DialCode", "Carrier", "Favorite", "Created", "Updated", "Used", "Links", "Attachments", "CSVProfile"}

func Convert(format string, password, input []byte) ([]byte, error) {
	if len(input) > 64<<20 {
		return nil, ErrTransfer
	}
	switch format {
	case "import-kdbx":
		entries, err := importKDBX(password, input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(entries)
	case "import-kdbx-bundle":
		var blobs []w.TransferBlob
		entries, err := readKDBX(password, input, &blobs)
		if err != nil {
			return nil, err
		}
		defer func() {
			for _, b := range blobs {
				clear(b.Data)
			}
		}()
		raw, err := json.Marshal(entries)
		defer clear(raw)
		if err != nil {
			return nil, err
		}
		return w.PackTransferBundle(raw, blobs)
	case "export-kdbx-refs":
		entries, err := DecodeEntries(input)
		if err != nil {
			return nil, err
		}
		e := w.Encoder{}
		seen := map[string]bool{}
		for _, entry := range entries {
			lists := [][]string{entry.Attachments}
			for _, h := range entry.History {
				lists = append(lists, h.Attachments)
			}
			for _, ids := range lists {
				for _, id := range ids {
					if seen[id] {
						continue
					}
					if len(seen) >= w.MaxTransferEntries {
						return nil, ErrTransfer
					}
					seen[id] = true
					var raw w.ID
					if _, err := hex.Decode(raw[:], []byte(id)); err != nil {
						return nil, ErrTransfer
					}
					e.ID(raw)
				}
			}
		}
		return e.Data, nil
	case "export-kdbx-bundle":
		raw, blobs, err := w.UnpackTransferBundle(input)
		if err != nil {
			return nil, err
		}
		entries, err := DecodeEntries(raw)
		if err != nil {
			return nil, err
		}
		return exportKDBXBundle(password, entries, blobs)
	case "export-kdbx":
		entries, err := DecodeEntries(input)
		if err != nil {
			return nil, err
		}
		return exportKDBX(password, entries)
	case "import-json":
		entries, err := DecodeEntries(input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(entries)
	case "import-csv", "import-browser-csv":
		entries, err := readCSV(input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(entries)
	case "import-1pux":
		entries, blobs, _, err := parseOnePux(input)
		defer func() {
			for _, b := range blobs {
				clear(b.Data)
			}
		}()
		if err != nil {
			return nil, err
		}
		if len(blobs) != 0 {
			return nil, ErrAttachments
		}
		return json.Marshal(entries)
	case "import-1pux-bundle":
		entries, blobs, report, err := parseOnePux(input)
		if err != nil {
			return nil, err
		}
		defer func() {
			for _, b := range blobs {
				clear(b.Data)
			}
		}()
		raw, err := json.Marshal(entries)
		defer clear(raw)
		if err != nil {
			return nil, err
		}
		return w.PackOnePux(raw, blobs, report)
	case "import-bitwarden":
		entries, err := importBitwardenAny(input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(entries)
	case "export-bitwarden":
		entries, err := DecodeEntries(input)
		if err != nil {
			return nil, err
		}
		return exportBitwardenJSON(entries)
	case "import-protonpass":
		entries, err := importProtonPass(input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(entries)
	case "import-qr-otpauth":
		totp, _, err := qrotp.DecodeOTPAuthFromImage(input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(totp)
	case "export-json":
		entries, err := DecodeEntries(input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(entries, jsontext.WithIndent("  "))
	case "export-csv":
		entries, err := DecodeEntries(input)
		if err != nil {
			return nil, err
		}
		return writeCSV(entries)
	}
	return nil, ErrTransfer
}
func jsonBudget(b []byte) error {
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		_, err := d.ReadToken()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrTransfer
		}
		depth := d.StackDepth()
		if depth > 16 {
			return ErrTransfer
		}
		if depth > 0 {
			k, n := d.StackIndex(depth)
			if k == '{' && n > 256 || k == '[' && n > w.MaxTransferEntries {
				return ErrTransfer
			}
		}
	}
}
func DecodeEntries(b []byte) ([]r.Entry, error) {
	if len(b) > 64<<20 || jsonBudget(b) != nil {
		return nil, ErrTransfer
	}
	var entries []r.Entry
	if len(bytes.TrimSpace(b)) > 0 && bytes.TrimSpace(b)[0] == '{' {
		return importBitwardenAny(b)
	}
	if json.Unmarshal(b, &entries, json.RejectUnknownMembers(true)) != nil || len(entries) > w.MaxTransferEntries {
		return nil, ErrTransfer
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if seen[e.ID] {
			return nil, ErrTransfer
		}
		seen[e.ID] = true
		if _, err := r.Encode(e); err != nil {
			return nil, err
		}
	}
	return entries, nil
}
func newEntry(kind string) r.Entry {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	now := time.Now().UnixMilli()
	return r.Entry{ID: hex.EncodeToString(id[:]), Kind: kind, Created: now, Updated: now}
}
func neutral(s string) string {
	if s != "" && (strings.ContainsRune("'=+-@", rune(s[0])) || s[0] <= 32) {
		return "'" + s
	}
	return s
}
func writeCSV(entries []r.Entry) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	if err := writer.Write(columns); err != nil {
		return nil, err
	}
	for _, e := range entries {
		row := map[string]string{"ID": e.ID, "Type": e.Kind, "Title": e.Title, "Notes": e.Notes, "Favorite": strconv.FormatBool(e.Favorite), "Created": strconv.FormatInt(e.Created, 10), "Updated": strconv.FormatInt(e.Updated, 10), "Used": strconv.FormatInt(e.Used, 10), "Links": strings.Join(e.Links, ";"), "Attachments": strings.Join(e.Attachments, ";"), "CSVProfile": "B3CSV1"}
		if v := e.Login; v != nil {
			row["Username"], row["Password"], row["URL"] = v.Username, v.Password, v.URL
		}
		if v := e.Text; v != nil {
			row["Body"] = v.Body
		}
		if v := e.TOTP; v != nil {
			row["Provider"], row["Account"], row["Secret"], row["Algorithm"], row["URL"], row["IconURL"] = v.Provider, v.Account, v.Secret, v.Algorithm, v.URL, v.IconURL
			row["Digits"], row["Period"] = strconv.FormatUint(uint64(v.Digits), 10), strconv.FormatUint(uint64(v.Period), 10)
		}
		if v := e.Card; v != nil {
			row["Issuer"], row["Holder"], row["Number"], row["Expiry"], row["CVV"] = v.Issuer, v.Holder, v.Number, v.Expiry, v.CVV
		}
		if v := e.Phone; v != nil {
			row["Country"], row["DialCode"], row["Number"], row["Carrier"] = v.Country, v.DialCode, v.Number, v.Carrier
		}
		record := make([]string, len(columns))
		for i, k := range columns {
			record[i] = neutral(row[k])
		}
		if err := writer.Write(record); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	if buffer.Len() > 64<<20 {
		return nil, ErrTransfer
	}
	return buffer.Bytes(), nil
}
func readCSV(b []byte) ([]r.Entry, error) {
	reader := csv.NewReader(csvReaderInput(bytes.TrimPrefix(b, []byte{239, 187, 191})))
	header, err := reader.Read()
	if err != nil || len(header) > 64 {
		return nil, ErrTransfer
	}
	aliases := map[string]string{"name": "Title", "user name": "Username", "user": "Username", "login name": "Username", "login_uri": "URL", "login_username": "Username", "login_password": "Password", "account": "Title", "type": "Type", "group": "Group", "web site": "URL", "comments": "Notes", "note": "Notes"}
	for _, c := range columns {
		aliases[strings.ToLower(c)] = c
	}
	native := false
	for _, h := range header {
		if strings.EqualFold(strings.TrimSpace(h), "CSVProfile") {
			native = true
		}
	}
	if !native {
		aliases["account"] = "Title"
	}
	seen := map[string]bool{}
	for i, h := range header {
		k := strings.TrimSpace(strings.ToLower(h))
		if value, ok := aliases[k]; ok {
			header[i] = value
		} else {
			header[i] = "Extra:" + h
		}
		if seen[header[i]] {
			return nil, ErrTransfer
		}
		seen[header[i]] = true
	}
	if !seen["Title"] && !seen["URL"] {
		return nil, ErrTransfer
	}
	var entries []r.Entry
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(entries) >= w.MaxTransferEntries {
			return nil, ErrTransfer
		}
		values := map[string]string{}
		for i, v := range row {
			values[header[i]] = v
		}
		if values["CSVProfile"] == "B3CSV1" {
			for k, v := range values {
				if strings.HasPrefix(v, "'") {
					values[k] = v[1:]
				}
			}
		}
		kind := values["Type"]
		if kind == "" {
			kind = "login"
		}
		e := newEntry(kind)
		if text := values["ID"]; text != "" {
			raw, err := hex.DecodeString(text)
			if err != nil || len(raw) != 16 {
				return nil, ErrTransfer
			}
			e.ID = text
		}
		e.Title, e.Notes = values["Title"], values["Notes"]
		if strings.TrimSpace(e.Title) == "" && values["URL"] != "" {
			if u, perr := url.Parse(strings.TrimSpace(values["URL"])); perr == nil && u.Hostname() != "" {
				e.Title = u.Hostname()
			} else {
				e.Title = values["URL"]
			}
		}
		for key, value := range values {
			if value != "" && (strings.HasPrefix(key, "Extra:") || key == "Group") {
				e.Notes += "\n[" + key + "] " + value
			}
		}
		if values["Favorite"] != "" {
			e.Favorite, err = strconv.ParseBool(values["Favorite"])
			if err != nil {
				return nil, err
			}
		}
		for key, target := range map[string]*int64{"Created": &e.Created, "Updated": &e.Updated, "Used": &e.Used} {
			if values[key] != "" {
				*target, err = strconv.ParseInt(values[key], 10, 64)
				if err != nil {
					return nil, err
				}
			}
		}
		if values["Links"] != "" {
			e.Links = strings.Split(values["Links"], ";")
		}
		if values["Attachments"] != "" {
			e.Attachments = strings.Split(values["Attachments"], ";")
		}
		switch kind {
		case "login":
			e.Login = &r.Login{Username: values["Username"], Password: values["Password"], URL: values["URL"]}
		case "text":
			e.Text = &r.Text{Body: values["Body"]}
		case "totp":
			digits, err := strconv.ParseUint(values["Digits"], 10, 32)
			if err != nil {
				return nil, err
			}
			period, err := strconv.ParseUint(values["Period"], 10, 32)
			if err != nil {
				return nil, err
			}
			e.TOTP = &r.TOTP{Provider: values["Provider"], Account: values["Account"], Secret: values["Secret"], Algorithm: values["Algorithm"], Digits: uint32(digits), Period: uint32(period), URL: values["URL"], IconURL: values["IconURL"]}
		case "card":
			e.Card = &r.Card{Issuer: values["Issuer"], Holder: values["Holder"], Number: values["Number"], Expiry: values["Expiry"], CVV: values["CVV"]}
		case "phone":
			e.Phone = &r.Phone{Country: values["Country"], DialCode: values["DialCode"], Number: values["Number"], Carrier: values["Carrier"]}
		default:
			return nil, ErrTransfer
		}
		if _, err = r.Encode(e); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

type bitwardenExport struct {
	Encrypted bool `json:"encrypted"`
	Items     []struct {
		Type     int    `json:"type"`
		Name     string `json:"name"`
		Notes    string `json:"notes"`
		Favorite bool   `json:"favorite"`
		Login    *struct {
			Username, Password, Totp string
			Uris                     []struct {
				URI string `json:"uri"`
			}
		} `json:"login"`
		Card        *struct{ CardholderName, Brand, Number, ExpMonth, ExpYear, Code string } `json:"card"`
		Fields      []struct{ Name, Value string }                                           `json:"fields"`
		Attachments []any                                                                    `json:"attachments"`
	} `json:"items"`
}

func readBitwarden(b []byte) ([]r.Entry, error) {
	var input bitwardenExport
	// Bitwarden uses camelCase members, unlike our canonical PascalCase schema.
	if err := json.Unmarshal(b, &input, json.MatchCaseInsensitiveNames(true)); err != nil || input.Encrypted || input.Items == nil {
		return nil, ErrTransfer
	}
	var entries []r.Entry
	for _, item := range input.Items {
		if len(item.Attachments) > 0 {
			return nil, ErrAttachments
		}
		e := newEntry("login")
		e.Title, e.Notes, e.Favorite = item.Name, item.Notes, item.Favorite
		switch item.Type {
		case 1:
			if item.Login == nil {
				return nil, ErrTransfer
			}

			e.Login = &r.Login{Username: item.Login.Username, Password: item.Login.Password}
			for i, u := range item.Login.Uris {
				if i == 0 {
					e.Login.URL = u.URI
				} else {
					e.Notes += "\n[URL] " + u.URI
				}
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
			e.Card = &r.Card{Issuer: v.Brand, Holder: v.CardholderName, Number: v.Number, Expiry: v.ExpMonth + "/" + v.ExpYear, CVV: v.Code}
		default:
			return nil, ErrTransfer
		}
		for _, field := range item.Fields {
			e.Notes += "\n[" + field.Name + "] " + field.Value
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
