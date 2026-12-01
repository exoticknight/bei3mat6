package transfercodec

import (
	"bytes"
	json "encoding/json/v2"
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
)

func TestCSVKeepsQuotedFieldLineEndings(t *testing.T) {
	entry := newEntry("login")
	entry.Title = "合成凭据"
	entry.Login = &r.Login{Password: "first \"quoted\"\r\nsecond\nthird\rlast"}
	encoded, err := writeCSV([]r.Entry{entry})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{encoded, bytes.Replace(encoded, []byte("CSVProfile\n"), []byte("CSVProfile\r\n"), 1),
		[]byte("title,password\r\nSynthetic,\"first \"\"quoted\"\"\r\nsecond\nthird\rlast\"\r\n")} {
		got, err := readCSV(input)
		if err != nil || len(got) != 1 || got[0].Login.Password != entry.Login.Password {
			t.Fatalf("CSV changed quoted password line endings: %v", err)
		}
	}
}

func TestBitwardenPreservesCardExpiry(t *testing.T) {
	for _, test := range []struct{ expiry, month, year, notes string }{
		{"2031-09", "09", "2031", "original"},
		{"12/30", "12", "2030", "original"},
		{"", "", "", "original"},
		{"manual expiry", "", "", "original\n有效期：manual expiry"},
	} {
		t.Run(test.expiry, func(t *testing.T) {
			card := newEntry("card")
			card.Title, card.Notes, card.Card = "Synthetic card", "original", &r.Card{Expiry: test.expiry}
			raw, err := exportBitwardenJSON([]r.Entry{card})
			if err != nil {
				t.Fatal(err)
			}
			var result bitwardenFullExport
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatal(err)
			}
			item := result.Items[0]
			if item.Card == nil {
				t.Fatal("card payload is missing")
			}
			if item.Card.ExpMonth != test.month || item.Card.ExpYear != test.year || item.Notes != test.notes {
				t.Fatalf("expiry = %q/%q, notes = %q", item.Card.ExpMonth, item.Card.ExpYear, item.Notes)
			}
		})
	}
}
