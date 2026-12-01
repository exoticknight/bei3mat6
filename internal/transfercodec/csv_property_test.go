package transfercodec

import (
	"testing"
	"unicode/utf8"

	r "bei3mat6.mygo/internal/recordcodec"
)

func FuzzCSVTextRoundTrip(f *testing.F) {
	for _, body := range []string{"", "正文\r\nsecond line\rthird\n", "=formula", "'literal", "\",\" \n", "\ufefftext"} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 4096 || !utf8.ValidString(body) {
			t.Skip()
		}
		item := newEntry("text")
		item.Title = "synthetic fixture"
		item.Text = &r.Text{Body: body}
		if _, err := r.Encode(item); err != nil {
			t.Skip()
		}
		raw, err := writeCSV([]r.Entry{item})
		if err != nil {
			t.Fatal("valid entry could not be encoded")
		}
		got, err := readCSV(raw)
		if err != nil || len(got) != 1 || got[0].Text == nil || got[0].Text.Body != body {
			t.Fatal("CSV round-trip changed the synthetic text")
		}
	})
}
