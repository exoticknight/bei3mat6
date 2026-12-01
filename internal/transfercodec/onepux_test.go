package transfercodec

import (
	"bytes"
	"strings"
	"testing"

	w "bei3mat6.mygo/internal/workerwire"
)

func TestOnePuxDocumentReferenceAndMissingFile(t *testing.T) {
	const raw = `{"accounts":[{"vaults":[{"items":[
  {"categoryUuid":"006","createdAt":100,"updatedAt":200,"overview":{"title":"有原件的合成文档"},"details":{"documentAttributes":{"fileName":"document.txt","documentId":"doc1","decryptedSize":5}}},
  {"categoryUuid":"006","overview":{"title":"无原件的合成文档"},"details":{"documentAttributes":{"fileName":"lost.txt","documentId":"doc2"}}}
 ]}]}]}`
	file := makeZip(t, map[string][]byte{"export.attributes": []byte(`{"version":3}`), "export.data": []byte(raw), "files/doc1___document.txt": []byte("abcde"), "files/icon__unused.png": []byte("other")})
	b, err := Convert("import-1pux-bundle", nil, file)
	if err != nil {
		t.Fatal(err)
	}
	rawEntries, blobs, report, err := w.UnpackOnePux(b)
	if err != nil {
		t.Fatal(err)
	}
	if report.DeclaredFiles != 2 || report.MissingFiles != 1 || len(blobs) != 1 || !bytes.Equal(blobs[0].Data, []byte("abcde")) {
		t.Fatalf("incorrect document source inventory: %+v, %d blobs", report, len(blobs))
	}
	entries, err := DecodeEntries(rawEntries)
	if err != nil || len(entries) != 2 || entries[0].Kind != "text" || entries[0].Created != 100000 || entries[0].Updated != 200000 || len(entries[0].Attachments) != 1 || entries[0].AttachmentNames[entries[0].Attachments[0]] != "document.txt" || len(entries[1].Attachments) != 0 {
		t.Fatal("document did not map correctly", err)
	}

	for name, contents := range map[string]map[string][]byte{
		"ambiguous reference":        {"export.data": []byte(raw), "files/doc1___document.txt": []byte("abcde"), "files/doc1__document.txt": []byte("abcde")},
		"wrong declared size":        {"export.data": []byte(raw), "files/doc1___document.txt": []byte("shorter than declared is a mismatch")},
		"unsupported version":        {"export.data": []byte(raw), "export.attributes": []byte(`{"version":999}`)},
		"inconsistent explicit path": {"export.data": []byte(`{"accounts":[{"vaults":[{"items":[{"categoryUuid":"006","file":{"attrs":{"fileName":"document.txt","documentId":"doc1"},"path":"files/doc2__document.txt"}}]}]}]}`), "files/doc1__document.txt": []byte("abcde")},
	} {
		t.Run(name, func(t *testing.T) {
			var output []byte
			output, err = Convert("import-1pux-bundle", nil, makeZip(t, contents))
			if err == nil || len(output) != 0 {
				t.Fatal("invalid archive returned an import bundle")
			}
			if name == "unsupported version" && !strings.Contains(Diagnostic(err), "1PUX 版本不支持") {
				t.Fatal("missing version diagnostic")
			}
		})
	}
}

func TestOnePuxMalformedReferenceAndUnlabelledVersionReport(t *testing.T) {
	input := makeZip(t, map[string][]byte{"export.data": []byte(`{"accounts":[{"vaults":[{"items":[{"categoryUuid":"001","details":{"sections":[{"fields":[{"value":{"file":"not a descriptor"}}]}]}}]}]}]}`)})
	b, err := Convert("import-1pux-bundle", nil, input)
	if err != nil {
		t.Fatal(err)
	}
	_, blobs, report, err := w.UnpackOnePux(b)
	if err != nil || len(blobs) != 0 || report.DeclaredFiles != 1 || report.MissingFiles != 0 || report.Unsupported != 1 || report.Unversioned != 1 {
		t.Fatalf("bad file description must not be reported as absent: %+v / %v", report, err)
	}
}
