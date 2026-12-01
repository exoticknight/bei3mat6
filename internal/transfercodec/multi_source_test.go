package transfercodec

import (
	"archive/zip"
	"bytes"
	json "encoding/json/v2"
	"fmt"
	"image/png"
	"strings"
	"testing"

	"bei3mat6.mygo/internal/qrotp"
	r "bei3mat6.mygo/internal/recordcodec"
)

func TestProtonCardPINAtFieldLimit(t *testing.T) {
	fields := make([]string, 64)
	for i := range fields {
		fields[i] = fmt.Sprintf(`{"fieldName":"field%d","type":"text","data":{"content":"value"}}`, i)
	}
	for _, n := range []int{63, 64} {
		input := []byte(`{"vaults":{"v":{"items":[{"data":{"type":"note","metadata":{"name":"earlier note"}}},{"data":{"type":"creditCard","metadata":{"name":"card"},"content":{"pin":"1234"},"extraFields":[` + strings.Join(fields[:n], ",") + `]}}]}}}`)
		entries, err := importProtonPass(input)
		if n == 64 {
			if err != ErrTransfer || len(entries) != 0 {
				t.Fatal("PIN and 64 eligible fields must reject the entire import")
			}
		} else if err != nil || len(entries) != 2 || len(entries[1].CustomFields) != 64 || entries[1].CustomFields[63].Kind != "secret" {
			t.Fatal("PIN and 63 eligible fields must fit")
		}
	}
}

func makeZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMultiSourceImportAndExportCodecs(t *testing.T) {
	// 1. 1Password .1pux ZIP
	onepuxJSON := []byte(`{
		"accounts": [{
			"vaults": [{
				"attrs": {"name": "Personal"},
				"items": [{
					"uuid": "item-1",
					"favIndex": 1,
					"categoryUuid": "001",
					"state": "active",
					"overview": {
						"title": "1P Synthetic Login",
						"url": "https://app.example.invalid",
						"tags": ["work", "cloud"],
						"urls": [
							{"label": "primary", "url": "https://app.example.invalid"},
							{"label": "sso", "url": "https://sso.example.invalid"}
						]
					},
					"details": {
						"notesPlain": "1pux note",
						"loginFields": [
							{"designation": "username", "value": "alice@example.invalid"},
							{"designation": "password", "value": "Synthetic-1P-Pass!2026"}
						],
						"sections": [{
							"title": "Extra",
							"fields": [
								{"title": "OTP", "value": {"totp": "otpauth://totp/1P:alice@example.invalid?secret=JBSWY3DPEHPK3PXP&issuer=1P"}},
								{"title": "PIN", "value": {"concealed": "4242"}}
							]
						}]
					}
				}]
			}]
		}]
	}`)
	onepuxZip := makeZip(t, map[string][]byte{"export.data": onepuxJSON})
	out1p, err := Convert("import-1pux", nil, onepuxZip)
	if err != nil {
		t.Fatalf("import-1pux: %v", err)
	}
	ents1p, err := DecodeEntries(out1p)
	if err != nil || len(ents1p) != 2 {
		t.Fatalf("expected 2 entries (login+totp) from 1pux, got %d (err=%v)", len(ents1p), err)
	}

	// 2. Bitwarden ZIP import + Bitwarden JSON export roundtrip
	bwJSON := []byte(`{
		"encrypted": false,
		"folders": [{"id": "f1", "name": "Finance"}],
		"items": [{
			"type": 1,
			"folderId": "f1",
			"name": "BW Synthetic Bank",
			"notes": "bw note",
			"favorite": true,
			"login": {
				"username": "bob@example.invalid",
				"password": "Synthetic-BW-Pass!2026",
				"totp": "JBSWY3DPEHPK3PXP",
				"uris": [
					{"match": 0, "uri": "https://bank.example.invalid"},
					{"match": 1, "uri": "https://pay.example.invalid"}
				]
			},
			"fields": [{"name": "SecretAnswer", "value": "synthetic", "type": 1}]
		}]
	}`)
	bwZip := makeZip(t, map[string][]byte{"data.json": bwJSON})
	outBW, err := Convert("import-bitwarden", nil, bwZip)
	if err != nil {
		t.Fatalf("import-bitwarden zip: %v", err)
	}
	entsBW, err := DecodeEntries(outBW)
	if err != nil || len(entsBW) != 2 {
		t.Fatalf("expected 2 entries from bitwarden zip, got %d (err=%v)", len(entsBW), err)
	}
	exportedBW, err := Convert("export-bitwarden", nil, outBW)
	if err != nil {
		t.Fatalf("export-bitwarden: %v", err)
	}
	reimportedBW, err := Convert("import-bitwarden", nil, exportedBW)
	if err != nil {
		t.Fatalf("reimport exported bitwarden: %v", err)
	}
	if entsRe, err := DecodeEntries(reimportedBW); err != nil || len(entsRe) != 2 {
		t.Fatalf("bitwarden roundtrip failed: len=%d err=%v", len(entsRe), err)
	}

	// 3. Proton Pass ZIP import
	ppJSON := []byte(`{
		"vaults": {
			"v1": {
				"name": "DefaultVault",
				"items": [{
					"state": 1,
					"data": {
						"metadata": {"name": "Proton Synthetic", "note": "pp note"},
						"type": "login",
						"content": {
							"itemEmail": "carol@example.invalid",
							"password": "Synthetic-PP-Pass!2026",
							"urls": ["https://mail.example.invalid", "https://drive.example.invalid"],
							"totpUri": "otpauth://totp/Proton:carol@example.invalid?secret=JBSWY3DPEHPK3PXP&issuer=Proton"
						},
						"extraFields": [{"fieldName": "RecoveryPin", "type": "hidden", "data": {"content": "9999"}}]
					}
				}]
			}
		}
	}`)
	ppZip := makeZip(t, map[string][]byte{"Proton Pass/data.json": ppJSON})
	outPP, err := Convert("import-protonpass", nil, ppZip)
	if err != nil {
		t.Fatalf("import-protonpass: %v", err)
	}
	entsPP, err := DecodeEntries(outPP)
	if err != nil || len(entsPP) != 2 {
		t.Fatalf("expected 2 entries from protonpass, got %d (err=%v)", len(entsPP), err)
	}

	// 4. Firefox browser CSV (no Title/name column, derives Title from url host)
	ffCSV := []byte("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://forum.example.invalid/login,dan,Synthetic-FF-Pass!2026,,,g1,1,2,3\n")
	outFF, err := Convert("import-browser-csv", nil, ffCSV)
	if err != nil {
		t.Fatalf("import-browser-csv firefox: %v", err)
	}
	entsFF, err := DecodeEntries(outFF)
	if err != nil || len(entsFF) != 1 || entsFF[0].Title != "forum.example.invalid" {
		t.Fatalf("firefox csv mismatch: %+v (err=%v)", entsFF, err)
	}

	// 5. QR otpauth LPAC codec
	srcTOTP := r.TOTP{Provider: "SyntheticQR", Account: "qr@example.invalid", Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}
	uri, err := qrotp.BuildOTPAuthURI(srcTOTP)
	if err != nil {
		t.Fatal(err)
	}
	qrImg, err := qrotp.EncodeQRImage(uri, 240)
	if err != nil {
		t.Fatal(err)
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, qrImg); err != nil {
		t.Fatal(err)
	}
	outQR, err := Convert("import-qr-otpauth", nil, pngBuf.Bytes())
	if err != nil {
		t.Fatalf("import-qr-otpauth: %v", err)
	}
	var gotTOTP r.TOTP
	if err := json.Unmarshal(outQR, &gotTOTP); err != nil || gotTOTP.Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("qr totp decode mismatch: %+v (err=%v)", gotTOTP, err)
	}
}
