package transfercodec

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
	w "bei3mat6.mygo/internal/workerwire"
	k "github.com/tobischo/gokeepasslib/v3"
)

func nativeEntries() []r.Entry {
	var out []r.Entry
	for _, kind := range []string{"login", "text", "totp", "card", "phone"} {
		e := newEntry(kind)
		e.Title = "合成 · " + kind
		e.Notes = "独立备注\n中文"
		e.Favorite = true
		e.Links = []string{}
		e.Attachments = []string{}
		switch kind {
		case "login":
			e.Login = &r.Login{Username: "fixture@example.invalid", Password: "Synthetic-not-real!", URL: "https://example.invalid"}
		case "text":
			e.Text = &r.Text{Body: "独立正文\n第二行"}
		case "totp":
			e.TOTP = &r.TOTP{Provider: "Example:Team", Account: "name:part@example.invalid", Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA256", Digits: 8, Period: 60, URL: "https://example.invalid", IconURL: "https://example.invalid/icon"}
		case "card":
			e.Card = &r.Card{Issuer: "合成银行", Holder: "虚构人", Number: "0000000000000000", Expiry: "12/30", CVV: "000"}
		case "phone":
			e.Phone = &r.Phone{Country: "合成地区", DialCode: "+00", Number: "00000000000", Carrier: "虚构运营商"}
		}
		out = append(out, e)
	}
	out[0].Links = []string{out[2].ID}
	out[2].Links = []string{out[0].ID}
	return out
}

func TestUpstreamKDBXAuthenticationAndAttachmentBoundary(t *testing.T) {
	for _, name := range []string{"kdbx3-example.kdbx", "kdbx4-example.kdbx", "kdbx4-example-chacha-argon2.kdbx", "kdbx41-example.kdbx"} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			if err = checkKDBX(b); err != nil {
				t.Fatal(err)
			}
			db := k.NewDatabase()
			db.Credentials = k.NewPasswordCredentials("abcdefg12345678")
			if err = k.NewDecoder(bytes.NewReader(b)).Decode(db); err != nil {
				t.Fatal("upstream authentication", err)
			}
			if err = db.UnlockProtectedEntries(); err != nil {
				t.Fatal(err)
			}
			group := db.Content.Root.Groups[0].Groups[0]
			if group.Entries[0].GetPassword() != "Password" || group.Entries[1].GetPassword() != "AnotherPassword" {
				t.Fatal("upstream protected values changed")
			}
			if _, err = importKDBX([]byte("abcdefg12345678"), b); !errors.Is(err, ErrAttachments) {
				t.Fatal("upstream fixture attachments not explicitly refused", err)
			}
			var blobs []w.TransferBlob
			entries, err := readKDBX([]byte("abcdefg12345678"), b, &blobs)
			if err != nil || len(entries) == 0 || len(blobs) == 0 {
				t.Fatal("attachment-aware import:", err)
			}
			var refCount int
			var checkItem func(k.Entry, string, bool)
			checkItem = func(item k.Entry, owner string, historical bool) {
				for _, ref := range item.Binaries {
					bin := db.FindBinary(ref.Value.ID)
					if bin == nil {
						t.Fatal("fixture binary unavailable")
					}
					want := bin.Content
					if !db.Header.IsKdbx4() {
						want, err = bin.GetContentBytes()
						if err != nil {
							t.Fatal(err)
						}
					}
					found := false
					for _, e := range entries {
						if e.ID != owner {
							continue
						}
						all := []map[string]string{e.AttachmentNames}
						if historical {
							all = nil
							for _, h := range e.History {
								all = append(all, h.AttachmentNames)
							}
						}
						for _, names := range all {
							for encoded, name := range names {
								if name != ref.Name {
									continue
								}
								for _, blob := range blobs {
									if hex.EncodeToString(blob.ID[:]) == encoded && bytes.Equal(blob.Data, want) {
										found = true
									}
								}
							}
						}
					}
					if !found {
						t.Fatalf("attachment in %s not preserved", name)
					}
					refCount++
				}
				for _, h := range item.Histories {
					for _, old := range h.Entries {
						checkItem(old, owner, true)
					}
				}
			}
			var checkGroup func([]k.Group)
			checkGroup = func(groups []k.Group) {
				for _, g := range groups {
					for _, item := range g.Entries {
						checkItem(item, hex.EncodeToString(item.UUID[:]), false)
					}
					checkGroup(g.Groups)
				}
			}
			checkGroup(db.Content.Root.Groups)
			if refCount == 0 {
				t.Fatal("no fixture attachment assertions")
			}
		})
	}
}

func TestKDBXGzipExpansionAndAttachmentRefusal(t *testing.T) {
	db := k.NewDatabase()
	db.Credentials = k.NewPasswordCredentials("Synthetic-fixture-password-2026")
	group := k.NewGroup()
	group.Name = "Synthetic"
	entry := k.NewEntry()
	entry.Values = []k.ValueData{{Key: "Title", Value: k.V{Content: "Expansion fixture"}}, {Key: "Notes", Value: k.V{Content: strings.Repeat("A", (64<<20)+1)}}}
	group.Entries = []k.Entry{entry}
	db.Content.Root.Groups = []k.Group{group}
	var compressed bytes.Buffer
	if err := k.NewEncoder(&compressed).Encode(db); err != nil {
		t.Fatal(err)
	}
	if compressed.Len() > 1<<20 {
		t.Fatal("fixture did not compress")
	}
	if _, err := importKDBX([]byte("Synthetic-fixture-password-2026"), compressed.Bytes()); err == nil || !strings.Contains(err.Error(), "decompressed content exceeds") {
		t.Fatal("gzip bomb not bounded", err)
	}
	db = k.NewDatabase()
	db.Credentials = k.NewPasswordCredentials("Synthetic-fixture-password-2026")
	group = k.NewGroup()
	entry = k.NewEntry()
	entry.Values = []k.ValueData{{Key: "Title", Value: k.V{Content: "Attachment fixture"}}}
	binary := db.AddBinary([]byte("synthetic binary"))
	ref := k.BinaryReference{Name: "fixture.txt"}
	ref.Value.ID = binary.ID
	entry.Binaries = []k.BinaryReference{ref}
	group.Entries = []k.Entry{entry}
	db.Content.Root.Groups = []k.Group{group}
	compressed.Reset()
	if err := k.NewEncoder(&compressed).Encode(db); err != nil {
		t.Fatal(err)
	}
	if _, err := importKDBX([]byte("Synthetic-fixture-password-2026"), compressed.Bytes()); !errors.Is(err, ErrAttachments) {
		t.Fatal("embedded attachment silently lost", err)
	}
}
func TestKDBXFiveKindsAndExternalEdits(t *testing.T) {
	entries := nativeEntries()
	entries[1].Archived = true
	entries[4].TrashedAt = entries[4].Updated
	password := []byte("KDBX-synthetic-password-2026")
	encrypted, err := exportKDBX(password, entries)
	if err != nil {
		t.Fatal(err)
	}
	if err = checkKDBX(encrypted); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte(entries[0].Login.Password)) {
		t.Fatal("plaintext password in encrypted output")
	}
	reopened, err := importKDBX(password, encrypted)
	if err != nil || len(reopened) != len(entries) {
		t.Fatal(err, len(reopened))
	}
	for i, entry := range entries {
		before, _ := r.Encode(entry)
		after, _ := r.Encode(reopened[i])
		if !bytes.Equal(before, after) {
			t.Fatalf("roundtrip %s\n%s\n%s", entry.Kind, before, after)
		}
	}
	if _, err = importKDBX([]byte("wrong"), encrypted); err == nil {
		t.Fatal("wrong KDBX password accepted")
	}
	db := k.NewDatabase()
	db.Credentials = k.NewPasswordCredentials(string(password))
	if err = k.NewDecoder(bytes.NewReader(encrypted)).Decode(db); err != nil {
		t.Fatal(err)
	}
	if err = db.UnlockProtectedEntries(); err != nil {
		t.Fatal(err)
	}
	for i := range db.Content.Root.Groups[0].Entries[0].Values {
		field := &db.Content.Root.Groups[0].Entries[0].Values[i]
		if field.Key == "Password" {
			field.Value.Content = "Edited-in-another-client"
		}
	}
	root := &db.Content.Root.Groups[0]
	if len(root.Groups) != 1 || len(root.Groups[0].Entries) != 1 || root.Groups[0].UUID != db.Content.Meta.RecycleBinUUID {
		t.Fatal("exported trash not represented as a KeePass recycle bin")
	}
	root.Entries = append(root.Entries, root.Groups[0].Entries[0])
	root.Groups[0].Entries = nil
	var changed bytes.Buffer
	if err = db.LockProtectedEntries(); err != nil {
		t.Fatal(err)
	}
	if err = k.NewEncoder(&changed).Encode(db); err != nil {
		t.Fatal(err)
	}
	reopened, err = importKDBX(password, changed.Bytes())
	if err != nil || reopened[0].Login.Password != "Edited-in-another-client" {
		t.Fatal("native extension shadowed external edits", err)
	}
	if reopened[4].ID != entries[4].ID || reopened[4].TrashedAt != 0 || !reopened[1].Archived {
		t.Fatal("native metadata shadowed a KeePass restore or lost archive state")
	}
	// Mutating only the untrusted KDF header must be rejected by preflight,
	// before a header SHA check or any attacker-sized Argon allocation.
	oversized := bytes.Clone(encrypted)
	at := bytes.Index(oversized, []byte{'M', 8, 0, 0, 0})
	if at < 0 {
		t.Fatal("memory field absent")
	}
	binary.LittleEndian.PutUint64(oversized[at+5:], 1<<40)
	if err = checkKDBX(oversized); !errors.Is(err, ErrKDFBudget) {
		t.Fatal("KDF resource bomb accepted", err)
	}
}

func TestForeignLoginTOTPAndCustomFields(t *testing.T) {
	db := k.NewDatabase(k.WithDatabaseKDBXVersion41())
	db.Credentials = k.NewPasswordCredentials("Synthetic-fixture-password-2026")
	group := k.NewGroup()
	group.Name = "Third party"
	entry := k.NewEntry()
	entry.Values = []k.ValueData{protectedValue("Title", "Foreign login"), protectedValue("UserName", "fixture@example.invalid"), protectedValue("Password", "Must-not-be-dropped"), protectedValue("otp", "otpauth://totp/Example:fixture?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60"), protectedValue("Custom field", "Preserved value")}
	group.Entries = []k.Entry{entry}
	db.Content.Root.Groups = []k.Group{group}
	if err := db.LockProtectedEntries(); err != nil {
		t.Fatal(err)
	}
	var encrypted bytes.Buffer
	if err := k.NewEncoder(&encrypted).Encode(db); err != nil {
		t.Fatal(err)
	}
	entries, err := importKDBX([]byte("Synthetic-fixture-password-2026"), encrypted.Bytes())
	if err != nil || len(entries) != 2 {
		t.Fatal(err)
	}
	var login, token *r.Entry
	for i := range entries {
		if entries[i].Login != nil {
			login = &entries[i]
		} else if entries[i].TOTP != nil {
			token = &entries[i]
		}
	}
	if login == nil || token == nil || login.Login.Password != "Must-not-be-dropped" || strings.Contains(login.Notes, "Preserved value") || len(login.CustomFields) != 1 || login.CustomFields[0].Kind != "secret" || login.CustomFields[0].Value != "Preserved value" || token.TOTP.Digits != 8 || token.TOTP.Period != 60 || login.Links[0] != token.ID || token.Links[0] != login.ID {
		t.Fatal("mixed login/OTP conversion lost data")
	}
	input := []byte(`{"encrypted":false,"items":[{"type":1,"name":"Foreign login","login":{"username":"fixture","password":"Must-not-be-dropped","totp":"otpauth://totp/Example:fixture?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60"}}]}`)
	entries, err = DecodeEntries(input)
	if err != nil || len(entries) != 2 {
		t.Fatal("Bitwarden mixed login/TOTP", err)
	}
}
