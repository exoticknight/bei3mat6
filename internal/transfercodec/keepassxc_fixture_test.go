package transfercodec

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	w "bei3mat6.mygo/internal/workerwire"
)

func TestKeePassXCCompleteFixture(t *testing.T) {
	const password = "Synthetic-KeePassXC-fixture-2026"
	raw, err := os.ReadFile("testdata/keepassxc-2.8.0-complete.kdbx")
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := importKDBX([]byte("synthetic-wrong-password"), raw); err == nil || len(entries) != 0 {
		t.Fatal("wrong file password returned entries")
	}
	if entries, err := importKDBX([]byte(password), raw); !errors.Is(err, ErrAttachments) || len(entries) != 0 {
		t.Fatalf("attachment-free importer did not refuse the database: %v", err)
	}

	var blobs []w.TransferBlob
	entries, err := readKDBX([]byte(password), raw, &blobs)
	if err != nil || len(entries) != 4 || len(blobs) != 2 {
		t.Fatalf("expected three source records, one derived TOTP and two attachments, got %d records and %d blobs: %v", len(entries), len(blobs), err)
	}
	byTitle := make(map[string]r.Entry, len(entries))
	for _, entry := range entries {
		byTitle[entry.Title] = entry
	}
	login := byTitle["合成登录 & 标点"]
	wantLogin := r.Login{Username: "fixture@example.invalid", Password: "Synthetic-current-password!", URL: "https://example.invalid/login?x=1&y=2"}
	if login.Login == nil || login.Login.Username != wantLogin.Username || login.Login.Password != wantLogin.Password ||
		login.Login.URL != wantLogin.URL || !login.Favorite || login.TrashedAt != 0 ||
		login.Updated != time.Date(2024, 2, 2, 1, 2, 3, 0, time.UTC).UnixMilli() {
		t.Fatal("login, favorite or timestamp changed")
	}
	for _, expected := range []string{"合成第一行\n第二行 <标签>", "[Client ID] synthetic-client",
		"[KeePass group] Fixture/合成团队/例子", "[KeePass group notes] 合成分组备注", "[KeePass tags] synthetic-tag"} {
		if !strings.Contains(login.Notes, expected) {
			t.Fatalf("mapped notes omitted %q", expected)
		}
	}
	if len(login.CustomFields) != 1 || login.CustomFields[0].Name != "Recovery PIN" ||
		login.CustomFields[0].Kind != "secret" || login.CustomFields[0].Value != "2468" || strings.Contains(login.Notes, "2468") {
		t.Fatal("protected custom field was missing, changed or exposed in notes")
	}
	otp := byTitle["合成登录 & 标点 · TOTP"]
	if otp.TOTP == nil || otp.TOTP.Provider != "Synthetic" || otp.TOTP.Account != wantLogin.Username ||
		otp.TOTP.Secret != "JBSWY3DPEHPK3PXP" || otp.TOTP.Algorithm != "SHA256" || otp.TOTP.Digits != 8 ||
		otp.TOTP.Period != 45 || otp.TOTP.URL != wantLogin.URL ||
		!slices.Equal(login.Links, []string{otp.ID}) || !slices.Equal(otp.Links, []string{login.ID}) {
		t.Fatal("derived TOTP or mutual relationship changed")
	}
	empty, trashed := byTitle["合成空字段"], byTitle["合成回收站"]
	if empty.Login == nil || empty.Login.Username != "" || empty.Login.Password != "" || empty.Login.URL != "" ||
		!strings.HasPrefix(empty.Notes, "合成无登录备注") || empty.TrashedAt != 0 || trashed.TrashedAt == 0 {
		t.Fatal("empty fields or recycle-bin state changed")
	}
	if len(login.History) != 1 || login.History[0].Login == nil ||
		login.History[0].Login.Password != "Synthetic-previous-password!" || login.History[0].Notes != "合成旧备注" ||
		len(login.History[0].CustomFields) != 1 || login.History[0].CustomFields[0].Name != "旧版动态口令" ||
		login.History[0].CustomFields[0].Kind != "secret" || !strings.Contains(login.History[0].CustomFields[0].Value, "totp/Synthetic:old?") {
		t.Fatal("history did not preserve the previous login and protected OTP")
	}
	assertAttachment := func(ids []string, names map[string]string, name string, payload []byte) {
		t.Helper()
		if len(ids) != 1 || names[ids[0]] != name {
			t.Fatalf("missing attachment reference for %q", name)
		}
		for _, blob := range blobs {
			if hex.EncodeToString(blob.ID[:]) == ids[0] && bytes.Equal(blob.Data, payload) {
				return
			}
		}
		t.Fatalf("attachment bytes do not match %q", name)
	}
	assertAttachment(login.Attachments, login.AttachmentNames, "当前附件.bin", []byte("synthetic current attachment\n\x00\xff"))
	assertAttachment(login.History[0].Attachments, login.History[0].AttachmentNames, "历史附件.txt", []byte("synthetic historical attachment\n"))
}
