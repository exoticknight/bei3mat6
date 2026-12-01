package nativemsg

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
)

type mockBridge struct {
	unlocked bool
	entries  []r.Entry
	saved    []SaveCredentialRequest
}

func (m *mockBridge) IsUnlocked() bool      { return m.unlocked }
func (m *mockBridge) ListLogins() []r.Entry { return m.entries }
func (m *mockBridge) FillLogin(entryID string, includeTOTP bool) (FillResponse, error) {
	for _, e := range m.entries {
		if e.ID == entryID && e.Login != nil {
			resp := FillResponse{Username: e.Login.Username, Password: e.Login.Password}
			if includeTOTP {
				resp.TOTPCode = "123456"
				resp.TOTPRemaining = 22
			}
			return resp, nil
		}
	}
	return FillResponse{}, errors.New("not found")
}
func (m *mockBridge) ProposeSave(req SaveCredentialRequest) error {
	m.saved = append(m.saved, req)
	return nil
}

func TestNativeMessagingPairingSecurityFillAndRevocation(t *testing.T) {
	bridge := &mockBridge{
		unlocked: true,
		entries: []r.Entry{
			{
				ID:    "0102030405060708090a0b0c0d0e0f10",
				Kind:  "login",
				Title: "Synthetic Bank",
				Login: &r.Login{
					Username: "alice@example.invalid",
					Password: "Synthetic-NM-Pass!2026",
					URL:      "https://bank.example.invalid",
				},
				URLs: []r.URLRule{
					{Value: "https://bank.example.invalid", Match: "base_domain"},
					{Value: "https://sso.bank.example.invalid", Match: "host"},
				},
				Links: []string{"totp-1"},
			},
		},
	}
	host := NewHost(bridge)

	// 1. Framing roundtrip & oversized rejection.
	var wire bytes.Buffer
	if err := WriteFrame(&wire, []byte(`{"v":1,"op":"ping"}`)); err != nil {
		t.Fatal(err)
	}
	gotFrame, err := ReadFrame(&wire)
	if err != nil || string(gotFrame) != `{"v":1,"op":"ping"}` {
		t.Fatalf("ReadFrame mismatch: %q err=%v", gotFrame, err)
	}
	if err := WriteFrame(&wire, make([]byte, MaxMessageBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	// 2. X25519 Pairing + out-of-band SAS confirmation.
	extPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pairReq, _ := json.Marshal(Envelope{
		Version:     ProtocolVersion,
		Op:          "pair_begin",
		ExtPub:      base64.StdEncoding.EncodeToString(extPriv.PublicKey().Bytes()),
		ExtensionID: "chrome-extension://synthetictestextensionid/",
		Browser:     "chrome",
	})
	pairResp := host.HandleRaw(pairReq)
	if !pairResp.OK || pairResp.PairID == "" || len(pairResp.SASCode) != 6 {
		t.Fatalf("pair_begin failed: %+v", pairResp)
	}
	hostPubBytes, err := base64.StdEncoding.DecodeString(pairResp.HostPub)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey, clientSAS, err := DeriveSessionKey(extPriv, hostPubBytes, pairResp.PairID, false)
	if err != nil || clientSAS != pairResp.SASCode {
		t.Fatalf("SAS mismatch: client=%q host=%q err=%v", clientSAS, pairResp.SASCode, err)
	}

	sendAuth := func(seq uint64, op string, body any) Response {
		pt, _ := json.Marshal(body)
		ct, err := SealPayload(sessionKey, pairResp.PairID, op, seq, 1, pt)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(Envelope{
			Version:    ProtocolVersion,
			Op:         op,
			PairID:     pairResp.PairID,
			Seq:        seq,
			Ciphertext: ct,
		})
		return host.HandleRaw(raw)
	}

	// Unconfirmed pairing must be rejected!
	if r0 := sendAuth(1, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid"}); r0.OK || r0.ErrorCode != "err_unauthorized" {
		t.Fatalf("expected err_unauthorized before confirmation, got %+v", r0)
	}

	// Confirm pairing out-of-band.
	if !host.ConfirmPairing(pairResp.PairID) {
		t.Fatal("ConfirmPairing returned false")
	}

	// 3. Valid HTTPS match returns summary ONLY (no password!).
	r1 := sendAuth(1, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid/login"})
	if !r1.OK {
		t.Fatalf("list_matches failed: %+v", r1)
	}
	pt1, err := OpenPayload(sessionKey, pairResp.PairID, "list_matches", 1, 2, r1.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(pt1, []byte("Synthetic-NM-Pass!2026")) {
		t.Fatal("list_matches leaked password!")
	}
	var listResp ListMatchesResponse
	if err := json.Unmarshal(pt1, &listResp); err != nil || len(listResp.Matches) != 1 {
		t.Fatalf("expected 1 match, got %+v (err=%v)", listResp, err)
	}

	// 4. Replay of seq=1 must be rejected!
	if rDup := sendAuth(1, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid"}); rDup.OK || rDup.ErrorCode != "err_replay" {
		t.Fatalf("expected err_replay, got %+v", rDup)
	}

	// 5. Security denials: phishing domain, userinfo phishing, HTTP downgrade, cross-origin iframe, missing user gesture!
	if rPhish := sendAuth(2, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid@evil.invalid"}); rPhish.OK || rPhish.ErrorCode != "err_origin_rejected" {
		t.Fatalf("expected userinfo phishing rejection, got %+v", rPhish)
	}
	if rIframe := sendAuth(3, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid", FrameURL: "https://evil.invalid/frame"}); rIframe.OK || rIframe.ErrorCode != "err_origin_rejected" {
		t.Fatalf("expected cross-origin iframe rejection, got %+v", rIframe)
	}
	rHTTP := sendAuth(4, "list_matches", ListMatchesRequest{PageURL: "http://bank.example.invalid/login"})
	if !rHTTP.OK {
		t.Fatalf("http list_matches unexpected error: %+v", rHTTP)
	}
	ptHTTP, _ := OpenPayload(sessionKey, pairResp.PairID, "list_matches", 4, 2, rHTTP.Ciphertext)
	var listHTTP ListMatchesResponse
	_ = json.Unmarshal(ptHTTP, &listHTTP)
	if len(listHTTP.Matches) != 0 {
		t.Fatalf("HTTPS->HTTP downgrade should return 0 matches, got %+v", listHTTP)
	}
	if rNoGesture := sendAuth(5, "fill_credential", FillRequest{EntryID: bridge.entries[0].ID, PageURL: "https://bank.example.invalid", UserGesture: false}); rNoGesture.OK || rNoGesture.ErrorCode != "err_user_gesture_required" {
		t.Fatalf("expected err_user_gesture_required, got %+v", rNoGesture)
	}
	if rWrongOrigin := sendAuth(6, "fill_credential", FillRequest{EntryID: bridge.entries[0].ID, PageURL: "https://evil.invalid", UserGesture: true}); rWrongOrigin.OK || rWrongOrigin.ErrorCode != "err_origin_mismatch" {
		t.Fatalf("expected err_origin_mismatch, got %+v", rWrongOrigin)
	}

	// 6. Valid fill with user gesture + TOTP.
	rFill := sendAuth(7, "fill_credential", FillRequest{EntryID: bridge.entries[0].ID, PageURL: "https://bank.example.invalid", UserGesture: true, IncludeTOTP: true})
	if !rFill.OK {
		t.Fatalf("fill_credential failed: %+v", rFill)
	}
	ptFill, err := OpenPayload(sessionKey, pairResp.PairID, "fill_credential", 7, 2, rFill.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	var fillResp FillResponse
	if err := json.Unmarshal(ptFill, &fillResp); err != nil || fillResp.Password != "Synthetic-NM-Pass!2026" || fillResp.TOTPCode != "123456" {
		t.Fatalf("unexpected fillResp: %+v (err=%v)", fillResp, err)
	}

	// 7. Capture / save proposal.
	rSave := sendAuth(8, "save_credential", SaveCredentialRequest{PageURL: "https://newsite.example.invalid", Username: "bob", Password: "New-Synthetic-Pass!2026"})
	if !rSave.OK || len(bridge.saved) != 1 {
		t.Fatalf("save_credential failed: %+v saved=%d", rSave, len(bridge.saved))
	}

	// 8. Locked vault denial.
	bridge.unlocked = false
	if rLocked := sendAuth(9, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid"}); rLocked.OK || rLocked.ErrorCode != "err_vault_locked" {
		t.Fatalf("expected err_vault_locked, got %+v", rLocked)
	}

	// 9. Pairing revocation immediately denies subsequent requests even if unlocked.
	bridge.unlocked = true
	host.RevokePairing(pairResp.PairID)
	if rRevoked := sendAuth(10, "list_matches", ListMatchesRequest{PageURL: "https://bank.example.invalid"}); rRevoked.OK || rRevoked.ErrorCode != "err_unauthorized" {
		t.Fatalf("expected err_unauthorized after revocation, got %+v", rRevoked)
	}
}

func TestBrowserCandidateRulesDoNotGrantCrossOriginFill(t *testing.T) {
	rules := []r.URLRule{
		{Value: "https://vault.example.invalid", Match: "base_domain"},
		{Value: "https://other.example.invalid:8443", Match: "host"},
		{Value: "https://none.example.invalid", Match: "never"},
	}
	for _, tc := range []struct {
		page    string
		allowed bool
	}{
		{"https://vault.example.invalid/login", true},
		{"https://vault.example.invalid:443/login", true},
		{"https://other.example.invalid:8443/login", true},
		{"https://other.example.invalid/login", false},
		{"https://nearby.example.invalid/login", false},
		{"http://vault.example.invalid/login", false},
		{"https://none.example.invalid/login", false},
	} {
		if got := permitsFill(tc.page, rules); got != tc.allowed {
			t.Errorf("permit %s: %v, want %v", tc.page, got, tc.allowed)
		}
	}
}
