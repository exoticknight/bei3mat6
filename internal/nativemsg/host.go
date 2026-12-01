package nativemsg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync"

	r "bei3mat6.mygo/internal/recordcodec"
	"bei3mat6.mygo/internal/urlmatch"
)

// VaultBridge abstracts the unlocked desktop vault session so Native Messaging
// never holds vault keys directly and automatically denies requests when locked.
type VaultBridge interface {
	IsUnlocked() bool
	ListLogins() []r.Entry
	FillLogin(entryID string, includeTOTP bool) (FillResponse, error)
	ProposeSave(req SaveCredentialRequest) error
}

type pairingSession struct {
	id          string
	extensionID string
	browser     string
	key         [32]byte
	sasCode     string
	confirmed   bool
	lastSeq     uint64
}

type Host struct {
	mu       sync.Mutex
	bridge   VaultBridge
	pairings map[string]*pairingSession
}

func NewHost(bridge VaultBridge) *Host {
	return &Host{
		bridge:   bridge,
		pairings: map[string]*pairingSession{},
	}
}

// ConfirmPairing activates a pending pairing after the user verifies the 6-digit SAS code out-of-band.
func (h *Host) ConfirmPairing(pairID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.pairings[pairID]
	if !ok {
		return false
	}
	p.confirmed = true
	return true
}

// RevokePairing immediately wipes and removes a pairing session.
func (h *Host) RevokePairing(pairID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p, ok := h.pairings[pairID]; ok {
		clear(p.key[:])
		delete(h.pairings, pairID)
	}
}

// RevokeAll wipes all active and pending pairings.
func (h *Host) RevokeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, p := range h.pairings {
		clear(p.key[:])
		delete(h.pairings, id)
	}
}

// ServeLoop processes length-prefixed Native Messaging JSON frames until EOF or fatal I/O error.
func (h *Host) ServeLoop(in io.Reader, out io.Writer) error {
	for {
		raw, err := ReadFrame(in)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		resp := h.HandleRaw(raw)
		clear(raw)
		encoded, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		writeErr := WriteFrame(out, encoded)
		clear(encoded)
		if writeErr != nil {
			return writeErr
		}
	}
}

func (h *Host) HandleRaw(raw []byte) Response {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != ProtocolVersion {
		return errResp("err_invalid_request", ErrInvalidRequest)
	}
	switch env.Op {
	case "ping":
		unlocked := h.bridge != nil && h.bridge.IsUnlocked()
		return Response{OK: true, Unlocked: unlocked}
	case "pair_begin":
		return h.handlePairBegin(env)
	case "list_matches", "fill_credential", "save_credential", "revoke_pairing":
		return h.handleAuthenticated(env)
	default:
		return errResp("err_unsupported_op", ErrUnsupportedOp)
	}
}

func (h *Host) handlePairBegin(env Envelope) Response {
	if strings.TrimSpace(env.ExtensionID) == "" || len(env.ExtensionID) > 128 || len(env.Browser) > 64 {
		return errResp("err_invalid_request", ErrInvalidRequest)
	}
	extPubBytes, err := base64.StdEncoding.DecodeString(env.ExtPub)
	if err != nil || len(extPubBytes) != 32 {
		return errResp("err_invalid_request", ErrInvalidRequest)
	}
	hostPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return errResp("err_internal", err)
	}
	pairID, err := newPairID()
	if err != nil {
		return errResp("err_internal", err)
	}
	key, sasCode, err := DeriveSessionKey(hostPriv, extPubBytes, pairID, true)
	if err != nil {
		return errResp("err_invalid_request", err)
	}
	h.mu.Lock()
	if len(h.pairings) >= 16 {
		// Evict unconfirmed stale pairings first.
		for id, p := range h.pairings {
			if !p.confirmed {
				clear(p.key[:])
				delete(h.pairings, id)
				break
			}
		}
	}
	if len(h.pairings) >= 16 {
		h.mu.Unlock()
		clear(key[:])
		return errResp("err_too_many_pairings", errors.New("pairing limit reached"))
	}
	h.pairings[pairID] = &pairingSession{
		id:          pairID,
		extensionID: env.ExtensionID,
		browser:     env.Browser,
		key:         key,
		sasCode:     sasCode,
		confirmed:   false,
	}
	h.mu.Unlock()
	return Response{
		OK:      true,
		PairID:  pairID,
		HostPub: base64.StdEncoding.EncodeToString(hostPriv.PublicKey().Bytes()),
		SASCode: sasCode,
	}
}

func (h *Host) handleAuthenticated(env Envelope) Response {
	h.mu.Lock()
	p, ok := h.pairings[env.PairID]
	if !ok || !p.confirmed {
		h.mu.Unlock()
		return errResp("err_unauthorized", ErrUnauthorized)
	}
	if env.Seq == 0 || env.Seq <= p.lastSeq {
		h.mu.Unlock()
		return errResp("err_replay", ErrReplay)
	}
	key := p.key
	defer clear(key[:])
	pt, err := OpenPayload(key, env.PairID, env.Op, env.Seq, 1, env.Ciphertext)
	if err != nil {
		h.mu.Unlock()
		return errResp("err_unauthorized", ErrUnauthorized)
	}
	p.lastSeq = env.Seq
	h.mu.Unlock()
	defer clear(pt)

	if env.Op == "revoke_pairing" {
		if string(pt) != "{}" {
			return errResp("err_invalid_request", ErrInvalidRequest)
		}
		ct, err := SealPayload(key, env.PairID, env.Op, env.Seq, 2, []byte(`{"revoked":true}`))
		h.RevokePairing(env.PairID)
		if err != nil {
			return errResp("err_internal", err)
		}
		return Response{OK: true, PairID: env.PairID, Seq: env.Seq, Ciphertext: ct}
	}
	if h.bridge == nil || !h.bridge.IsUnlocked() {
		return errResp("err_vault_locked", ErrVaultLocked)
	}

	var respObj any
	switch env.Op {
	case "list_matches":
		var req ListMatchesRequest
		if err := json.Unmarshal(pt, &req); err != nil {
			return errResp("err_invalid_request", ErrInvalidRequest)
		}
		if err := validatePageAndFrame(req.PageURL, req.FrameURL); err != nil {
			return errResp("err_origin_rejected", err)
		}
		respObj = h.listMatches(req.PageURL)
	case "fill_credential":
		var req FillRequest
		if err := json.Unmarshal(pt, &req); err != nil || len(req.EntryID) == 0 || len(req.EntryID) > 128 {
			return errResp("err_invalid_request", ErrInvalidRequest)
		}
		if !req.UserGesture {
			return errResp("err_user_gesture_required", ErrUserGestureReq)
		}
		if err := validatePageAndFrame(req.PageURL, req.FrameURL); err != nil {
			return errResp("err_origin_rejected", err)
		}
		if !h.entryMatchesURL(req.EntryID, req.PageURL) {
			return errResp("err_origin_mismatch", ErrNoMatchingEntry)
		}
		fill, err := h.bridge.FillLogin(req.EntryID, req.IncludeTOTP)
		if err != nil {
			return errResp("err_fill_failed", err)
		}
		respObj = fill
	case "save_credential":
		var req SaveCredentialRequest
		if err := json.Unmarshal(pt, &req); err != nil || len(req.Title) > 512 || len(req.Username) > 512 || len(req.Password) == 0 || len(req.Password) > 4096 {
			return errResp("err_invalid_request", ErrInvalidRequest)
		}
		if err := validatePageAndFrame(req.PageURL, req.FrameURL); err != nil {
			return errResp("err_origin_rejected", err)
		}
		if err := h.bridge.ProposeSave(req); err != nil {
			return errResp("err_save_failed", err)
		}
		respObj = SaveCredentialResponse{Queued: true, Notice: "请在桌面端确认保存新凭据"}
	}

	// Re-check pairing confirmation and unlocked state before sealing any response.
	h.mu.Lock()
	curP, stillOK := h.pairings[env.PairID]
	stillConfirmed := stillOK && curP.confirmed
	h.mu.Unlock()
	if !stillConfirmed {
		return errResp("err_unauthorized", ErrUnauthorized)
	}
	if h.bridge == nil || !h.bridge.IsUnlocked() {
		return errResp("err_vault_locked", ErrVaultLocked)
	}

	plainResp, err := json.Marshal(respObj)
	if err != nil {
		return errResp("err_internal", err)
	}
	defer clear(plainResp)
	ct, err := SealPayload(key, env.PairID, env.Op, env.Seq, 2, plainResp)
	if err != nil {
		return errResp("err_internal", err)
	}
	return Response{OK: true, PairID: env.PairID, Seq: env.Seq, Ciphertext: ct, Unlocked: true}
}

func effectivePort(u *url.URL, scheme string) string {
	if p := u.Port(); p != "" {
		return p
	}
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// The initial product accepts only top-level HTTP(S) pages.
func validatePageAndFrame(pageURL, frameURL string) error {
	if frameURL != "" {
		return ErrOriginRejected
	}
	if _, err := urlmatch.Parse(pageURL); err != nil {
		return ErrOriginRejected
	}
	return nil
}

// Candidate rules never grant permission to fill. A matching, enabled row
// must explicitly name the current scheme, host and port before fill.
func permitsFill(pageURL string, rules []r.URLRule) bool {
	result := urlmatch.Evaluate(pageURL, rules)
	if result.TargetErr != nil {
		return false
	}
	page, _ := url.Parse(strings.TrimSpace(pageURL))
	for _, index := range result.MatchedIndexes {
		raw := rules[index].Value
		origin, err := urlmatch.Parse(raw)
		if err != nil || origin.Scheme != result.Target.Scheme || origin.Host != result.Target.Host {
			continue
		}
		source, _ := url.Parse(strings.TrimSpace(raw))
		if effectivePort(source, origin.Scheme) == effectivePort(page, result.Target.Scheme) {
			return true
		}
	}
	return false
}

func (h *Host) listMatches(pageURL string) ListMatchesResponse {
	matches := []MatchSummary{}
	for _, e := range h.bridge.ListLogins() {
		if e.Kind != "login" || e.Login == nil || e.TrashedAt > 0 || e.Archived {
			continue
		}
		res := urlmatch.Evaluate(pageURL, e.URLs)
		if !res.Candidate {
			continue
		}
		reason := "网址规则匹配"
		for _, ruleRes := range res.Rules {
			if ruleRes.Status == urlmatch.StatusMatch {
				reason = ruleRes.Reason
				break
			}
		}
		matches = append(matches, MatchSummary{
			ID:          e.ID,
			Title:       e.Title,
			Username:    e.Login.Username,
			HasTOTP:     len(e.Links) > 0,
			MatchReason: reason,
		})
	}
	return ListMatchesResponse{Matches: matches}
}

func (h *Host) entryMatchesURL(entryID, pageURL string) bool {
	for _, e := range h.bridge.ListLogins() {
		if e.ID != entryID || e.Kind != "login" || e.Login == nil || e.TrashedAt > 0 || e.Archived {
			continue
		}
		return permitsFill(pageURL, e.URLs)
	}
	return false
}

func errResp(code string, err error) Response {
	return Response{OK: false, ErrorCode: code, Error: err.Error()}
}
