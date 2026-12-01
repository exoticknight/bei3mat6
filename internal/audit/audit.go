package audit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
)

const (
	FlagWeakPassword   = w.AuditFlagWeakPassword
	FlagReusedPassword = w.AuditFlagReusedPassword
	FlagHTTPURL        = w.AuditFlagHTTPURL
	FlagMissing2FA     = w.AuditFlagMissing2FA
)

// EvaluateLogin returns non-reuse audit flags for a single login entry.
func EvaluateLogin(e r.Entry, totpIDs map[string]bool) uint16 {
	if e.TrashedAt > 0 || e.Archived || e.Kind != "login" || e.Login == nil {
		return 0
	}
	var flags uint16
	if IsWeakPassword(e.Login.Password, e.Login.Username, e.Title) {
		flags |= FlagWeakPassword
	}
	if hasHTTPURL(e) {
		flags |= FlagHTTPURL
	}
	if !hasLinked2FA(e, totpIDs) {
		flags |= FlagMissing2FA
	}
	return flags
}

// EvaluateCard checks the stored expiration month without examining the card number.
func EvaluateCard(expiry string, now time.Time) uint16 {
	date, ok := r.ParseCardExpiry(expiry)
	if !ok {
		return w.AuditFlagUnknownExpiry
	}
	if now.Year()*12+int(now.Month()) > date.Year()*12+int(date.Month()) {
		return w.AuditFlagExpiredCard
	}
	return 0
}

// PasswordHMAC computes a keyed HMAC-SHA256 digest of password using an ephemeral per-run key.
func PasswordHMAC(key [32]byte, password string) ([32]byte, bool) {
	var digest [32]byte
	if password == "" {
		return digest, false
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(password))
	mac.Sum(digest[:0])
	return digest, true
}

type Finding struct {
	ID         f.ID
	Flags      uint16
	ReuseGroup uint32
}

var commonWeakSubstrings = []string{
	"password", "passw0rd", "123456", "12345678", "qwerty", "abc123",
	"admin123", "letmein", "welcome", "iloveyou", "000000", "111111",
}

// IsWeakPassword evaluates password strength without storing or logging the password.
func IsWeakPassword(password, username, title string) bool {
	if len(password) == 0 {
		return false // empty password is not scored as weak; user may store username-only login
	}
	runes := []rune(password)
	if len(runes) < 12 {
		return true
	}
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	unique := map[rune]bool{}
	for _, ch := range runes {
		unique[ch] = true
		switch {
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsDigit(ch):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	for _, ok := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if ok {
			classes++
		}
	}
	if classes < 2 || len(unique) < 6 {
		return true
	}
	lower := strings.ToLower(password)
	for _, bad := range commonWeakSubstrings {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	if u := strings.ToLower(strings.TrimSpace(username)); utf8.RuneCountInString(u) >= 4 && strings.Contains(lower, u) {
		return true
	}
	if t := strings.ToLower(strings.TrimSpace(title)); utf8.RuneCountInString(t) >= 4 && strings.Contains(lower, t) {
		return true
	}
	return false
}

func hasHTTPURL(e r.Entry) bool {
	if e.Login != nil {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(e.Login.URL)), "http://") {
			return true
		}
	}
	for _, u := range e.URLs {
		if u.Match == "never" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u.Value)), "http://") {
			return true
		}
	}
	return false
}

func hasLinked2FA(e r.Entry, totpIDs map[string]bool) bool {
	for _, link := range e.Links {
		if totpIDs[link] {
			return true
		}
	}
	for _, cf := range e.CustomFields {
		if strings.TrimSpace(cf.Value) == "" {
			continue
		}
		name := strings.ToLower(cf.Name)
		if strings.Contains(name, "2fa") || strings.Contains(name, "totp") || strings.Contains(name, "otp") || strings.Contains(cf.Name, "动态口令") || strings.Contains(cf.Name, "验证码") {
			return true
		}
	}
	return false
}

// Session accumulates findings for one audit run using an ephemeral random HMAC key
// for password reuse grouping. Close wipes the key and all digests.
type Session struct {
	key       [32]byte
	flagsByID map[f.ID]uint16
	pwBuckets map[[32]byte][]f.ID
	totpIDs   map[string]bool
	closed    bool
}

func NewSession(totpIDs map[string]bool) (*Session, error) {
	s := &Session{
		flagsByID: map[f.ID]uint16{},
		pwBuckets: map[[32]byte][]f.ID{},
		totpIDs:   totpIDs,
	}
	if _, err := rand.Read(s.key[:]); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Session) Add(id f.ID, e r.Entry) {
	if s.closed || e.TrashedAt > 0 || e.Archived {
		return
	}
	if e.Kind != "login" || e.Login == nil {
		return
	}
	var flags uint16
	if IsWeakPassword(e.Login.Password, e.Login.Username, e.Title) {
		flags |= FlagWeakPassword
	}
	if hasHTTPURL(e) {
		flags |= FlagHTTPURL
	}
	if !hasLinked2FA(e, s.totpIDs) {
		flags |= FlagMissing2FA
	}
	if flags != 0 {
		s.flagsByID[id] = flags
	}
	if e.Login.Password != "" {
		mac := hmac.New(sha256.New, s.key[:])
		mac.Write([]byte(e.Login.Password))
		var digest [32]byte
		mac.Sum(digest[:0])
		s.pwBuckets[digest] = append(s.pwBuckets[digest], id)
	}
}

func (s *Session) Finalize() []Finding {
	if s.closed {
		return nil
	}
	reuseGroupByID := map[f.ID]uint32{}
	// Sort buckets deterministically by smallest entry ID so group numbering is stable.
	var groups [][]f.ID
	for _, ids := range s.pwBuckets {
		if len(ids) < 2 {
			continue
		}
		cp := append([]f.ID(nil), ids...)
		slices.SortFunc(cp, func(a, b f.ID) int { return slices.Compare(a[:], b[:]) })
		groups = append(groups, cp)
	}
	slices.SortFunc(groups, func(a, b []f.ID) int { return slices.Compare(a[0][:], b[0][:]) })
	for i, grp := range groups {
		groupNum := uint32(i + 1)
		for _, id := range grp {
			s.flagsByID[id] |= FlagReusedPassword
			reuseGroupByID[id] = groupNum
		}
	}
	out := make([]Finding, 0, len(s.flagsByID))
	for id, flags := range s.flagsByID {
		out = append(out, Finding{ID: id, Flags: flags, ReuseGroup: reuseGroupByID[id]})
	}
	slices.SortFunc(out, func(a, b Finding) int {
		return strings.Compare(hex.EncodeToString(a.ID[:]), hex.EncodeToString(b.ID[:]))
	})
	return out
}

func (s *Session) Close() {
	if s == nil {
		return
	}
	s.closed = true
	clear(s.key[:])
	clear(s.flagsByID)
	clear(s.pwBuckets)
	s.flagsByID = nil
	s.pwBuckets = nil
	s.totpIDs = nil
}
