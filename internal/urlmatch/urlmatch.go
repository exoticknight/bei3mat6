// Package urlmatch implements deterministic, password-free URL normalization
// and matching rules shared by the desktop preview and browser integration.
package urlmatch

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	r "bei3mat6.mygo/internal/recordcodec"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var ErrInvalidURL = errors.New("invalid http/https url")

type ParsedURL struct {
	Scheme     string
	Host       string
	BaseDomain string
	IsIP       bool
}

type Status uint8

const (
	StatusMatch Status = iota + 1
	StatusNoMatch
	StatusDisabled
	StatusNotEvaluated
	StatusInvalidRule
	StatusInvalidTarget
)

type RuleResult struct {
	Index  int
	Rule   r.URLRule
	Status Status
	Reason string
}

type EvalResult struct {
	Candidate      bool
	Target         ParsedURL
	TargetErr      error
	Rules          []RuleResult
	MatchedIndexes []int
}

// Parse normalizes an http/https URL into canonical lowercase ASCII host and
// public-suffix base domain. It rejects non-http(s) schemes, credentials
// (userinfo), control characters, and malformed hostnames.
func Parse(raw string) (ParsedURL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 {
		return ParsedURL{}, ErrInvalidURL
	}
	for _, ch := range trimmed {
		if unicode.IsControl(ch) || unicode.IsSpace(ch) {
			return ParsedURL{}, ErrInvalidURL
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Opaque != "" || u.User != nil {
		return ParsedURL{}, ErrInvalidURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ParsedURL{}, ErrInvalidURL
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return ParsedURL{}, ErrInvalidURL
		}
	}
	rawHost := u.Hostname()
	if rawHost == "" {
		return ParsedURL{}, ErrInvalidURL
	}
	if strings.HasSuffix(rawHost, ".") {
		rawHost = strings.TrimSuffix(rawHost, ".")
	}
	if rawHost == "" || strings.HasPrefix(rawHost, ".") || strings.HasSuffix(rawHost, ".") || strings.Contains(rawHost, "..") {
		return ParsedURL{}, ErrInvalidURL
	}
	if addr, err := netip.ParseAddr(rawHost); err == nil {
		return ParsedURL{
			Scheme: scheme,
			Host:   addr.Unmap().String(),
			IsIP:   true,
		}, nil
	}
	asciiHost, err := idna.Lookup.ToASCII(rawHost)
	if err != nil || asciiHost == "" {
		return ParsedURL{}, ErrInvalidURL
	}
	asciiHost = strings.ToLower(strings.TrimSuffix(asciiHost, "."))
	if asciiHost == "" || strings.HasPrefix(asciiHost, ".") || strings.HasSuffix(asciiHost, ".") || strings.Contains(asciiHost, "..") {
		return ParsedURL{}, ErrInvalidURL
	}
	for i := 0; i < len(asciiHost); i++ {
		c := asciiHost[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return ParsedURL{}, ErrInvalidURL
		}
	}
	// Reject shorthand numeric hosts (e.g. 1.2.3 or 127.1) whose final label is all digits.
	lastLabel := asciiHost
	if dot := strings.LastIndexByte(asciiHost, '.'); dot >= 0 {
		lastLabel = asciiHost[dot+1:]
	}
	allDigits := len(lastLabel) > 0
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return ParsedURL{}, ErrInvalidURL
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(asciiHost)
	if err != nil {
		base = ""
	}
	return ParsedURL{
		Scheme:     scheme,
		Host:       asciiHost,
		BaseDomain: base,
	}, nil
}

// Evaluate tests targetRaw against every rule without reading secrets.
// "never" disables only its own row and never vetoes other matching rows.
// Empty or unsupported rule modes are preserved without widening and reported
// as StatusNotEvaluated.
func Evaluate(targetRaw string, rules []r.URLRule) EvalResult {
	target, targetErr := Parse(targetRaw)
	res := EvalResult{
		Target:    target,
		TargetErr: targetErr,
		Rules:     make([]RuleResult, 0, len(rules)),
	}
	for i, rule := range rules {
		rr := evaluateRule(i, target, targetErr, rule)
		res.Rules = append(res.Rules, rr)
		if rr.Status == StatusMatch {
			res.Candidate = true
			res.MatchedIndexes = append(res.MatchedIndexes, i)
		}
	}
	return res
}

func evaluateRule(index int, target ParsedURL, targetErr error, rule r.URLRule) RuleResult {
	switch rule.Match {
	case "":
		return RuleResult{Index: index, Rule: rule, Status: StatusNotEvaluated, Reason: "未启用匹配模式（未参与判断）"}
	case "never":
		return RuleResult{Index: index, Rule: rule, Status: StatusDisabled, Reason: "永不匹配（仅停用本行，不影响其他规则）"}
	case "host", "base_domain":
	default:
		return RuleResult{Index: index, Rule: rule, Status: StatusNotEvaluated, Reason: fmt.Sprintf("暂不支持规则 %q（未参与判断，原样保留）", rule.Match)}
	}

	parsedRule, err := Parse(rule.Value)
	if err != nil {
		return RuleResult{Index: index, Rule: rule, Status: StatusInvalidRule, Reason: "规则网址无效（须为完整 http/https 网址）"}
	}
	if targetErr != nil {
		return RuleResult{Index: index, Rule: rule, Status: StatusInvalidTarget, Reason: "请输入完整的 http/https 测试网址"}
	}
	if parsedRule.Scheme == "https" && target.Scheme != "https" {
		return RuleResult{Index: index, Rule: rule, Status: StatusNoMatch, Reason: "HTTPS 规则不匹配 HTTP 网址"}
	}
	switch rule.Match {
	case "host":
		if parsedRule.Host == target.Host {
			return RuleResult{Index: index, Rule: rule, Status: StatusMatch, Reason: fmt.Sprintf("精确主机命中：%s", parsedRule.Host)}
		}
		return RuleResult{Index: index, Rule: rule, Status: StatusNoMatch, Reason: fmt.Sprintf("主机不同（规则 %s，目标 %s）", parsedRule.Host, target.Host)}
	case "base_domain":
		if parsedRule.BaseDomain == "" || target.BaseDomain == "" {
			return RuleResult{Index: index, Rule: rule, Status: StatusNoMatch, Reason: "无有效公共后缀基础域，无法按基础域匹配"}
		}
		if parsedRule.BaseDomain == target.BaseDomain {
			return RuleResult{Index: index, Rule: rule, Status: StatusMatch, Reason: fmt.Sprintf("基础域命中：%s", parsedRule.BaseDomain)}
		}
		return RuleResult{Index: index, Rule: rule, Status: StatusNoMatch, Reason: fmt.Sprintf("基础域不同（规则 %s，目标 %s）", parsedRule.BaseDomain, target.BaseDomain)}
	}
	return RuleResult{Index: index, Rule: rule, Status: StatusNotEvaluated, Reason: "未参与判断"}
}
