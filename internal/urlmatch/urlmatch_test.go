package urlmatch

import (
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
)

func TestEvaluateHostAndBaseDomainAndSecurityBoundaries(t *testing.T) {
	cases := []struct {
		name      string
		target    string
		rules     []r.URLRule
		candidate bool
		statuses  []Status
	}{
		{
			name:      "exact host matches same host",
			target:    "https://login.example.com/signin",
			rules:     []r.URLRule{{Value: "https://LOGIN.EXAMPLE.COM:443/app", Match: "host"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
		{
			name:      "exact host rejects sibling subdomain",
			target:    "https://app.example.com",
			rules:     []r.URLRule{{Value: "https://login.example.com", Match: "host"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch},
		},
		{
			name:      "base domain matches sibling subdomain",
			target:    "https://app.example.com/path",
			rules:     []r.URLRule{{Value: "https://login.example.com", Match: "base_domain"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
		{
			name:      "base domain rejects lookalike phishing domains",
			target:    "https://example.com.evil.com",
			rules:     []r.URLRule{{Value: "https://example.com", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch},
		},
		{
			name:      "base domain rejects suffix-attached lookalike",
			target:    "https://notexample.com",
			rules:     []r.URLRule{{Value: "https://example.com", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch},
		},
		{
			name:      "public suffix co.uk separates different registrable domains",
			target:    "https://b.co.uk",
			rules:     []r.URLRule{{Value: "https://a.co.uk", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch},
		},
		{
			name:      "public suffix co.uk matches subdomain of same registrable domain",
			target:    "https://sub.a.co.uk",
			rules:     []r.URLRule{{Value: "https://a.co.uk", Match: "base_domain"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
		{
			name:      "private public suffix github.io separates tenants",
			target:    "https://alice.github.io",
			rules:     []r.URLRule{{Value: "https://bob.github.io", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch},
		},
		{
			name:      "bare public suffix never matches base domain",
			target:    "https://co.uk",
			rules:     []r.URLRule{{Value: "https://co.uk", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch},
		},
		{
			name:      "IDN Unicode and punycode normalize identically",
			target:    "https://xn--mnchen-3ya.de/login",
			rules:     []r.URLRule{{Value: "https://münchen.de", Match: "host"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
		{
			name:      "Chinese IDN matches punycode",
			target:    "https://例子.测试",
			rules:     []r.URLRule{{Value: "https://xn--fsqu00a.xn--0zwm56d", Match: "host"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
		{
			name:      "HTTPS rule never matches HTTP target (downgrade blocked)",
			target:    "http://example.com/login",
			rules:     []r.URLRule{{Value: "https://example.com", Match: "host"}, {Value: "https://example.com", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusNoMatch, StatusNoMatch},
		},
		{
			name:      "HTTP rule allows HTTPS target upgrade",
			target:    "https://example.com",
			rules:     []r.URLRule{{Value: "http://example.com", Match: "host"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
		{
			name:   "never disables only its own row and does not veto overlapping matching rule",
			target: "https://app.example.com",
			rules: []r.URLRule{
				{Value: "https://app.example.com", Match: "never"},
				{Value: "https://example.com", Match: "base_domain"},
			},
			candidate: true,
			statuses:  []Status{StatusDisabled, StatusMatch},
		},
		{
			name:   "empty and unsupported modes are preserved as not evaluated without widening",
			target: "https://example.com/login",
			rules: []r.URLRule{
				{Value: "https://example.com", Match: ""},
				{Value: "https://example.com/login", Match: "exact"},
				{Value: "https://example.com/", Match: "starts_with"},
			},
			candidate: false,
			statuses:  []Status{StatusNotEvaluated, StatusNotEvaluated, StatusNotEvaluated},
		},
		{
			name:      "userinfo phishing URL is rejected",
			target:    "https://example.com@evil.com/login",
			rules:     []r.URLRule{{Value: "https://example.com", Match: "host"}},
			candidate: false,
			statuses:  []Status{StatusInvalidTarget},
		},
		{
			name:      "IP address matches host only, never base_domain",
			target:    "https://127.0.0.1:8443",
			rules:     []r.URLRule{{Value: "https://127.0.0.1", Match: "host"}, {Value: "https://127.0.0.1", Match: "base_domain"}},
			candidate: true,
			statuses:  []Status{StatusMatch, StatusNoMatch},
		},
		{
			name:      "invalid ports 0 and >65535 are rejected",
			target:    "https://example.com:99999",
			rules:     []r.URLRule{{Value: "https://example.com:0", Match: "host"}, {Value: "https://example.com", Match: "host"}},
			candidate: false,
			statuses:  []Status{StatusInvalidRule, StatusInvalidTarget},
		},
		{
			name:      "shorthand numeric host 1.2.3 is rejected instead of matching base domain 2.3",
			target:    "https://1.2.3",
			rules:     []r.URLRule{{Value: "https://9.2.3", Match: "base_domain"}},
			candidate: false,
			statuses:  []Status{StatusInvalidRule},
		},
		{
			name:      "IDN full-width trailing dot normalizes consistently with ASCII",
			target:    "https://例子.测试。",
			rules:     []r.URLRule{{Value: "https://例子.测试.", Match: "host"}},
			candidate: true,
			statuses:  []Status{StatusMatch},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(tc.target, tc.rules)
			if got.Candidate != tc.candidate {
				t.Fatalf("Candidate = %v, want %v (results=%+v)", got.Candidate, tc.candidate, got.Rules)
			}
			if len(got.Rules) != len(tc.statuses) {
				t.Fatalf("len(Rules) = %d, want %d", len(got.Rules), len(tc.statuses))
			}
			for i, want := range tc.statuses {
				if got.Rules[i].Status != want {
					t.Fatalf("rule[%d] status = %v (%s), want %v", i, got.Rules[i].Status, got.Rules[i].Reason, want)
				}
			}
		})
	}
}
