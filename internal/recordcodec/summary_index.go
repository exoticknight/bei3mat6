package recordcodec

import (
	"strings"
	"unicode/utf8"
)

const maxSummaryTextBytes = 65536

func trimUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// SummaryIndex returns the canonical non-secret list subtitle and optional
// extra search keywords for an entry. Both the encrypted summary frame and
// the GUI list/search call this single function so list display and search
// remain identical across summary-only and loaded views.
func SummaryIndex(e Entry) (subtitle, keywords string) {
	switch e.Kind {
	case "login":
		if e.Login != nil {
			user := strings.TrimSpace(e.Login.Username)
			url := strings.TrimSpace(e.Login.URL)
			if user != "" {
				return trimUTF8Bytes(user, maxSummaryTextBytes), trimUTF8Bytes(url, maxSummaryTextBytes)
			}
			host := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
			return trimUTF8Bytes(host, maxSummaryTextBytes), trimUTF8Bytes(url, maxSummaryTextBytes)
		}
	case "totp":
		if e.TOTP != nil {
			p, a := strings.TrimSpace(e.TOTP.Provider), strings.TrimSpace(e.TOTP.Account)
			url := strings.TrimSpace(e.TOTP.URL)
			switch {
			case p != "" && a != "":
				joined := p + " · " + a
				if len(joined) <= maxSummaryTextBytes {
					return joined, trimUTF8Bytes(url, maxSummaryTextBytes)
				}
				return trimUTF8Bytes(p, maxSummaryTextBytes), trimUTF8Bytes(a, maxSummaryTextBytes)
			case a != "":
				return trimUTF8Bytes(a, maxSummaryTextBytes), trimUTF8Bytes(url, maxSummaryTextBytes)
			default:
				return trimUTF8Bytes(p, maxSummaryTextBytes), trimUTF8Bytes(url, maxSummaryTextBytes)
			}
		}
	case "card":
		if e.Card != nil {
			return trimUTF8Bytes(strings.TrimSpace(e.Card.Issuer), maxSummaryTextBytes), ""
		}
	case "phone":
		if e.Phone != nil {
			return trimUTF8Bytes(strings.TrimSpace(e.Phone.Carrier), maxSummaryTextBytes), ""
		}
	case "text":
		// Text body may hold sensitive notes or recovery codes; never index it.
	}
	return "", ""
}
