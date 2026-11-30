package recordcodec

import (
	"strings"
	"time"
)

// ParseCardExpiry parses the three supported month/year forms for card records.
func ParseCardExpiry(expiry string) (time.Time, bool) {
	expiry = strings.TrimSpace(expiry)
	if month, year, ok := strings.Cut(expiry, "/"); ok && len(strings.TrimSpace(year)) == 2 {
		expiry = strings.TrimSpace(month) + "/20" + strings.TrimSpace(year)
	} else if ok {
		expiry = strings.TrimSpace(month) + "/" + strings.TrimSpace(year)
	}
	for _, layout := range []string{"1/2006", "2006-01"} {
		if date, err := time.Parse(layout, expiry); err == nil && date.Year() >= 1900 {
			return date, true
		}
	}
	return time.Time{}, false
}
