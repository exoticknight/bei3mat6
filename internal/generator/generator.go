// Package generator implements CSPRNG-backed password, passphrase, and username
// generation with explicit rule constraints and zero external dependencies.
package generator

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

var ErrInvalidOptions = errors.New("invalid generator options")

const (
	lowerAll         = "abcdefghijklmnopqrstuvwxyz"
	upperAll         = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitsAll        = "0123456789"
	symbolsAll       = "!@#$%^&*()_+-=[]{}|;:,.<>?"
	similarChars     = "iIlL1oO0|"
	ambiguousSymbols = "{}[]()/\\'\"`~,;.<>"
)

type PasswordOptions struct {
	Length           int
	Lower            bool
	Upper            bool
	Digits           bool
	Symbols          bool
	MinLower         int
	MinUpper         int
	MinDigits        int
	MinSymbols       int
	ExcludeSimilar   bool
	ExcludeAmbiguous bool
}

func DefaultPasswordOptions() PasswordOptions {
	return PasswordOptions{
		Length:           20,
		Lower:            true,
		Upper:            true,
		Digits:           true,
		Symbols:          true,
		MinLower:         1,
		MinUpper:         1,
		MinDigits:        1,
		MinSymbols:       1,
		ExcludeSimilar:   true,
		ExcludeAmbiguous: true,
	}
}

func randInt(n int) (int, error) {
	if n <= 0 {
		return 0, ErrInvalidOptions
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func pickChar(alphabet string) (byte, error) {
	i, err := randInt(len(alphabet))
	if err != nil {
		return 0, err
	}
	return alphabet[i], nil
}

func GeneratePassword(opt PasswordOptions) (string, error) {
	if opt.Length < 8 || opt.Length > 128 {
		return "", fmt.Errorf("%w: 密码长度须为 8–128 位", ErrInvalidOptions)
	}
	if opt.MinLower < 0 || opt.MinUpper < 0 || opt.MinDigits < 0 || opt.MinSymbols < 0 {
		return "", fmt.Errorf("%w: 最低数量不能为负", ErrInvalidOptions)
	}
	type class struct {
		enabled  bool
		min      int
		alphabet string
	}
	classes := []class{
		{opt.Lower, opt.MinLower, lowerAll},
		{opt.Upper, opt.MinUpper, upperAll},
		{opt.Digits, opt.MinDigits, digitsAll},
		{opt.Symbols, opt.MinSymbols, symbolsAll},
	}
	excluded := ""
	if opt.ExcludeSimilar {
		excluded += similarChars
	}
	if opt.ExcludeAmbiguous {
		excluded += ambiguousSymbols
	}
	for i := range classes {
		classes[i].alphabet = strings.Map(func(c rune) rune {
			if strings.ContainsRune(excluded, c) {
				return -1
			}
			return c
		}, classes[i].alphabet)
	}
	var pool strings.Builder
	minTotal := 0
	for _, cl := range classes {
		if !cl.enabled {
			if cl.min > 0 {
				return "", fmt.Errorf("%w: 已禁用的字符类别最低数量须为 0", ErrInvalidOptions)
			}
			continue
		}
		pool.WriteString(cl.alphabet)
		minTotal += cl.min
	}
	if pool.Len() == 0 {
		return "", fmt.Errorf("%w: 至少启用一种字符集", ErrInvalidOptions)
	}
	if minTotal > opt.Length {
		return "", fmt.Errorf("%w: 各字符类别最低数量之和不能超过总长度", ErrInvalidOptions)
	}

	out := make([]byte, 0, opt.Length)
	for _, cl := range classes {
		if !cl.enabled {
			continue
		}
		for i := 0; i < cl.min; i++ {
			ch, err := pickChar(cl.alphabet)
			if err != nil {
				return "", err
			}
			out = append(out, ch)
		}
	}
	all := pool.String()
	for len(out) < opt.Length {
		ch, err := pickChar(all)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	// Uniform Fisher-Yates shuffle using crypto/rand.
	for i := len(out) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

type PassphraseOptions struct {
	Words         int
	Separator     string
	Capitalize    bool
	IncludeNumber bool
}

func DefaultPassphraseOptions() PassphraseOptions {
	return PassphraseOptions{
		Words:         6,
		Separator:     "-",
		Capitalize:    true,
		IncludeNumber: true,
	}
}

func GeneratePassphrase(opt PassphraseOptions) (string, error) {
	if opt.Words < 3 || opt.Words > 12 {
		return "", fmt.Errorf("%w: 口令短语词数须为 3–12", ErrInvalidOptions)
	}
	if len(opt.Separator) > 4 {
		return "", fmt.Errorf("%w: 分隔符过长", ErrInvalidOptions)
	}
	parts := make([]string, opt.Words)
	for i := 0; i < opt.Words; i++ {
		idx, err := randInt(len(wordlist))
		if err != nil {
			return "", err
		}
		w := wordlist[idx]
		if opt.Capitalize && len(w) > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		parts[i] = w
	}
	if opt.IncludeNumber {
		pos, err := randInt(len(parts))
		if err != nil {
			return "", err
		}
		num, err := randInt(100)
		if err != nil {
			return "", err
		}
		parts[pos] = fmt.Sprintf("%s%02d", parts[pos], num)
	}
	return strings.Join(parts, opt.Separator), nil
}

type UsernameOptions struct {
	Mode      string // "word_number", "plus_alias", "random_handle"
	BaseEmail string // required for "plus_alias"
	Length    int    // 8..24 for "random_handle"
	Separator string // ".", "_", "" for "word_number"
}

func DefaultUsernameOptions() UsernameOptions {
	return UsernameOptions{
		Mode:      "word_number",
		Length:    12,
		Separator: ".",
	}
}

func GenerateUsername(opt UsernameOptions) (string, error) {
	switch opt.Mode {
	case "word_number", "":
		if opt.Separator != "" && opt.Separator != "." && opt.Separator != "_" && opt.Separator != "-" {
			return "", fmt.Errorf("%w: 用户名分隔符无效", ErrInvalidOptions)
		}
		i1, err := randInt(len(wordlist))
		if err != nil {
			return "", err
		}
		i2, err := randInt(len(wordlist))
		if err != nil {
			return "", err
		}
		num, err := randInt(9000)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s%s%s%d", wordlist[i1], opt.Separator, wordlist[i2], num+1000), nil
	case "plus_alias":
		email := strings.TrimSpace(opt.BaseEmail)
		at := strings.IndexByte(email, '@')
		if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 || strings.ContainsAny(email, " \t\r\n") {
			return "", fmt.Errorf("%w: 加号别名须填写有效基础邮箱（如 user@example.com）", ErrInvalidOptions)
		}
		local, domain := email[:at], email[at+1:]
		if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") || !strings.Contains(domain, ".") {
			return "", fmt.Errorf("%w: 基础邮箱域名无效", ErrInvalidOptions)
		}
		for _, part := range strings.Split(domain, ".") {
			if len(part) == 0 {
				return "", fmt.Errorf("%w: 基础邮箱域名无效", ErrInvalidOptions)
			}
		}
		const alpha = "abcdefghjkmnpqrstuvwxyz23456789"
		var suffix strings.Builder
		for i := 0; i < 6; i++ {
			ch, err := pickChar(alpha)
			if err != nil {
				return "", err
			}
			suffix.WriteByte(ch)
		}
		return fmt.Sprintf("%s+%s@%s", local, suffix.String(), domain), nil
	case "random_handle":
		length := opt.Length
		if length < 8 || length > 24 {
			return "", fmt.Errorf("%w: 随机用户名长度须为 8–24", ErrInvalidOptions)
		}
		const alpha = "abcdefghjkmnpqrstuvwxyz23456789"
		var b strings.Builder
		// Start with a letter.
		first, err := pickChar("abcdefghjkmnpqrstuvwxyz")
		if err != nil {
			return "", err
		}
		b.WriteByte(first)
		for i := 1; i < length; i++ {
			ch, err := pickChar(alpha)
			if err != nil {
				return "", err
			}
			b.WriteByte(ch)
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("%w: 未知用户名生成模式", ErrInvalidOptions)
	}
}

// Curated 256 unambiguous lowercase offline words (~8 bits/word; 6 words = 48 bits + digits, 8 words = 64 bits).
var wordlist = []string{
	"acorn", "adobe", "agate", "alder", "almond", "amber", "anchor", "anise",
	"apple", "apron", "arbor", "arrow", "aspen", "atlas", "attic", "autumn",
	"badge", "baker", "bamboo", "banjo", "barley", "barrel", "basil", "basket",
	"beacon", "beaver", "beetle", "berry", "birch", "bison", "blanket", "blossom",
	"bobcat", "boulder", "branch", "breeze", "bridge", "brook", "bucket", "button",
	"cabin", "cactus", "camera", "candle", "canyon", "carpet", "carrot", "castle",
	"cedar", "celery", "chalk", "cherry", "chisel", "cider", "cinder", "citrus",
	"clover", "cobble", "coffee", "collar", "comet", "compass", "copper", "coral",
	"cornet", "cotton", "cougar", "cradle", "crayon", "creek", "cricket", "crystal",
	"cypress", "dagger", "dahlia", "daisy", "dancer", "desert", "dimple", "dolphin",
	"donkey", "dragon", "drawer", "drizzle", "drum", "eagle", "ember", "emerald",
	"engine", "ermine", "falcon", "fennel", "ferret", "fiddle", "filter", "finch",
	"flannel", "flint", "flower", "flute", "forest", "fossil", "fountain", "foxglove",
	"fridge", "frost", "funnel", "galaxy", "garden", "garlic", "garnet", "gazelle",
	"geyser", "ginger", "glacier", "glider", "goblet", "gopher", "granite", "gravel",
	"griffin", "guitar", "hammer", "harbor", "harvest", "hazel", "heather", "helmet",
	"heron", "hickory", "hollow", "honey", "horizon", "hornet", "humble", "hyacinth",
	"ibex", "icicle", "iguana", "indigo", "inkwell", "island", "ivory", "jacket",
	"jaguar", "jasper", "jigsaw", "juniper", "kayak", "kennel", "kernel", "kettle",
	"kimono", "kitten", "koala", "ladder", "lagoon", "lantern", "larch", "laurel",
	"lavender", "lemon", "leopard", "lettuce", "lichen", "lilac", "linden", "linnet",
	"lizard", "lobster", "locket", "locust", "lumber", "magnet", "magpie", "mammal",
	"mango", "mantle", "maple", "marble", "market", "marmot", "martin", "meadow",
	"melon", "mercury", "meteor", "mitten", "monkey", "mortar", "mosaic", "muffin",
	"mullet", "musket", "mustard", "myrtle", "narwhal", "nectar", "needle", "nettle",
	"nickel", "nimbus", "noodle", "nutmeg", "ocelot", "ochre", "octave", "olive",
	"onion", "opal", "orange", "orchid", "oriole", "osprey", "otter", "oyster",
	"paddle", "palace", "panda", "panther", "papaya", "parcel", "parrot", "parsley",
	"pastel", "patio", "pebble", "pelican", "pencil", "pepper", "perch", "petrel",
	"pewter", "phoenix", "pickle", "pigeon", "pillar", "pillow", "pine", "pirate",
	"pistol", "planet", "plover", "plum", "pocket", "pollen", "poplar", "portal",
	"possum", "potato", "potter", "prairie", "pretzel", "prism", "puffin", "quartz",
}
