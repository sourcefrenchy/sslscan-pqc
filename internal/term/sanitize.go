package term

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitize returns text from the network or from a file, made safe to print on a console, so that a server or a file
// can't move the cursor, clear the screen or hide text.  Each of these becomes '?': control characters other than tab
// (C0, DEL and C1, as runes), bytes that are not valid UTF-8 (a raw 0x9b is CSI on some terminals), format characters
// such as the bidirectional overrides, and the line and paragraph separators.  Text from JSON files is already escaped
// by jsontree's writer, as in C; this is for everything else.
func Sanitize(s string) string {
	if strings.IndexFunc(s, unsafe) < 0 && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && n == 1) || unsafe(r) {
			b.WriteByte('?')
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

func unsafe(r rune) bool {
	return (r != '\t' && unicode.IsControl(r)) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029
}
