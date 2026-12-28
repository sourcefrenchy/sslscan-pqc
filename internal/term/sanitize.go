package term

import "strings"

// Sanitize returns text from the network or from a file, made safe to print on a console: each byte below 0x20 other
// than tab, and 0x7f, becomes '?', so that a server or a file can't move the cursor, clear the screen or hide text.
// Text from JSON files is already escaped by jsontree's writer, as in C; this is for everything else.
func Sanitize(s string) string {
	if strings.IndexFunc(s, unsafe) < 0 {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if (c < 0x20 && c != '\t') || c == 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}

func unsafe(r rune) bool {
	return (r < 0x20 && r != '\t') || r == 0x7f
}
