package term

import "testing"

// r is the UTF-8 for code point c, written this way so that no format character appears in the source.
func r(c rune) string { return string(c) }

func TestSanitize(t *testing.T) {
	cases := [][2]string{
		{"", ""},
		{"plain text\tand tab", "plain text\tand tab"},
		{"caf" + r(0xe9) + " " + r(0x4e2d), "caf" + r(0xe9) + " " + r(0x4e2d)},
		{"a\x1b[2Jb", "a?[2Jb"},
		{"line\r\nnext\x00\x7f", "line??next??"},
		{r(0x9b) + "2J", "?2J"}, // C1 CSI, as a rune (bytes c2 9b).
		{"\x9b2J", "?2J"},       // ...and as a raw byte, which is not valid UTF-8.
		{"\xff\x1b", "??"},      // Other invalid bytes.
		{"evil" + r(0x202e) + "txt.exe", "evil?txt.exe"},
		{"a" + r(0x200b) + "b" + r(0xfeff) + "c" + r(0x2066) + "d", "a?b?c?d"}, // Zero-width space, BOM, bidi isolate.
		{"x" + r(0x2028) + "y" + r(0x2029) + "z", "x?y?z"},                     // Line and paragraph separators.
	}
	for _, c := range cases {
		if got := Sanitize(c[0]); got != c[1] {
			t.Errorf("Sanitize(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}
