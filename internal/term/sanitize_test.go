package term

import "testing"

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"":                         "",
		"plain text\tand tab":      "plain text\tand tab",
		"a\x1b[2Jb":                "a?[2Jb",
		"line\r\nnext\x00\x7f":     "line??next??",
		"caf\xc3\xa9 \xe2\x80\xae": "caf\xc3\xa9 \xe2\x80\xae", // UTF-8, and bytes that are not valid UTF-8, are kept.
		"\xff\x1b":                 "\xff?",
	} {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}
