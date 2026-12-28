package jsontree

import (
	"bufio"
	"io"
	"strconv"
)

// decodeUTF8 is decode_utf8 in json.c: the length of the valid UTF-8 character at the start of s and its code point,
// or 0. It is stricter than Go's decoder only in what it calls a character, never in what it accepts.
func decodeUTF8[T string | []byte](s T) (int, rune) {
	smallest := [...]rune{0, 0, 0x80, 0x800, 0x10000}
	c := s[0]
	n := 0
	switch {
	case c < 0x80:
		n = 1
	case c&0xe0 == 0xc0:
		n = 2
	case c&0xf0 == 0xe0:
		n = 3
	case c&0xf8 == 0xf0:
		n = 4
	}
	if n == 0 || n > len(s) {
		return 0, 0
	}
	code := rune(c)
	if n > 1 {
		code = rune(c & (0xff >> (n + 1)))
	}
	for i := 1; i < n; i++ {
		if s[i]&0xc0 != 0x80 {
			return 0, 0
		}
		code = code<<6 | rune(s[i]&0x3f)
	}
	if code < smallest[n] || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) {
		return 0, 0
	}
	return n, code
}

const hexDigits = "0123456789abcdef"

// writeEscaped is write_escaped in json.c. Control characters are escaped, so the output is also safe to show on a
// terminal, and so are invisible and direction-changing characters, which can disguise text. Invalid UTF-8 becomes
// U+FFFD.
func writeEscaped(w *bufio.Writer, s string) {
	for i := 0; i < len(s); {
		n, code := decodeUTF8(s[i:])
		switch {
		case n == 0:
			w.WriteString("\\ufffd")
			i++
			continue
		case code == '"' || code == '\\':
			w.WriteByte('\\')
			w.WriteByte(byte(code))
		case code == '\n':
			w.WriteString(`\n`)
		case code < 0x20 || (code >= 0x7f && code < 0xa0) || (code >= 0x200b && code <= 0x200f) ||
			(code >= 0x2028 && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || code == 0xfeff:
			w.WriteString(`\u`)
			for shift := 12; shift >= 0; shift -= 4 {
				w.WriteByte(hexDigits[code>>shift&0xf])
			}
		default:
			w.WriteString(s[i : i+n])
		}
		i += n
	}
}

func writeString(w *bufio.Writer, s string) {
	w.WriteByte('"')
	writeEscaped(w, s)
	w.WriteByte('"')
}

// WriteText is json_write_text: text with the same escapes but no quotes, to show text from a server or a file on a
// terminal. As in C, the text ends at the first NUL byte.
func WriteText(w io.Writer, s string) {
	bw := bufio.NewWriter(w)
	writeEscaped(bw, cString(s))
	bw.Flush()
}

// indent writes a newline and the spaces of printf's "\n%*s" with an empty string: a negative width counts as its
// absolute value.
func indent(w *bufio.Writer, width int) {
	if width < 0 {
		width = -width
	}
	w.WriteByte('\n')
	for ; width > 0; width-- {
		w.WriteByte(' ')
	}
}

func write(w *bufio.Writer, n *Node, depth int) {
	if n == nil {
		w.WriteString("null") // json.c would crash.
		return
	}
	switch n.kind {
	case kindString:
		writeString(w, n.text)
		return
	case kindInt:
		w.WriteString(strconv.FormatInt(n.number, 10))
		return
	case kindBool:
		if n.number != 0 {
			w.WriteString("true")
		} else {
			w.WriteString("false")
		}
		return
	case kindNull:
		w.WriteString("null")
		return
	}

	opening, closing := byte('{'), byte('}')
	if n.kind == kindArray {
		opening, closing = '[', ']'
	}
	w.WriteByte(opening)
	for i, child := range n.children {
		indent(w, 2*(depth+1))
		if n.kind == kindObject {
			writeString(w, child.key)
			w.WriteString(": ")
		}
		write(w, child, depth+1)
		if i < len(n.children)-1 {
			w.WriteByte(',')
		}
	}
	if len(n.children) > 0 {
		indent(w, 2*depth)
	}
	w.WriteByte(closing)
}

// Write is json_write: writes the node, indented as if it were 'depth' levels deep, without a final newline. It
// returns the first error from w; json.c leaves that to the caller's ferror.
func (n *Node) Write(w io.Writer, depth int) error {
	bw := bufio.NewWriter(w)
	write(bw, n, depth)
	return bw.Flush()
}
