package jsontree

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The limits of json.c.
const (
	MaxDepth   = 64        // JSON_MAX_DEPTH: containers nested deeper are an error.
	MaxMembers = 1024      // JSON_MAX_MEMBERS: the most members an object may have.
	MaxFile    = 256 << 20 // JSON_MAX_FILE: the largest file Read accepts.
	maxDigits  = 32 - 1    // The number buffer of parse_number without its NUL: at most 31 characters with the sign.
)

// ParseError is why Parse refused a document, and the byte where it stopped. Its text is json_parse's.
type ParseError struct {
	Reason string
	Offset int
}

func (e *ParseError) Error() string { return fmt.Sprintf("%s at byte %d", e.Reason, e.Offset) }

type parser struct {
	s     []byte
	pos   int
	error string
}

// fail is parse_fail: it keeps the first reason, and always returns false.
func (p *parser) fail(why string) bool {
	if p.error == "" {
		p.error = why
	}
	return false
}

// peek is the next byte, or -1 at the end.
func (p *parser) peek() int {
	if p.pos < len(p.s) {
		return int(p.s[p.pos])
	}
	return -1
}

func (p *parser) skipSpace() {
	for c := p.peek(); c == ' ' || c == '\t' || c == '\n' || c == '\r'; c = p.peek() {
		p.pos++
	}
}

func (p *parser) hex4() (rune, bool) {
	var out rune
	for i := 0; i < 4; i++ {
		c := p.peek()
		var digit int
		switch {
		case c >= '0' && c <= '9':
			digit = c - '0'
		case c >= 'a' && c <= 'f':
			digit = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			digit = c - 'A' + 10
		default:
			return 0, p.fail(`invalid \u escape`)
		}
		out = out<<4 | rune(digit)
		p.pos++
	}
	return out, true
}

// escape is parse_escape: the escape after a backslash, appended to out.
func (p *parser) escape(out []byte) ([]byte, bool) {
	const from, to = "\"\\/bfnrt", "\"\\/\b\f\n\r\t"
	c := p.peek()
	if c > 0 {
		if i := strings.IndexByte(from, byte(c)); i >= 0 {
			p.pos++
			return append(out, to[i]), true
		}
	}
	if c != 'u' {
		return out, p.fail("invalid escape")
	}
	p.pos++
	code, ok := p.hex4()
	if !ok {
		return out, false
	}
	if code >= 0xdc00 && code <= 0xdfff {
		return out, p.fail("unpaired surrogate")
	}
	if code >= 0xd800 && code <= 0xdbff {
		if len(p.s)-p.pos < 2 || p.s[p.pos] != '\\' || p.s[p.pos+1] != 'u' {
			return out, p.fail("unpaired surrogate")
		}
		p.pos += 2
		low, ok := p.hex4()
		if !ok {
			return out, false
		}
		if low < 0xdc00 || low > 0xdfff {
			return out, p.fail("unpaired surrogate")
		}
		code = 0x10000 + (code-0xd800)<<10 + (low - 0xdc00)
	}
	return encodeUTF8(out, code), true
}

// encodeUTF8 is encode_utf8: unlike utf8.AppendRune, it encodes a lone surrogate as it is, which json.c never asks it
// to do, but which is the specification.
func encodeUTF8(out []byte, code rune) []byte {
	switch {
	case code < 0x80:
		return append(out, byte(code))
	case code < 0x800:
		return append(out, byte(0xc0|code>>6), byte(0x80|code&0x3f))
	case code < 0x10000:
		return append(out, byte(0xe0|code>>12), byte(0x80|code>>6&0x3f), byte(0x80|code&0x3f))
	}
	return append(out, byte(0xf0|code>>18), byte(0x80|code>>12&0x3f), byte(0x80|code>>6&0x3f), byte(0x80|code&0x3f))
}

// text is parse_text: the decoded string.
func (p *parser) text() (string, bool) {
	if p.peek() != '"' {
		return "", p.fail("expected a string")
	}
	p.pos++
	end := p.pos
	for ; end < len(p.s) && p.s[end] != '"'; end++ {
		if p.s[end] == '\\' {
			end++
		}
	}
	if end >= len(p.s) {
		return "", p.fail("unterminated string")
	}
	// Decoding never makes a string longer, so its length in the document is enough.
	out := make([]byte, 0, end-p.pos)
	for p.pos < end {
		if p.s[p.pos] == '\\' {
			p.pos++
			var ok bool
			if out, ok = p.escape(out); !ok {
				return "", false
			}
			continue
		}
		if p.s[p.pos] < 0x20 {
			return "", p.fail("control character in a string")
		}
		n, _ := decodeUTF8(p.s[p.pos:end])
		if n == 0 {
			return "", p.fail("invalid UTF-8")
		}
		out = append(out, p.s[p.pos:p.pos+n]...)
		p.pos += n
	}
	p.pos = end + 1
	return string(out), true
}

func (p *parser) number(node *Node) bool {
	buf := make([]byte, 0, maxDigits+1)
	if p.peek() == '-' {
		buf = append(buf, '-')
		p.pos++
	}
	if c := p.peek(); c < '0' || c > '9' {
		return p.fail("unexpected character")
	}
	digits := p.pos
	c := p.peek()
	for ; c >= '0' && c <= '9'; c = p.peek() {
		if len(buf) >= maxDigits {
			return p.fail("number out of range")
		}
		buf = append(buf, byte(c))
		p.pos++
	}
	if p.s[digits] == '0' && p.pos-digits > 1 {
		return p.fail("number with a leading zero")
	}
	if c == '.' || c == 'e' || c == 'E' {
		return p.fail("only integers are supported")
	}
	v, err := strconv.ParseInt(string(buf), 10, 64)
	if err != nil {
		return p.fail("number out of range")
	}
	node.kind, node.number = kindInt, v
	return true
}

func (p *parser) word(node *Node, word string, k kind, number int64) bool {
	if len(p.s)-p.pos < len(word) || string(p.s[p.pos:p.pos+len(word)]) != word {
		return p.fail("unexpected character")
	}
	p.pos += len(word)
	node.kind, node.number = k, number
	return true
}

func (p *parser) container(node *Node, depth int) bool {
	object := p.peek() == '{'
	closing := int(']')
	if object {
		closing = '}'
	}
	if depth >= MaxDepth {
		return p.fail("nested too deeply")
	}
	node.kind = kindArray
	if object {
		node.kind = kindObject
	}
	p.pos++
	p.skipSpace()
	if p.peek() == closing {
		p.pos++
		return true
	}
	members := 0
	for {
		key, hasKey := "", false
		p.skipSpace()
		if object {
			members++
			if members > MaxMembers {
				return p.fail("too many members in an object")
			}
			var ok bool
			if key, ok = p.text(); !ok {
				return false
			}
			if strings.IndexByte(key, 0) >= 0 || node.find(key) != nil {
				return p.fail("duplicate or invalid member name")
			}
			p.skipSpace()
			if p.peek() != ':' {
				return p.fail("expected ':'")
			}
			p.pos++
			hasKey = true
		}
		child := &Node{kind: kindNull, key: key, hasKey: hasKey}
		node.children = append(node.children, child)
		if !p.value(child, depth+1) {
			return false
		}
		p.skipSpace()
		if p.peek() == closing {
			p.pos++
			return true
		}
		if p.peek() != ',' {
			if object {
				return p.fail("expected ',' or '}'")
			}
			return p.fail("expected ',' or ']'")
		}
		p.pos++
	}
}

func (p *parser) value(node *Node, depth int) bool {
	p.skipSpace()
	switch p.peek() {
	case -1:
		return p.fail("unexpected end")
	case '{', '[':
		return p.container(node, depth)
	case '"':
		s, ok := p.text()
		if !ok {
			return false
		}
		node.kind, node.text = kindString, s
		return true
	case 't':
		return p.word(node, "true", kindBool, 1)
	case 'f':
		return p.word(node, "false", kindBool, 0)
	case 'n':
		return p.word(node, "null", kindNull, 0)
	}
	return p.number(node)
}

// Parse is json_parse: a whole document (RFC 8259), or a *ParseError unless it is valid. It is safe on untrusted
// input: nesting and the number of members of an object are limited. As sslscan only writes integers, other numbers,
// and ones that don't fit an int64, are errors.
func Parse(data []byte) (*Node, error) {
	p := parser{s: data}
	node := &Node{kind: kindNull}
	if p.value(node, 0) {
		p.skipSpace()
		if p.pos == len(p.s) {
			return node, nil
		}
		p.fail("unexpected text after the document")
	}
	return nil, &ParseError{Reason: p.error, Offset: p.pos}
}

// Read is json_read: Parse for a file of at most MaxFile bytes.
func Read(r io.Reader) (*Node, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, errors.New("could not be read")
	}
	if len(data) > MaxFile {
		return nil, fmt.Errorf("larger than %d MiB", MaxFile>>20)
	}
	return Parse(data)
}
