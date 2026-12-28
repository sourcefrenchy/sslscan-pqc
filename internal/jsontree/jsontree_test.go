package jsontree

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests are those of tests/test_json.c, in the same order.

func written(t *testing.T, n *Node, depth int) string {
	t.Helper()
	var b bytes.Buffer
	if err := n.Write(&b, depth); err != nil {
		t.Fatalf("Write: %v", err)
	}
	return b.String()
}

func check(t *testing.T, n *Node, want string) {
	t.Helper()
	if got := written(t, n, 0); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func checkText(t *testing.T, text, want string) {
	t.Helper()
	a := NewArray()
	a.AddText("", []byte(text))
	check(t, a, "[\n  \""+want+"\"\n]")
}

func ptr(s string) *string { return &s }

func TestJSONReading(t *testing.T) {
	o := NewObject()
	o.AddString("s", ptr("text"))
	o.AddInt("n", 7)
	o.AddBool("t", true)
	o.AddBool("f", false)
	o.AddString("null", nil)
	a := o.AddArray("a")
	a.AddInt("", 1)
	a.AddInt("", 2)

	if s, ok := o.Member("s").String(); !ok || s != "text" {
		t.Errorf(`Member("s").String() = %q, %v`, s, ok)
	}
	if got := o.Member("n").Int(-1); got != 7 {
		t.Errorf(`Member("n").Int = %d`, got)
	}
	if got := o.Member("s").Int(-1); got != -1 {
		t.Errorf(`Member("s").Int = %d`, got)
	}
	if !o.Member("t").True() || o.Member("f").True() || o.Member("n").True() {
		t.Error("True")
	}
	if _, ok := o.Member("null").String(); ok {
		t.Error("null is a string")
	}
	if _, ok := o.Member("n").String(); ok {
		t.Error("an int is a string")
	}
	if o.Member("missing") != nil {
		t.Error("missing member found")
	}
	if a.Member("s") != nil {
		t.Error("arrays have no members")
	}
	var none *Node
	if none.Member("s") != nil || none.Children() != nil || none.Key() != "" {
		t.Error("nil node")
	}
	if _, ok := none.String(); ok || none.Int(3) != 3 || none.True() || !none.IsEmpty() {
		t.Error("nil node values")
	}
	if o.Member("s").Children() != nil {
		t.Error("a string has children")
	}

	// Items are only ever added to arrays, never to an object or a string under the same key.
	o.AddObject("obj")
	if o.GetArray("obj") != nil || o.GetArray("s") != nil {
		t.Error("GetArray returned a non-array")
	}
	if o.AddItem("obj") != nil || o.AddItem("s") != nil {
		t.Error("AddItem added to a non-array")
	}

	var sum int64
	count := 0
	for _, n := range o.Member("a").Children() {
		sum += n.Int(0)
		count++
	}
	if sum != 3 || count != 2 {
		t.Errorf("sum %d count %d", sum, count)
	}
	if k := o.Children()[0].Key(); k != "s" {
		t.Errorf("first key %q", k)
	}
}

func parseCheck(t *testing.T, text string, want *string) {
	t.Helper()
	n, err := Parse([]byte(text))
	if want == nil {
		if n != nil || err == nil || err.Error() == "" {
			t.Errorf("Parse(%q) = %v, %v; want an error", text, n, err)
		}
		return
	}
	if err != nil {
		t.Errorf("Parse(%q): %v", text, err)
		return
	}
	if got := written(t, n, 0); got != *want {
		t.Errorf("parsed %q: got %q, want %q", text, got, *want)
	}
}

func good(t *testing.T, text, want string) { t.Helper(); parseCheck(t, text, &want) }
func bad(t *testing.T, text string)        { t.Helper(); parseCheck(t, text, nil) }

func TestJSONParsing(t *testing.T) {
	good(t, " {\"a\" : [1,-2 , 0], \"b\":{}, \"c\":null,\"d\":true,\"e\":false}\n",
		"{\n  \"a\": [\n    1,\n    -2,\n    0\n  ],\n  \"b\": {},\n  \"c\": null,\n  \"d\": true,\n  \"e\": false\n}")
	good(t, "\"\\\"\\\\\\/\\n\\u0041\\u00e9\\ud83d\\udd12\"", "\"\\\"\\\\/\\nA\xc3\xa9\xf0\x9f\x94\x92\"")
	good(t, "\"a\\u0000b\"", "\"a\\u0000b\"")
	good(t, "[]", "[]")
	good(t, "-0", "0")
	for _, s := range []string{"", " ", "{", "[", "[1,]", "{\"a\":1,}", "{\"a\"}", "{a:1}", "[1 2]", "[1]]",
		"01", "-", "1.5", "1e3", "99999999999999999999999", "+1", "nul", "truex",
		"\"a", "\"a\\\"", "\"\\x\"", "\"\\u12\"", "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"",
		"\"a\nb\"", "\"\xff\"", "\"\xc3\"", "{\"a\":1,\"a\":2}", "{\"a\\u0000\":1}", "1\x00"} {
		bad(t, s)
	}

	// The limits.
	for extra := 0; extra < 2; extra++ {
		n := MaxDepth + extra
		deep := strings.Repeat("[", n) + strings.Repeat("]", n)
		node, err := Parse([]byte(deep))
		if (node != nil) != (extra == 0) {
			t.Errorf("depth %d: %v", n, err)
		}
	}
	o := NewObject()
	for i := 0; i <= MaxMembers; i++ {
		o.AddInt(fmt.Sprintf("k%d", i), int64(i))
		if i < MaxMembers-1 {
			continue
		}
		var b bytes.Buffer
		if err := o.Write(&b, 0); err != nil {
			t.Fatal(err)
		}
		node, err := Read(&b)
		if (node != nil) != (i < MaxMembers) {
			t.Errorf("%d members: %v", i+1, err)
		}
	}

	list := NewArray()
	list.Append(NewObject())
	list.Append(NewArray())
	list.Append(nil)
	var none *Node
	none.Append(NewObject())
	NewObject().Append(NewObject())
	check(t, list, "[\n  {},\n  []\n]")
}

func TestJSONWriting(t *testing.T) {
	o := NewObject()
	check(t, o, "{}")
	o.AddInt("n", -5)
	o.AddBool("b", true)
	o.AddString("s", nil)
	o.AddArray("a")
	check(t, o, "{\n  \"n\": -5,\n  \"b\": true,\n  \"s\": null,\n  \"a\": []\n}")

	// A second value for a key replaces the first, whatever its type.
	o.AddItem("a").AddInt("x", 1)
	o.AddItem("a").AddInt("x", 2)
	o.AddFormat("s", "%s-%d", "v", 7)
	o.AddBool("n", false)
	check(t, o, "{\n  \"n\": false,\n  \"b\": true,\n  \"s\": \"v-7\",\n  \"a\": [\n    {\n      \"x\": 1\n    },\n    {\n      \"x\": 2\n    }\n  ]\n}")
	o.AddInt("a", 1)
	o.AddInt("s", 1)
	check(t, o, "{\n  \"n\": false,\n  \"b\": true,\n  \"s\": 1,\n  \"a\": 1\n}")

	// Without a parent nothing happens.
	var none *Node
	none.AddItem("a").AddString("k", ptr("v"))
	none.AddFormat("k", "%d", 1)
	none.AddObject("k").AddText("k", []byte("v"))
	none.AddArray("k").AddInt("", 1)
	none.AddBool("k", true)
	if none.GetArray("k") != nil || none.AddItem("k") != nil {
		t.Error("nil parent")
	}
}

func TestJSONEscapes(t *testing.T) {
	checkText(t, "a\"b\\c/\n\t", "a\\\"b\\\\c/\\n\\u0009")
	checkText(t, "nul\x00\x1b[31m\x7f", "nul\\u0000\\u001b[31m\\u007f")
	checkText(t, "\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x92", "\xc3\xa9 \xe2\x82\xac \xf0\x9f\x94\x92")
	checkText(t, "\xc2\x9b", "\\u009b")                                                              // A terminal control character.
	checkText(t, "\xe9t\xe9", "\\ufffdt\\ufffd")                                                     // Latin-1.
	checkText(t, "\xe2\x82", "\\ufffd\\ufffd")                                                       // Cut short.
	checkText(t, "\xc0\xaf", "\\ufffd\\ufffd")                                                       // Overlong.
	checkText(t, "\xed\xa0\x80", "\\ufffd\\ufffd\\ufffd")                                            // Surrogate.
	checkText(t, "\xf4\x90\x80\x80", "\\ufffd\\ufffd\\ufffd\\ufffd")                                 // Above U+10FFFF.
	checkText(t, "\xff", "\\ufffd")                                                                  //
	checkText(t, "a\xe2\x80\xae"+"b", "a\\u202eb")                                                   // Right-to-left override.
	checkText(t, "\xe2\x80\x8b\xe2\x80\xa8\xe2\x81\xa6\xef\xbb\xbf", "\\u200b\\u2028\\u2066\\ufeff") // Invisible.
}

// The rest goes beyond test_json.c: behaviour of json.c that its callers rely on.

func TestJSONCStrings(t *testing.T) {
	// json_add_string, json_add_format and keys are C strings: they end at the first NUL byte.
	o := NewObject()
	o.AddString("k\x00ignored", ptr("a\x00b"))
	o.AddFormat("f", "%s", "c\x00d")
	check(t, o, "{\n  \"k\": \"a\",\n  \"f\": \"c\"\n}")
	if o.Member("k\x00other") == nil {
		t.Error("key not cut at NUL")
	}
	// json_add_format writes into a buffer of 2048 bytes.
	o.AddFormat("long", "%s", strings.Repeat("x", 3000))
	if s, _ := o.Member("long").String(); len(s) != 2047 {
		t.Errorf("formatted length %d", len(s))
	}
	// json_add_text keeps every byte, but json_string's callers read a C string: up to the first NUL.
	a := NewArray()
	a.AddText("", []byte("a\x00b"))
	check(t, a, "[\n  \"a\\u0000b\"\n]")
	if s, ok := a.Children()[0].String(); !ok || s != "a" {
		t.Errorf("text %q %v", s, ok)
	}
	// So does a parsed \u0000, as in a --baseline or --report file.
	p, err := Parse([]byte(`{"id":"pqc-kex\u0000x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := p.Member("id").String(); s != "pqc-kex" {
		t.Errorf("parsed %q", s)
	}
	check(t, p, "{\n  \"id\": \"pqc-kex\\u0000x\"\n}")
}

func TestJSONWriteDepth(t *testing.T) {
	o := NewObject()
	o.AddArray("a").AddInt("", 1)
	if got, want := written(t, o, 2), "{\n      \"a\": [\n        1\n      ]\n    }"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestJSONWriteText(t *testing.T) {
	var b bytes.Buffer
	WriteText(&b, "a\x1b[2J\xe2\x80\xae\"\n\x00hidden")
	if got, want := b.String(), "a\\u001b[2J\\u202e\\\"\\n"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestJSONScalarParent(t *testing.T) {
	// As in C, adding to a string adds nothing that is written or read back.
	o := NewObject()
	o.AddString("s", ptr("v"))
	o.Member("s").AddInt("k", 1)
	check(t, o, "{\n  \"s\": \"v\"\n}")
	if o.Member("s").Children() != nil {
		t.Error("string with children")
	}
}

func TestJSONParseErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"", "unexpected end at byte 0"},
		{"[1,]", "unexpected character at byte 3"},
		{"\"a", "unterminated string at byte 1"},
		{"\"\\u12\"", "invalid \\u escape at byte 5"},
		{"01", "number with a leading zero at byte 2"},
		{"1.5", "only integers are supported at byte 1"},
		{"99999999999999999999", "number out of range at byte 20"},
		{"{\"a\":1,\"a\":2}", "duplicate or invalid member name at byte 10"},
		{"[1]]", "unexpected text after the document at byte 3"},
		{"{\"a\" 1}", "expected ':' at byte 5"},
		{"[1 2]", "expected ',' or ']' at byte 3"},
		{"{\"a\":1 2}", "expected ',' or '}' at byte 7"},
		{"{1:2}", "expected a string at byte 1"},
		{"\"\x01\"", "control character in a string at byte 1"},
		{"\"\xff\"", "invalid UTF-8 at byte 1"},
		{"\"\\x\"", "invalid escape at byte 2"},
		{"\"\\ud800x\"", "unpaired surrogate at byte 7"},
		{strings.Repeat("[", 65), "nested too deeply at byte 64"},
		{strings.Repeat("9", 40), "number out of range at byte 31"},
	} {
		n, err := Parse([]byte(c.text))
		var pe *ParseError
		if n != nil || !errors.As(err, &pe) || err.Error() != c.want {
			t.Errorf("Parse(%q) = %v, %v; want %q", c.text, n, err, c.want)
		}
	}
}

func TestJSONNumbers(t *testing.T) {
	good(t, "9223372036854775807", "9223372036854775807")
	good(t, "-9223372036854775808", "-9223372036854775808")
	bad(t, "9223372036854775808")
	bad(t, "-9223372036854775809")
	o := NewObject()
	o.AddInt("min", -1<<63)
	check(t, o, "{\n  \"min\": -9223372036854775808\n}")
}

func TestJSONRead(t *testing.T) {
	n, err := Read(strings.NewReader(` {"a": 1} `))
	if err != nil || n.Member("a").Int(0) != 1 {
		t.Fatalf("Read: %v, %v", n, err)
	}
	if _, err := Read(errReader{}); err == nil || err.Error() != "could not be read" {
		t.Errorf("Read error: %v", err)
	}
	if _, err := Read(&endless{}); err == nil || err.Error() != "larger than 256 MiB" {
		t.Errorf("Read of a large file: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

// endless is an unending stream of spaces.
type endless struct{}

func (*endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

type failingWriter struct{ after int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.after {
		n := w.after
		w.after = 0
		return n, errors.New("disk full")
	}
	w.after -= len(p)
	return len(p), nil
}

func TestJSONWriteError(t *testing.T) {
	o := NewObject()
	for i := 0; i < 1000; i++ {
		o.AddString(fmt.Sprint(i), ptr(strings.Repeat("x", 100)))
	}
	if err := o.Write(&failingWriter{after: 5000}, 0); err == nil {
		t.Error("Write hid an error")
	}
}

// TestWriteMatchesC parses the sample documents and writes them again. The expected bytes in testdata are what json.c
// writes for the same files; regenerate them from the repository root with
//
//	cc -o /tmp/json_rewrite tests/json_rewrite.c json.c
//	/tmp/json_rewrite < tests/report_sample.json > internal/jsontree/testdata/report_sample.written
//	/tmp/json_rewrite < tests/baseline_sample.json > internal/jsontree/testdata/baseline_sample.written
func TestWriteMatchesC(t *testing.T) {
	for _, name := range []string{"report_sample", "baseline_sample"} {
		in, err := os.ReadFile(filepath.Join("..", "..", "tests", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("testdata", name+".written"))
		if err != nil {
			t.Fatal(err)
		}
		n, err := Parse(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := written(t, n, 0); got != string(want) {
			t.Errorf("%s: the Go writer differs from json.c", name)
		}
	}
}
