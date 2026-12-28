package jsontree

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse is tests/fuzz_json.c: the parser never panics, and what it accepts survives being written and read again.
// Beyond the C harness, writing the document read again gives the same bytes. Its seeds are the C fuzzer's corpus
// (tests/fuzz_corpus_json/, made by 'make fuzz'), when there is one, and the sample documents.
func FuzzParse(f *testing.F) {
	root := filepath.Join("..", "..", "tests")
	seeds, _ := filepath.Glob(filepath.Join(root, "fuzz_corpus_json", "*"))
	seeds = append(seeds, filepath.Join(root, "report_sample.json"), filepath.Join(root, "baseline_sample.json"))
	for _, path := range seeds {
		if data, err := os.ReadFile(path); err == nil {
			f.Add(data)
		}
	}
	for _, s := range []string{`{"a":[1,-2,0],"b":{},"c":null,"d":true,"e":false}`, `"🔒\u0000"`, `[[[]]]`,
		"\"\xc2\x9b\xe2\x80\xae\"", `-0`, `9223372036854775807`, `{"a\u0000":1}`, `"\ud800A"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		n, err := Parse(data)
		if err != nil {
			if n != nil {
				t.Fatal("a node with an error")
			}
			return
		}
		var first bytes.Buffer
		if err := n.Write(&first, 0); err != nil {
			t.Fatal(err)
		}
		again, err := Read(bytes.NewReader(first.Bytes()))
		if err != nil {
			t.Fatalf("written output not read again: %v\n%q", err, first.Bytes())
		}
		var second bytes.Buffer
		if err := again.Write(&second, 0); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first.Bytes(), second.Bytes()) {
			t.Fatalf("not stable:\n%q\n%q", first.Bytes(), second.Bytes())
		}
	})
}
