package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

// FuzzReport writes the page for any document that parses: it never panics, the page is UTF-8, no text from the
// document becomes a tag, and every host has its section. It is seeded from the sample documents and the JSON
// fuzzer's corpus (tests/fuzz_corpus_json/, made by 'make fuzz'), when there is one.
func FuzzReport(f *testing.F) {
	root := filepath.Join("..", "..", "tests")
	seeds, _ := filepath.Glob(filepath.Join(root, "fuzz_corpus_json", "*"))
	seeds = append(seeds, filepath.Join(root, "report_sample.json"), filepath.Join(root, "baseline_sample.json"))
	for _, path := range seeds {
		if data, err := os.ReadFile(path); err == nil {
			f.Add(data, "2026-12-15T13:18:07Z")
		}
	}
	f.Add([]byte(`{"results":[{"host":"<script>","pqc":{"verdict":"not-ready","findings":[{"source":"https://a.b/<x"}]}}],"summary":{"hosts":-1}}`), "x")
	f.Add([]byte(`{"results":[{"ssh":{"key_exchange":[""],"kex_proofs":[{"kex":"","result":"failed"}]}}],"comparison":[]}`), "")
	f.Fuzz(func(t *testing.T, data []byte, timestamp string) {
		doc, err := jsontree.Parse(data)
		if err != nil {
			return
		}
		var b bytes.Buffer
		if err := Write(&b, doc.Member("results"), doc.Member("summary"), doc.Member("comparison"), timestamp, &timestamp); err != nil {
			t.Fatal(err)
		}
		html := b.String()
		if !utf8.ValidString(html) {
			t.Fatal("not UTF-8")
		}
		for _, tag := range []string{"<script", "<img", "<b>", "<x"} {
			if strings.Contains(html, tag) {
				t.Fatalf("%s in the page", tag)
			}
		}
		if hosts := len(doc.Member("results").Children()); strings.Count(html, "<section class=\"host\"") != hosts {
			t.Fatalf("not one section for each of %d hosts", hosts)
		}
	})
}
