package export

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

// FuzzExport feeds hosts from any JSON document to the exporter: it never panics, both documents are JSON, and every
// bom-ref is unique. With EXPORT_REWRITE set to a build of tests/export_rewrite.c, it also compares the bytes with C.
func FuzzExport(f *testing.F) {
	root := filepath.Join("..", "..", "tests")
	seeds, _ := filepath.Glob(filepath.Join(root, "fuzz_corpus_json", "*"))
	seeds = append(seeds, filepath.Join(root, "report_sample.json"), filepath.Join(root, "baseline_sample.json"),
		filepath.Join("testdata", "hostile.json"))
	for _, path := range seeds {
		if data, err := os.ReadFile(path); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte(`{"host":"a","port":1,"connected":true,"protocols":{"TLSv1.3":true},"pqc":{"chains":[{"certificates":[{"subject":"s","key":"RSA 1"}]}]}}`))
	rewrite := os.Getenv("EXPORT_REWRITE")
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := jsontree.Parse(data)
		if err != nil {
			return
		}
		e := New()
		for _, h := range hosts(doc) {
			e.Host(h)
		}
		var c, s bytes.Buffer
		if err := e.WriteCBOM(&c, "test", testSerial, testTimestamp); err != nil {
			t.Fatal(err)
		}
		if err := e.WriteSARIF(&s, "test"); err != nil {
			t.Fatal(err)
		}
		var bom struct {
			Components []struct {
				Ref string `json:"bom-ref"`
			} `json:"components"`
		}
		if err := json.Unmarshal(c.Bytes(), &bom); err != nil {
			t.Fatalf("CBOM is not JSON: %v", err)
		}
		refs := map[string]bool{}
		for _, component := range bom.Components {
			if refs[component.Ref] {
				t.Fatalf("bom-ref %q repeats", component.Ref)
			}
			refs[component.Ref] = true
		}
		if !json.Valid(s.Bytes()) {
			t.Fatal("SARIF is not JSON")
		}
		if rewrite == "" {
			return
		}
		dir := t.TempDir()
		cmd := exec.Command(rewrite, filepath.Join(dir, "c"), filepath.Join(dir, "s"))
		cmd.Stdin = bytes.NewReader(data)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("export_rewrite: %v\n%s", err, out)
		}
		for name, got := range map[string][]byte{"c": c.Bytes(), "s": s.Bytes()} {
			want, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s differs from C:\ngo %q\nc  %q", name, got, want)
			}
		}
	})
}
