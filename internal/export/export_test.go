package export

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

const (
	testSerial    = "urn:uuid:00000000-0000-4000-8000-000000000000"
	testTimestamp = "2026-12-10T00:00:00Z"
)

func cbom(t *testing.T, e *Exporter) string {
	t.Helper()
	var b bytes.Buffer
	if err := e.WriteCBOM(&b, "test", testSerial, testTimestamp); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func sarif(t *testing.T, e *Exporter) string {
	t.Helper()
	var b bytes.Buffer
	if err := e.WriteSARIF(&b, "test"); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func host(name string) *jsontree.Node {
	h := jsontree.NewObject()
	h.AddString("host", &name)
	h.AddInt("port", 443)
	h.AddBool("connected", true)
	return h
}

// The tests of tests/test_export.c, in the same order.

// A subject that ends in ":public-key" must not give two components the same bom-ref.
func TestExportPublicKeySubject(t *testing.T) {
	e := New()
	h := host("example.com")
	chain := h.AddObject("pqc").AddItem("chains")
	certs := chain.AddArray("certificates")
	subjects := []string{"evil:public-key", "evil"}
	for i, subject := range subjects {
		c := certs.AddObject("")
		c.AddString("subject", ptr(subject))
		if i == 0 {
			c.AddString("key", ptr("EC P-256"))
		} else {
			c.AddString("key", ptr("EC P-384"))
		}
		c.AddString("signature", ptr("ecdsa-with-SHA384"))
	}
	e.Host(h)
	out := cbom(t, e)
	if n := strings.Count(out, `"bom-ref": "certificate:example.com:443:evil:public-key"`); n != 1 {
		t.Errorf("evil:public-key bom-ref %d times, want 1", n)
	}
	if n := strings.Count(out, `"bom-ref": "certificate:example.com:443:evil:public-key#2"`); n != 1 {
		t.Errorf("evil:public-key#2 bom-ref %d times, want 1", n)
	}
}

// An SSH host key is post-quantum only if pqc.c says so, whatever its name.
func TestExportSSHHostKeyKind(t *testing.T) {
	e := New()
	h := host("ssh.example.com")
	ssh := h.AddObject("ssh")
	kex := ssh.AddArray("key_exchange").AddObject("")
	kex.AddString("name", ptr("curve25519-sha256"))
	kex.AddString("kind", ptr("classical"))
	keys := ssh.AddArray("host_keys")
	k := keys.AddObject("")
	k.AddString("name", ptr("x-mldsa65@evil"))
	k.AddString("kind", ptr("classical"))
	k = keys.AddObject("")
	k.AddString("name", ptr("ssh-mldsa-87"))
	k.AddString("kind", ptr("pq"))
	e.Host(h)
	out := cbom(t, e)
	fake, real := strings.Index(out, `"name": "x-mldsa65@evil"`), strings.Index(out, `"name": "ssh-mldsa-87"`)
	if fake < 0 || real < 0 {
		t.Fatalf("host keys missing:\n%s", out)
	}
	if i := strings.Index(out[fake:], `"nistQuantumSecurityLevel": 0`); i < 0 || fake+i > real {
		t.Errorf("x-mldsa65@evil is not level 0")
	}
	if !strings.Contains(out[real:], `"nistQuantumSecurityLevel": 5`) {
		t.Errorf("ssh-mldsa-87 is not level 5")
	}
}

// hosts is what tests/export_rewrite.c exports from a document: its "results", the document itself if it is an array,
// or the one host it otherwise is.
func hosts(doc *jsontree.Node) []*jsontree.Node {
	results := doc.Member("results")
	if children := doc.Children(); results == nil && len(children) > 0 && doc.Member(children[0].Key()) != children[0] {
		results = doc
	}
	if results == nil {
		return []*jsontree.Node{doc}
	}
	return results.Children()
}

func exportFile(t testing.TB, path string) *Exporter {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsontree.Parse(data)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	e := New()
	for _, h := range hosts(doc) {
		e.Host(h)
	}
	return e
}

// TestExportMatchesC compares the documents with those export.c writes for the same hosts. The files in testdata
// come from tests/export_rewrite.c (see its comment), for example:
//
//	tests/export_rewrite internal/export/testdata/hostile.cdx.json internal/export/testdata/hostile.sarif \
//	  < internal/export/testdata/hostile.json
//
// report_sample is tests/report_sample.json; hostile.json has long, repeated, colliding and malformed values.
func TestExportMatchesC(t *testing.T) {
	for name, source := range map[string]string{
		"report_sample": filepath.Join("..", "..", "tests", "report_sample.json"),
		"hostile":       filepath.Join("testdata", "hostile.json"),
	} {
		t.Run(name, func(t *testing.T) {
			e := exportFile(t, source)
			for suffix, got := range map[string]string{".cdx.json": cbom(t, e), ".sarif": sarif(t, e)} {
				want, err := os.ReadFile(filepath.Join("testdata", name+suffix))
				if err != nil {
					t.Fatal(err)
				}
				if got != string(want) {
					line := 1
					for i := 0; i < len(got) && i < len(want); i++ {
						if got[i] != want[i] {
							break
						}
						if got[i] == '\n' {
							line++
						}
					}
					t.Errorf("%s%s differs from C at line %d", name, suffix, line)
				}
			}
		})
	}
}

// TestCheckExport runs tests/check_export.py, which the black-box tests use, on what Go writes.
func TestCheckExport(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		if python, err = exec.LookPath("python"); err != nil {
			t.Skip("no python3")
		}
	}
	e := exportFile(t, filepath.Join("..", "..", "tests", "report_sample.json"))
	dir := t.TempDir()
	cbomPath, sarifPath := filepath.Join(dir, "out.cdx.json"), filepath.Join(dir, "out.sarif")
	if err := os.WriteFile(cbomPath, []byte(cbom(t, e)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sarifPath, []byte(sarif(t, e)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(python, filepath.Join("..", "..", "tests", "check_export.py"), cbomPath, sarifPath).CombinedOutput()
	if err != nil {
		t.Fatalf("check_export.py: %v\n%s", err, out)
	}
	for _, want := range []string{"algorithm X25519MLKEM768 kem 3 768", "protocol ssh 2.0 protocol:git.example.com:22:SSH",
		"protocol ike 2.0 protocol:vpn1.example.com:500:IKEv2", "result weak-groups warning https://pilot.example.com:8443/"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("check_export.py output lacks %q", want)
		}
	}
}

func TestExportEmpty(t *testing.T) {
	e := New()
	e.Host(nil)
	e.Host(jsontree.NewObject())
	want := "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"serialNumber\": \"" + testSerial +
		"\",\n  \"version\": 1,\n  \"metadata\": {\n    \"timestamp\": \"" + testTimestamp + "\",\n    \"tools\": {\n" +
		"      \"components\": [\n        {\n          \"type\": \"application\",\n          \"name\": \"sslscan\",\n" +
		"          \"version\": \"test\"\n        }\n      ]\n    }\n  },\n  \"components\": []\n}\n"
	if got := cbom(t, e); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	var nilExporter *Exporter
	nilExporter.Host(host("x")) // export_host accepts NULL.
}

// The SARIF version is written as C's put_string writes it: only quotes, backslashes and control characters escaped.
func TestSARIFVersion(t *testing.T) {
	var b bytes.Buffer
	if err := New().WriteSARIF(&b, "1\"\\\x01é\x7f\x00ignored"); err != nil {
		t.Fatal(err)
	}
	if want := `"version": "1\"\\\u0001é` + "\x7f" + `",`; !strings.Contains(b.String(), want) {
		t.Errorf("no %q in\n%s", want, b.String())
	}
	if !json.Valid(b.Bytes()) {
		t.Errorf("not JSON")
	}
}

type failingWriter struct{}

var errFull = errors.New("disk full")

func (failingWriter) Write([]byte) (int, error) { return 0, errFull }

// A document that can't be written all reports the error, so the caller can exit 1 as C does.
func TestWriteErrors(t *testing.T) {
	e := exportFile(t, filepath.Join("..", "..", "tests", "report_sample.json"))
	if err := e.WriteCBOM(failingWriter{}, "v", testSerial, testTimestamp); !errors.Is(err, errFull) {
		t.Errorf("WriteCBOM: %v", err)
	}
	if err := e.WriteSARIF(failingWriter{}, "v"); !errors.Is(err, errFull) {
		t.Errorf("WriteSARIF: %v", err)
	}
}

func TestScanRSA(t *testing.T) {
	for _, tc := range []struct {
		in   string
		bits int
		ok   bool
	}{
		{"RSA 2048", 2048, true}, {"RSA2048", 2048, true}, {"RSA \t +4096 bits", 4096, true}, {"RSA -1", -1, true},
		{"RSA 4294969344", 2048, true}, {"RSA 99999999999999999999", -1, true}, {"RSA -99999999999999999999", 0, true},
		{"RSA", 0, false}, {"RSA x", 0, false}, {"RSA -", 0, false}, {" RSA 1", 0, false}, {"rsa 1", 0, false},
	} {
		bits, ok := scanRSA(tc.in)
		if bits != tc.bits || ok != tc.ok {
			t.Errorf("scanRSA(%q) = %d, %v; want %d, %v", tc.in, bits, ok, tc.bits, tc.ok)
		}
	}
}
