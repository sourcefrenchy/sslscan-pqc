package fixes

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

// FuzzFixes reads a host from JSON, as Print may get one from a file, and checks that Add and Print never panic,
// that every string Add writes is made of this package's text (printable ASCII and line ends, whatever the input
// held, for a host that had no fixes), and that a second Add gives the same document. Its seeds are the results of the sample reports and the
// hosts of the unit tests.
func FuzzFixes(f *testing.F) {
	for _, name := range []string{"report_sample.json", "baseline_sample.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "tests", name))
		if err != nil {
			continue
		}
		doc, err := jsontree.Parse(data)
		if err != nil {
			continue
		}
		for _, host := range doc.Member("results").Children() {
			var b bytes.Buffer
			if host.Write(&b, 0) == nil {
				f.Add(b.Bytes())
			}
		}
	}
	for _, s := range []string{
		PQC(SERVER("nginx/1.12.2 OpenSSL/1.0.2")+GROUPS(CLASSICAL+","+G("MLKEM768", "pure")), F("tls13", "fail")+","+F("broken-ciphers", "fail")+","+F("old-openssl", "warn")),
		PQC(`"platform": "Fastly", "origin": {"group": null},`, F("origin-pq-key-exchange", "fail")),
		`{"protocols": {"TLSv1.2": false, "TLSv1.3": true}, "pqc": {"chains": [{"certificates": [{"key": "EC P-521"}]}], "findings": [` + F("legacy-protocols", "fail") + `]}}`,
		SSH("SSH-2.0-OpenSSH_7.1", MLKEM+","+SHA1+","+CURVE, RSA_SHA1, NO_PQ+","+F("ssh-weak-key-exchange", "warn")+","+F("ssh-weak-host-key", "warn")+","+F("ssh-software", "info")),
		`{"port": 500, "ike": {"findings": [` + F("ike-pq-key-exchange", "fail") + `]}}`,
		`{"fixes": [1, {"software": "a\u001b", "config": "one\n\ntwo", "findings": [7, "\u009b"], "file": []}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		host, err := jsontree.Parse(data)
		if err != nil {
			return
		}
		Print(&bytes.Buffer{}, host, true) // What came from a file.
		hadFixes := host.Member("fixes") != nil
		Add(host)
		var once bytes.Buffer
		if err := host.Write(&once, 0); err != nil {
			t.Fatal(err)
		}
		Print(&bytes.Buffer{}, host, false)
		// Fixes from the input stay when Add has none to give, as in C, so only a host without any is checked.
		if !hadFixes {
			for _, fix := range host.Member("fixes").Children() {
				for _, m := range append(fix.Children(), fix.Member("findings").Children()...) {
					s, _ := m.String()
					for i := 0; i < len(s); i++ {
						if (s[i] < 0x20 && s[i] != '\n') || s[i] > 0x7e {
							t.Fatalf("byte %#x from the input in a fix: %q", s[i], s)
						}
					}
				}
			}
		}
		Add(host)
		var twice bytes.Buffer
		if err := host.Write(&twice, 0); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(once.Bytes(), twice.Bytes()) {
			t.Fatalf("a second Add changed the document:\n%s\n%s", once.Bytes(), twice.Bytes())
		}
	})
}
