package baseline

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/summary"
)

// FuzzCompare runs the comparison, the summary and their printing on any two documents, as --baseline does with an
// untrusted file and this run's results: nothing may panic, and nothing printed may reach the terminal raw.
func FuzzCompare(fz *testing.F) {
	text, err := os.ReadFile(sample)
	if err != nil {
		fz.Fatal(err)
	}
	fz.Add(text, text)
	for _, pair := range [][2]string{
		{pqcResult("post-quantum", groups(hybrid)+findings(f("x", "fail", "t"))), pqcResult("not-ready", groups(classic))},
		{sshResult("key-exchange-ready", ", 'kex_proofs': [{'kex': 'k', 'result': 'proven'}]"), down},
		{ikeResult("key-exchange-ready", ", 'key_exchange': 'ML-KEM-768', 'kex_proof': {'result': 'failed'}"), "[]"},
		{normal("'SSLv3': true, 'TLSv1.3': false", ", 'heartbleed': [{'vulnerable': true}], 'ciphers': [{'name': 'RC4'}]"), normal("'TLSv1.3': true", "")},
	} {
		fz.Add([]byte(strings.ReplaceAll(pair[0], "'", `"`)), []byte(strings.ReplaceAll(pair[1], "'", `"`)))
	}
	fz.Fuzz(func(t *testing.T, before, after []byte) {
		b, err := jsontree.Parse(before)
		if err != nil {
			return
		}
		a, err := jsontree.Parse(after)
		if err != nil {
			return
		}
		for _, results := range [][2]*jsontree.Node{{b.Member("results"), a.Member("results")}, {b, a}, {a, b}} {
			r := Compare(results[0], results[1])
			var out strings.Builder
			if err := Print(&out, r, false); err != nil {
				t.Fatal(err)
			}
			if strings.ContainsAny(out.String(), "\033\a") {
				t.Fatalf("raw control characters printed: %q", out.String())
			}
			if err := summary.Print(io.Discard, summary.Build(results[1]), true); err != nil {
				t.Fatal(err)
			}
		}
	})
}
