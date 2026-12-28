package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sourcefrenchy/sslscan-pqc/v3/internal/jsontree"
)

// The tests are those of tests/test_report.c, in the same order: a sample document, the same with hostile text and
// with wrong types everywhere, links, empty documents and 5000 hosts. As 'make check' does, tests/check_report.py then
// checks every page written (when python3 is there).
//
// TestReportMatchesC compares the page for tests/report_sample.json with testdata/sample.html, which report.c writes
// for it. Regenerate that from the repository root with
//
//	cc -std=gnu11 -o /tmp/test_report report.c json.c pqc.c tests/test_report.c
//	mkdir -p /tmp/report_html && /tmp/test_report tests/report_sample.json /tmp/report_html
//	cp /tmp/report_html/sample.html internal/report/testdata/sample.html
//
// With REPORT_C_PAGES=/tmp/report_html, every page these tests write is compared with the page of the same name that
// the C test wrote.

var payloads = []string{
	"\"><script>alert(1)</script>",
	"\xe2\x80\xaegpj.exe \xe2\x80\x8b\xc2\xad\xef\xbb\xbf\xf3\xa0\x81\x81", // Right-to-left override and invisible characters.
	"\xff\xfe\xc0\xbc\xed\xa0\x80 \xf0\x9f\x98",                            // Invalid UTF-8, also overlong, a surrogate and cut short.
	"\x1b[31m\x07\x01\r\n\t\x7f\xc2\x9b",
	"' onmouseover='alert(1)",
	"\" onmouseover=\"alert(1)",
	"</style></title></details></pre><script>alert(1)</script>",
	"<img src=x onerror=alert(1)>",
	"--><!--",
	"<![CDATA[ ]]> <?x ?> <!x>",
	"&lt;script&gt; &#60; &amp",
	"javascript:alert(1)",
	"data:text/html,<script>alert(1)</script>",
	"https://example.com/\" onclick=\"alert(1)",
	"https://example.com@evil.example/",
	"%s%n%ld",
	"",
}

// chooses: text with these keys chooses what is shown, so one round leaves them alone to reach the rest.
func chooses(key string, hasKey bool) bool {
	if !hasKey {
		return false
	}
	for _, k := range []string{"verdict", "severity", "kind", "change", "protocol", "status", "met", "result", "before", "after", "kex"} {
		if key == k {
			return true
		}
	}
	return false
}

const (
	nowhere    = -1
	everyValue = -2
	types      = 6
)

type change struct {
	text        *string // Replaces every string, if not nil.
	keepChoices bool
	position    int64 // The node to replace with one of another type, nowhere, or everyValue that isn't a container.
	typ         int
	seen        int64 // The nodes passed so far.
}

func ptr(s string) *string { return &s }

func addType(parent *jsontree.Node, key string, typ int) {
	switch typ {
	case 0:
		parent.AddString(key, nil)
	case 1:
		parent.AddInt(key, math.MinInt64)
	case 2:
		parent.AddBool(key, true)
	case 3:
		parent.AddString(key, ptr("<b>text"))
	case 4:
		parent.AddArray(key).AddString("", ptr("<b>item"))
	default:
		parent.AddObject(key).AddInt("<b>key", 1)
	}
}

// isObject tells an object from an array, as C's json_key(child) != NULL does: only the members of an object have a
// key, and Member finds a member by its own key.
func isObject(n, child *jsontree.Node) bool { return n.Member(child.Key()) != nil }

// copyNode adds a changed copy of 'node' to 'parent'. Empty containers and false become null, which is no loss here.
// 'hasKey' is C's key != NULL.
func copyNode(parent *jsontree.Node, key string, hasKey bool, node *jsontree.Node, c *change) {
	children := node.Children()
	s, isString := node.String()

	if c.position == c.seen {
		c.seen++
		addType(parent, key, c.typ)
		return
	}
	c.seen++
	switch {
	case len(children) > 0:
		object := isObject(node, children[0])
		var to *jsontree.Node
		if object {
			to = parent.AddObject(key)
		} else {
			to = parent.AddArray(key)
		}
		for n, child := range children {
			k := child.Key()
			// The names of protocols and profiles are shown too.
			if c.text != nil && hasKey && (key == "protocols" || key == "profiles") {
				k = fmt.Sprintf("%d%s", n, *c.text)
				if len(k) > 255 {
					k = k[:255]
				}
			}
			copyNode(to, k, object, child, c)
		}
	case c.position == everyValue:
		addType(parent, key, c.typ)
	case isString:
		if c.text != nil && !(c.keepChoices && chooses(key, hasKey)) {
			s = *c.text
		}
		parent.AddString(key, &s)
	case node.Int(0) == node.Int(1):
		parent.AddInt(key, node.Int(0))
	case node.True():
		parent.AddBool(key, true)
	default:
		parent.AddString(key, nil)
	}
}

// changed returns the changed copy.
func changed(doc *jsontree.Node, c change) *jsontree.Node {
	holder := jsontree.NewObject()
	copyNode(holder, "doc", true, doc, &c)
	return holder.Member("doc")
}

type pages struct {
	t         *testing.T
	directory string
	count     int
}

func writeDoc(t *testing.T, w *bytes.Buffer, doc *jsontree.Node, version, timestamp *string) {
	t.Helper()
	v := ""
	if version != nil {
		v = *version
	}
	if err := Write(w, doc.Member("results"), doc.Member("summary"), doc.Member("comparison"), v, timestamp); err != nil {
		t.Errorf("Write: %v", err)
	}
}

// page writes a page for check_report.py and returns its text.
func (p *pages) page(name string, doc *jsontree.Node, version, timestamp *string) string {
	t := p.t
	t.Helper()
	var b bytes.Buffer
	writeDoc(t, &b, doc, version, timestamp)
	if b.Len() == 0 {
		t.Fatalf("%s: no page", name)
	}
	if err := os.WriteFile(filepath.Join(p.directory, name+".html"), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("REPORT_C_PAGES"); dir != "" {
		want, err := os.ReadFile(filepath.Join(dir, name+".html"))
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !bytes.Equal(want, b.Bytes()) {
			t.Errorf("%s: differs from the page report.c wrote", name)
		}
	}
	p.count++
	return b.String()
}

func readSample(t *testing.T) *jsontree.Node {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "tests", "report_sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsontree.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func testSample(t *testing.T, p *pages, doc *jsontree.Node) {
	wanted := []string{
		"5 of 14 hosts have post-quantum key exchange", "15 December 2026, 13:18 UTC", ">Unreachable</span>", "[2001:db8::17]", "Regressed (1)",
		"Curve25519 + ML-KEM-768", ">Vulnerable to Heartbleed</td>", ">Not known</td><td data-label=\"Verdict\"><span class=\"v unreachable\">", "Overdue by 12 days", "&lt;/dev/null",
		"<a rel=\"noopener noreferrer\" href=\"https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd\">"}
	html := p.page("sample", doc, ptr("2.2.4"), ptr("2026-12-15T13:18:07Z"))
	for _, w := range wanted {
		if !strings.Contains(html, w) {
			t.Errorf("the sample has no %s", w)
		}
	}
	hosts := len(doc.Member("results").Children())
	if strings.Count(html, "<section class=\"host\"") != hosts || strings.Count(html, "href=\"#host-") != hosts {
		t.Errorf("not one section and one link for each of %d hosts", hosts)
	}
}

func testHostile(t *testing.T, p *pages, doc *jsontree.Node) {
	for i, payload := range payloads {
		for keep := 0; keep < 2; keep++ {
			hostile := changed(doc, change{text: ptr(payload), keepChoices: keep == 1, position: nowhere})
			html := p.page(fmt.Sprintf("hostile-%d-%d", i, keep), hostile, ptr(payload), ptr(payload))
			if strings.Contains(html, "<script") || strings.Contains(html, "<img") {
				t.Errorf("hostile-%d-%d: a tag from the payload", i, keep)
			}
			if i == 0 && strings.Count(html, "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;") <= 100 {
				t.Errorf("hostile-%d-%d: the payload is not shown escaped", i, keep)
			}
			if i == 1 && !strings.Contains(html, `\u202egpj.exe \u200b\u00ad\ufeff\u{e0041}`) {
				t.Errorf("hostile-%d-%d: hidden characters are not shown", i, keep)
			}
		}
	}
}

func testTypes(t *testing.T, p *pages, doc *jsontree.Node) {
	all := change{position: nowhere}
	copyNode(jsontree.NewObject(), "doc", true, doc, &all) // Counts the nodes.

	var scratch bytes.Buffer
	for typ := 0; typ < types; typ++ {
		wrong := changed(doc, change{position: everyValue, typ: typ})
		p.page(fmt.Sprintf("types-%d", typ), wrong, ptr("2.2.4"), ptr("not a time"))
		for i := int64(0); i < all.seen; i++ {
			wrong = changed(doc, change{position: i, typ: typ})
			if i < 4 || (i+int64(typ))%97 == 0 { // Python would take minutes to check all of them.
				p.page(fmt.Sprintf("type-%d-%d", typ, i), wrong, ptr("2.2.4"), ptr("2026-99-15T13:18:07Z"))
			} else {
				scratch.Reset()
				writeDoc(t, &scratch, wrong, ptr("2.2.4"), ptr("2026-12-15T13:18:07Z"))
			}
		}
	}
}

// testLinks: only a plain https:// address becomes a link.
func testLinks(t *testing.T, p *pages) {
	cases := []struct {
		source string
		link   int
	}{
		{"https://csrc.nist.gov/pubs/ir/8547/ipd", 1}, {"https://nginx.org", 1}, {"https://a.example/x?y=1&z=2#s", 1},
		{"http://nginx.org/", 0}, {"HTTPS://nginx.org/", 0}, {" https://nginx.org/", 0}, {"https://", 0}, {"https:///x", 0},
		{"https://localhost/", 0}, {"https://-a.b/", 0}, {"https://a.b./", 0}, {"https://u@a.b/", 0}, {"https://a.b:1/", 0}, {"https://a.b\\c", 0},
		{"https://a.b?x", 0}, {"https://a.b/x y", 0}, {"https://a.b/\"x", 0}, {"https://a.b/'x", 0}, {"https://a.b/<x", 0},
		{"https://a.b/\xe2\x80\xae", 0}, {"//a.b/", 0}, {"javascript:alert(1)//https://a.b/", 0}, {"RFC 10024", 0}}
	for i, c := range cases {
		doc := jsontree.NewObject()
		host := doc.AddItem("results")
		host.AddObject("pqc").AddItem("findings").AddString("source", ptr(c.source))
		if strings.Count(p.page(fmt.Sprintf("link-%d", i), doc, ptr("1"), nil), "<a rel=") != c.link {
			t.Errorf("wrong link for %s", c.source)
		}
	}
}

func testEmpty(t *testing.T, p *pages) {
	if !strings.Contains(p.page("nothing", nil, nil, nil), "No hosts were scanned") {
		t.Error("no headline for nothing")
	}
	doc := jsontree.NewObject()
	doc.AddArray("results")
	doc.AddObject("summary")
	doc.AddObject("comparison")
	if !strings.Contains(p.page("empty", doc, ptr("1"), ptr("2026-12-15T13:18:07Z")), "There are no results") {
		t.Error("no results shown")
	}

	// The headline for one host.
	doc = jsontree.NewObject()
	doc.AddItem("results").AddString("host", ptr("down.example.com"))
	summary := doc.AddObject("summary")
	summary.AddInt("hosts", 1)
	summary.AddInt("unreachable", 1)
	if !strings.Contains(p.page("down", doc, ptr("1"), nil), "The host could not be reached") {
		t.Error("no headline for one unreachable host")
	}
	summary.AddInt("unreachable", 0)
	summary.AddObject("verdicts").AddInt("post-quantum", 1)
	if !strings.Contains(p.page("one", doc, ptr("1"), nil), "The host has post-quantum key exchange") {
		t.Error("no headline for one host")
	}
}

func testMany(t *testing.T, p *pages, sample *jsontree.Node, hosts int) {
	doc := jsontree.NewObject()
	results := doc.AddArray("results")
	from := sample.Member("results").Children()
	for i := 0; i < hosts; i++ {
		none := change{position: nowhere}
		copyNode(results, "", false, from[i%len(from)], &none)
	}
	summary := doc.AddObject("summary")
	verdicts := summary.AddObject("verdicts")
	summary.AddInt("hosts", int64(hosts))
	verdicts.AddInt("not-ready", int64(hosts-1))
	verdicts.AddInt("post-quantum", 1)
	changes := doc.AddObject("comparison").AddArray("hosts")
	for i := 0; i < hosts; i++ {
		changes.AddObject("").AddString("change", ptr("added"))
	}

	start := time.Now()
	html := p.page("many", doc, ptr("1"), ptr("2026-12-15T13:18:07Z"))
	took := time.Since(start)
	t.Logf("%d hosts: %.1f MB in %.1f s", hosts, float64(len(html))/1e6, took.Seconds())
	if !strings.Contains(html, fmt.Sprintf("1 of %d hosts has post-quantum key exchange", hosts)) {
		t.Error("wrong headline for many hosts")
	}
	if took > 20*time.Second {
		t.Errorf("%d hosts took %v", hosts, took)
	}
}

func TestReport(t *testing.T) {
	p := &pages{t: t, directory: t.TempDir()}
	doc := readSample(t)
	t.Run("sample", func(t *testing.T) { p.t = t; testSample(t, p, doc) })
	t.Run("hostile", func(t *testing.T) { p.t = t; testHostile(t, p, doc) })
	t.Run("types", func(t *testing.T) { p.t = t; testTypes(t, p, doc) })
	t.Run("links", func(t *testing.T) { p.t = t; testLinks(t, p) })
	t.Run("empty", func(t *testing.T) { p.t = t; testEmpty(t, p) })
	t.Run("many", func(t *testing.T) { p.t = t; testMany(t, p, doc, 5000) })
	t.Logf("%d pages", p.count)

	// tests/check_report.py, as 'make check' runs it on the pages of test_report.c.
	t.Run("check_report.py", func(t *testing.T) {
		python, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("no python3")
		}
		names, err := filepath.Glob(filepath.Join(p.directory, "*.html"))
		if err != nil || len(names) != p.count {
			t.Fatalf("%d pages written, %d found", p.count, len(names))
		}
		cmd := exec.Command(python, append([]string{"-I", filepath.Join("..", "..", "tests", "check_report.py")}, names...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("check_report.py: %v\n%s", err, out)
		}
	})
}

func TestReportMatchesC(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "sample.html"))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	writeDoc(t, &b, readSample(t), ptr("2.2.4"), ptr("2026-12-15T13:18:07Z"))
	if !bytes.Equal(b.Bytes(), want) {
		got, wantS := b.String(), string(want)
		i := 0
		for i < len(got) && i < len(wantS) && got[i] == wantS[i] {
			i++
		}
		t.Errorf("differs from report.c at byte %d:\ngot  %q\nwant %q", i, excerpt(got, i), excerpt(wantS, i))
	}
}

func excerpt(s string, i int) string {
	from, to := max(0, i-60), min(len(s), i+60)
	return s[from:to]
}

// failingWriter accepts some bytes, then fails, as a full disk does.
type failingWriter struct{ left int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		n := w.left
		w.left = 0
		return n, errors.New("disk full")
	}
	w.left -= len(p)
	return len(p), nil
}

// A page that could not be written all is an error, never a short page that looks complete.
func TestReportWriteError(t *testing.T) {
	doc := readSample(t)
	for _, left := range []int{0, 100, 70000} {
		if err := Write(&failingWriter{left: left}, doc.Member("results"), doc.Member("summary"), doc.Member("comparison"), "1", nil); err == nil {
			t.Errorf("no error after %d bytes", left)
		}
	}
}

func TestSafeURL(t *testing.T) {
	long := "https://a.example/" + strings.Repeat("x", 482)
	if !isSafeURL(long) || isSafeURL(long+"x") {
		t.Error("the limit is 500 bytes")
	}
}

// The page's Content-Security-Policy allows only the style whose hash it names.
func TestStyleHash(t *testing.T) {
	sum := sha256.Sum256([]byte(style))
	if got := base64.StdEncoding.EncodeToString(sum[:]); got != styleHash {
		t.Errorf("styleHash must be %s", got)
	}
}
