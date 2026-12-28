package targets

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// FuzzTargets fuzzes the parser of nmap results, and checks that only valid hosts and ports come out of it, as
// tests/fuzz_targets.c does. Its seeds are the files of tests/nmap/ and tests/fuzz_corpus_targets/ (where 'make fuzz'
// keeps the C fuzzer's corpus), and the values of tests/fuzz_targets.dict.
func FuzzTargets(f *testing.F) {
	tests := filepath.Join("..", "..", "tests")
	for _, dir := range []string{"nmap", "fuzz_corpus_targets"} {
		files, _ := filepath.Glob(filepath.Join(tests, dir, "*"))
		for _, name := range files {
			if data, err := os.ReadFile(name); err == nil {
				f.Add(data)
			}
		}
	}
	dict, err := os.ReadFile(filepath.Join(tests, "fuzz_targets.dict"))
	if err != nil {
		f.Fatal(err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(dict))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		value, err := strconv.Unquote(strings.ReplaceAll(line, `\x09`, `\t`))
		if err != nil {
			f.Fatalf("%s: %v", line, err)
		}
		f.Add([]byte(value))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		for i := 0; i < 4; i++ {
			o := Options{Protocol: Protocol(i % 3), Only: i == 1 || i == 2, StartTLS: i == 3}
			list, err := ParseNmap(data, o)
			if err != nil {
				if err.Error() == "" || list != nil {
					t.Fatalf("%+v: error %q with %+v", o, err, list)
				}
				continue
			}
			for _, target := range list.Items {
				if target.Fatal || target.Port < 1 || target.Port > 65535 || (target.Host == "") == (target.Problem == "") {
					t.Fatalf("%+v: %+v", o, target)
				}
				if target.Host != "" && !ValidHost(target.Host) {
					t.Fatalf("%+v: invalid host %q", o, target.Host)
				}
				for _, c := range []byte(target.Problem) {
					if c < 0x20 || c > 0x7e {
						t.Fatalf("%+v: problem %q", o, target.Problem)
					}
				}
				if o.Only && target.Protocol != o.Protocol {
					t.Fatalf("%+v: %+v", o, target)
				}
			}
		}

		// The lines of a --targets file are the user's own, but must not break anything either.
		list := Read(bytes.NewReader(data), Options{StartTLS: len(data)&1 == 1})
		for i, target := range list.Items {
			if target.Problem == "" && (target.Port < 1 || target.Port > 65535) || target.Fatal && i != len(list.Items)-1 {
				t.Fatalf("%+v", target)
			}
		}
	})
}
