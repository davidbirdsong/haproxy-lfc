package logformat

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Production formats live in testdata/formats as configuration lines,
// with sample lines for each in <name>.lines.

// readFormat returns the format string of testdata/formats/<name>.txt,
// a `log-format "..."` configuration line.
func readFormat(t testing.TB, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "formats", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(raw))
	s, ok := strings.CutPrefix(s, `log-format "`)
	if !ok || !strings.HasSuffix(s, `"`) {
		t.Fatalf("%s: not a log-format line", name)
	}
	return s[:len(s)-1]
}

func readLines(t testing.TB, name string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "formats", name+".lines"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

func prodMatcher(t testing.TB, name string) *Matcher {
	t.Helper()
	d, err := Load(catalogPath("../"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.Parse(readFormat(t, name), LogFormat)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMatcher(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// render prints a value for comparison in tests.
func render(v Value) string {
	switch {
	case v.Null:
		return "<null>"
	case v.Type == TypeInt:
		return strconv.FormatInt(v.Int, 10)
	case v.Type == TypeUint:
		return strconv.FormatUint(v.Uint, 10)
	case v.Type == TypeUnixTime:
		return strconv.FormatInt(v.Time.Unix(), 10)
	case v.Type == TypeIP:
		return v.IP.String()
	}
	return v.Str
}

// prod-v3 prints variables unquoted: a '|' in any of them shifts the
// fields after it, so every variable is an ambiguity error.
func TestProdV3Lint(t *testing.T) {
	issues := lint(t, readFormat(t, "prod-v3"))
	if n := count(issues, SevError); n != 6 {
		t.Errorf("got %d errors, want 6: %v", n, issues)
	}
	for _, i := range issues {
		if i.Severity == SevError && (i.Code != CodeInjectable || !strings.HasPrefix(i.Msg, "%[var(")) {
			t.Errorf("unexpected error: %v", i)
		}
	}

	// And the matcher refuses it.
	d := dialect(t)
	f, err := d.Parse(readFormat(t, "prod-v3"), LogFormat)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewMatcher(f)
	var rej *RejectedError
	if !errors.As(err, &rej) || len(rej.Issues) != 6 {
		t.Fatalf("NewMatcher: got %v, want a rejection with 6 issues", err)
	}
	if !strings.Contains(err.Error(), CodeInjectable.Doc()) {
		t.Errorf("rejection does not link the docs: %v", err)
	}
}

func TestProdV4(t *testing.T) {
	if issues := lint(t, readFormat(t, "prod-v4")); len(issues) != 0 {
		t.Fatalf("lint: %v", issues)
	}
	m := prodMatcher(t, "prod-v4")
	want := []map[string]string{
		{
			"Ts": "1798000657", "ms": "626", "ci": "10.1.2.3", "ST": "200", "B": "5321", "U": "812",
			"tsc": "----", "Tw": "0", "Ta": "14", "ac": "812", "rc": "0", "bq": "0",
			`var("txn.tenantTier")`:  "gold",
			`var("txn.tenantID")`:    "t-1001",
			`var("txn.target_host")`: "api.example.com",
			"b":                      "be_app", "s": "srv3", "HM": "GET", "HP": "/api/v1/items",
		},
		{ // escaped quote, backslash and ']'; a '|' inside a value
			`var("txn.req_id")`:       `a\b]c`,
			`var("txn.target_host")`:  `evil|host"x`,
			`var("txn.request_type")`: "login",
			"s":                       "srv1", "HM": "POST", "HP": "/login",
		},
		{ // a bad request: no variables set, timers at -1
			"ci": "2001:db8::1", "ST": "400", "tsc": "PR--", "TR": "-1", "Ta": "0",
			`var("txn.tenantTier")`: "<null>",
			"b":                     "fe_main", "s": "<NOSRV>", "HM": "<BADREQ>", "HP": "<BADREQ>",
		},
	}
	lines := readLines(t, "prod-v4")
	if len(lines) != len(want) {
		t.Fatalf("%d lines, %d expectations", len(lines), len(want))
	}
	for i, line := range lines {
		vals, err := m.Match(line)
		if err != nil {
			t.Errorf("line %d: %v", i+1, err)
			continue
		}
		got := map[string]string{}
		for j, f := range m.Fields {
			got[f.Name] = render(vals[j])
		}
		for k, w := range want[i] {
			if got[k] != w {
				t.Errorf("line %d: %s = %q, want %q", i+1, k, got[k], w)
			}
		}
	}
}

func BenchmarkMatchProdV4(b *testing.B) {
	m := prodMatcher(b, "prod-v4")
	line := readLines(b, "prod-v4")[0]
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := m.Match(line); err != nil {
			b.Fatal(err)
		}
	}
}
