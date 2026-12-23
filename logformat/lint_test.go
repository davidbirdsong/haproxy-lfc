package logformat

import (
	"os"
	"strings"
	"testing"
)

// HAProxy's built-in formats (log.c, v3.4.0).
var builtinFormats = map[string]string{
	"tcp":      "%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq",
	"http":     "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r",
	"https":    "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc",
	"clf-http": "%{+Q}o %{-Q}ci - - [%trg] %r %ST %B \"\" \"\" %cp %ms %ft %b %s %TR %Tw %Tc %Tr %Ta %tsc %ac %fc %bc %sc %rc %sq %bq %CC %CS %hrl %hsl",
	"clf-tcp":  "%{+Q}o %{-Q}ci - - [%T] \"TCP \" 000 %B \"\" \"\" %cp %ms %ft %b %s %Th %Tw %Tc %Tt %U %ts-- %ac %fc %bc %sc %rc %sq %bq \"\" \"\" ",
}

// Every alias of the catalog must have a shape, for every option that
// changes it, so that a release adding an alias fails here.
func TestShapeCoversCatalog(t *testing.T) {
	d := dialect(t)
	for _, a := range d.Catalog.Aliases {
		if a.Global {
			continue
		}
		for _, o := range []Options{0, OptMandatory, OptQuote, OptHexa, OptEsc} {
			if _, err := aliasShape(a.Kind, o); err != nil {
				t.Errorf("%%%s: %v", a.Name, err)
			}
		}
	}
}

func lint(t *testing.T, format string) []Issue {
	t.Helper()
	f, err := dialect(t).Parse(format, LogFormat)
	if err != nil {
		t.Fatalf("Parse(%q): %v", format, err)
	}
	return Lint(f)
}

func count(issues []Issue, sev Severity) int {
	n := 0
	for _, i := range issues {
		if i.Severity == sev {
			n++
		}
	}
	return n
}

func TestLintBuiltins(t *testing.T) {
	for name, format := range builtinFormats {
		issues := lint(t, format)
		for _, i := range issues {
			t.Logf("%s: %s", name, i)
		}
		want := 0
		if name == "clf-http" {
			// %hrl %hsl: one value per capture, unquoted words with
			// spaces between them, two of them in a row.
			want = 1
		}
		if got := count(issues, SevError); got != want {
			t.Errorf("%s: %d errors, want %d", name, got, want)
		}
	}
}

func TestLint(t *testing.T) {
	for _, tc := range []struct {
		format string
		errors int
		want   string // substring of some issue
	}{
		{"%ST %r", 0, ""}, // one open field, anchored by the end
		{"%r %ST", 0, ""}, // one open field, anchored by %ST
		{"%r %[str(x)]", 1, "cannot be told apart"},                // two free text fields
		{"%{+Q}r %[str(x)]", 0, ""},                                // %r closed by its quote
		{"%{+Q}r %{+Q}[str(x)]", 0, "add +E"},                      // quoted free text without +E
		{"%{+Q}r %{+Q,+E}[str(x)]", 0, ""},                         // escaped
		{"%b/%s", 0, ""},                                           // names never contain '/'
		{"%b:%s", 1, "cannot be told apart"},                       // but they may contain ':'
		{"%ST%B", 1, "directly follows"},                           // glued integers
		{"%ts%ST", 0, ""},                                          // fixed width first
		{"%{-M}CC %ST", 0, "prints nothing"},                       // vanishing field
		{"%hr %ST", 0, ""},                                         // vanishing but braced
		{"%HP%HQ %ST", 0, ""},                                      // query starts with '?'
		{"%[ssl_bc_session_id] %ST", 0, "binary"},                  // binary sample
		{"%[str(a)] %ST %[str(b)] %ST", 1, "cannot be told apart"}, // " 1 " fits in both
		{"%ci:%cp %[str(x)]", 0, ""},                               // ' ' settles %ci
		{"%[ssl_fc_err,hex]/%[str(x)]", 0, ""},                     // hex has no '/'
		{"%{+json}o %ci", 0, "JSON encoded"},                       // whole line encoded
		{"%ci %{+json}r", 1, "encoded on its own"},                 // one node encoded
	} {
		issues := lint(t, tc.format)
		if got := count(issues, SevError); got != tc.errors {
			t.Errorf("Lint(%q): %d errors, want %d: %v", tc.format, got, tc.errors, issues)
		}
		if tc.want == "" {
			continue
		}
		found := false
		for _, i := range issues {
			found = found || strings.Contains(i.Msg, tc.want)
		}
		if !found {
			t.Errorf("Lint(%q): no issue mentions %q: %v", tc.format, tc.want, issues)
		}
	}
}

// Every issue code has a section in docs/lint.md, and every section is a
// code, so the links in issues always land somewhere.
func TestCodesDocumented(t *testing.T) {
	raw, err := os.ReadFile("../docs/lint.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[Code]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if h, ok := strings.CutPrefix(line, "## "); ok {
			documented[Code(h)] = true
		}
	}
	for _, c := range Codes {
		if !documented[c] {
			t.Errorf("%s has no section in docs/lint.md", c)
		}
		delete(documented, c)
	}
	for c := range documented {
		t.Errorf("docs/lint.md documents %q, which is not a code", c)
	}
}

// The claims docs/lint.md makes about which fields are free text.
func TestDocClaims(t *testing.T) {
	codes := func(format string) []Code {
		var cs []Code
		for _, i := range lint(t, format) {
			if i.Severity == SevError {
				cs = append(cs, i.Code)
			}
		}
		return cs
	}
	// Each of these may contain '|', so it cannot sit next to a variable.
	for _, a := range []string{"%CC", "%CS", "%HP", "%HPO", "%HQ", "%HU", "%r", "%ID", "%[str(x)]", "%[var(txn.b)]"} {
		if got := codes("%ci|" + a + "|%[var(txn.a)]|%ST"); len(got) != 1 || got[0] != CodeInjectable {
			t.Errorf("%s next to a variable: got %v, want one injectable error", a, got)
		}
	}
	// These have closed alphabets.
	for _, a := range []string{"%ci", "%ST", "%b", "%s", "%tsc", "%Ts", "%tr", "%{+Q,+E}[var(txn.b)]", "%[var(txn.b),url_enc]"} {
		if got := codes("%ci|" + a + "|%[var(txn.a)]|%ST"); len(got) != 0 {
			t.Errorf("%s next to a variable: got %v, want no error", a, got)
		}
	}
	for format, want := range map[string]int{
		"%ci|%[var(txn.host)]|%[var(txn.req_id)]|%ST":                 1,
		"%ci|%{+Q,+E}[var(txn.host)]|%{+Q,+E}[var(txn.req_id)]|%ST":   0,
		"%ci|%{+Q}[var(txn.host)]|%{+Q}[var(txn.req_id)]|%ST":         1, // +Q alone
		"%ci|%[var(txn.host)]|%ST":                                    0, // a single one
		"%ci|%[var(txn.host),url_enc]|%[var(txn.req_id),url_enc]|%ST": 0,
		"%ci|%[var(txn.host),url_enc,lower]|%[var(txn.req_id)]|%ST":   1, // url_enc must come last
		"%b%s": 1,
	} {
		if got := codes(format); len(got) != want {
			t.Errorf("%s: got errors %v, want %d", format, got, want)
		}
	}
}
