package logformat

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// oracleExtra holds formats checked only against HAProxy, for edge cases
// where accepting or rejecting is the whole question.
var oracleExtra = []string{
	"%{+Q}1",                  // alias after %{} may start with a digit
	"%()ci",                   // empty custom name
	"%(n)%x",                  // '%' after a custom name
	"%(a:b:c)ci",              // second ':' in a custom name
	"%-ci",                    // '%' before punctuation
	"%{+json,+cbor}ci",        // first encoder wins
	"%[always_true(]",         // unclosed argument list
	"%[str()]",                // empty mandatory string argument
	"%[str]",                  // mandatory argument without parentheses
	"%[int]",                  // mandatory integer without parentheses
	"%[int(-5)]",              // signed integer
	"%[int(+5)]",              // explicitly positive integer
	"%[str(a),field(1,'x)]",   // unterminated quote
	"%[str(a),concat(,)]",     // empty optional arguments
	"%[str(a)",                // missing ']'
	"%[src,]",                 // trailing comma
	"%[var(txn.x),json]",      // any input
	"%[var(txn.x),ipmask(8)]", // any input to a typed converter
	"%[capture.req.hdr(0)]",
	"%[when(stopping),str]",
}

// TestOracle checks that HAProxy and Parse agree on which formats are valid.
// It runs "haproxy -c" on a configuration per format, so it needs a binary
// matching the catalog:
//
//	HAPROXY_BIN=/path/to/haproxy go test ./logformat -run Oracle
func TestOracle(t *testing.T) {
	bin := os.Getenv("HAPROXY_BIN")
	if bin == "" {
		t.Skip("HAPROXY_BIN not set")
	}
	d := dialect(t)
	out, err := exec.Command(bin, "-v").Output()
	if err != nil {
		t.Fatal(err)
	}
	if want := "HAProxy version " + d.Catalog.HAProxy.Version + " "; !strings.HasPrefix(string(out), want) {
		t.Fatalf("binary is %q, catalog is for %s", strings.SplitN(string(out), "\n", 2)[0], d.Catalog.HAProxy.Version)
	}

	var formats []string
	for _, c := range parseCases {
		formats = append(formats, c.format)
	}
	formats = append(formats, errorCases...)
	formats = append(formats, oracleExtra...)

	dir := t.TempDir()
	for _, f := range formats {
		quoted, ok := cfgQuote(f)
		if !ok {
			t.Logf("skipping %q: cannot be quoted in a configuration file", f)
			continue
		}
		cfg := filepath.Join(dir, "haproxy.cfg")
		if err := os.WriteFile(cfg, []byte(oracleConfig(quoted)), 0o644); err != nil {
			t.Fatal(err)
		}
		hout, herr := exec.Command(bin, "-c", "-q", "-f", cfg).CombinedOutput()
		_, perr := d.Parse(f, LogFormat)
		if (herr == nil) != (perr == nil) {
			t.Errorf("%q: haproxy accepts=%v, Parse accepts=%v\n  haproxy: %s\n  parse: %v",
				f, herr == nil, perr == nil, strings.TrimSpace(string(hout)), perr)
		}
	}
}

// cfgQuote quotes a format for the configuration file. Single quotes keep
// everything verbatim. Double quotes are used for formats holding a single
// quote, as long as they contain nothing the configuration parser would
// interpret inside double quotes.
func cfgQuote(f string) (string, bool) {
	if !strings.Contains(f, "'") {
		return "'" + f + "'", true
	}
	if strings.ContainsAny(f, "\"\\$") {
		return "", false
	}
	return `"` + f + `"`, true
}

func oracleConfig(format string) string {
	return `global
    log stdout format raw local0
defaults
    mode http
    timeout client 1s
    timeout server 1s
    timeout connect 1s
frontend f
    bind 127.0.0.1:8080
    log global
    log-format ` + format + `
    default_backend b
backend b
    server s 127.0.0.1:8081
`
}
