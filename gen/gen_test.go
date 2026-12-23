package gen

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davidbirdsong/haproxy-lfc/logformat"
)

// catalogPath is the catalog the tests use: HAPROXY_CATALOG, or the 3.4.10
// catalog checked in. Set it with HAPROXY_BIN to test another release.
func catalogPath(root string) string {
	if p := os.Getenv("HAPROXY_CATALOG"); p != "" {
		return p
	}
	return root + "catalogs/v3.4.10.json"
}

func dialect(t *testing.T) *logformat.Dialect {
	d, err := logformat.Load(catalogPath("../"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func parse(t *testing.T, format string) *logformat.Format {
	f, err := dialect(t).Parse(format, logformat.LogFormat)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAliasNamesCoverCatalog(t *testing.T) {
	names := map[string]string{}
	for _, a := range dialect(t).Catalog.Aliases {
		if a.Global {
			continue
		}
		n := aliasNames[a.Name]
		if n == "" {
			t.Errorf("%%%s has no field name", a.Name)
			continue
		}
		if !validName(n) {
			t.Errorf("%%%s: %q is not a valid field name", a.Name, n)
		}
		if prev, dup := names[n]; dup {
			t.Errorf("%%%s and %%%s are both %q", prev, a.Name, n)
		}
		names[n] = a.Name
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{
		"tenantID": "tenant_id", "tenantTier": "tenant_tier", "req_id": "req_id",
		"HTTPStatus": "http_status", "a.b-c": "a_b_c", "x__y": "x_y",
	} {
		if got := snake(in); got != want {
			t.Errorf("snake(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"tenant_id": "TenantId", "client_ip": "ClientIp", "time_active_ms_plus": "TimeActiveMsPlus", "pid": "Pid",
	} {
		if got := goCamelCase(in); got != want {
			t.Errorf("goCamelCase(%q) = %q, want %q", in, got, want)
		}
	}

	f := parse(t, "%ci %[var(txn.tenantID),url_enc] %(status)[str(x),url_enc]")
	fields, err := Schema(f, &Lock{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, fl := range fields {
		got = append(got, fl.Name)
	}
	if strings.Join(got, ",") != "client_ip,tenant_id,status" {
		t.Errorf("got %v", got)
	}

	for format, want := range map[string]string{
		"%ci %[str(x),url_enc]":                        "name it with %(name)",
		"%ci %Tw %Tw":                                  "are both named",
		"%ci %[var(txn.a)] %[var(txn.b)]":              "format rejected",
		"%[var(txn.a),url_enc] %[var(sess.a),url_enc]": "are both named",
	} {
		_, err := Schema(parse(t, format), &Lock{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error containing %q", format, err, want)
		}
	}
}

func numbers(t *testing.T, format string, lock *Lock) map[string]int {
	t.Helper()
	fields, err := Schema(parse(t, format), lock)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, f := range fields {
		m[f.Name] = f.Number
	}
	return m
}

func TestLock(t *testing.T) {
	lock := &Lock{}
	n := numbers(t, "%ci|%ST|%b", lock)
	if n["client_ip"] != 1 || n["status_code"] != 2 || n["backend"] != 3 {
		t.Fatalf("first numbering: %v", n)
	}

	// Reordering keeps numbers, a new field takes the next one, and a
	// removed field is reserved.
	n = numbers(t, "%b|%ci|%s", lock)
	if n["backend"] != 3 || n["client_ip"] != 1 || n["server"] != 4 {
		t.Errorf("after change: %v", n)
	}
	if r, ok := lock.Reserved["status_code"]; !ok || r.Number != 2 {
		t.Errorf("status_code not reserved: %v", lock.Reserved)
	}

	// A field that comes back with its type gets its number back.
	n = numbers(t, "%b|%ci|%s|%ST", lock)
	if n["status_code"] != 2 {
		t.Errorf("status_code came back as %d", n["status_code"])
	}

	// A field whose type changes is refused.
	_, err := Schema(parse(t, "%b|%ci|%s|%(status_code)[str(x),url_enc]"), lock)
	if err == nil || !strings.Contains(err.Error(), "changed type") {
		t.Errorf("type change: got %v", err)
	}

	proto := string(Proto(mustSchema(t, "%ci", lock), lock, Options{Package: "p", GoPackage: "x/p"}))
	if !strings.Contains(proto, "reserved 2, 3, 4;") || !strings.Contains(proto, `reserved "status_code", "backend", "server";`) {
		t.Errorf("reserved fields missing:\n%s", proto)
	}
}

func mustSchema(t *testing.T, format string, lock *Lock) []Field {
	fields, err := Schema(parse(t, format), lock)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestGoRefuses(t *testing.T) {
	for format, want := range map[string]string{
		"%ci %[var(txn.a)]|%[var(txn.b),url_enc] %ST": "may contain",
		"%ci %{+Q}[var(txn.a)] %ST":                   "add +E",
		"%ci %hr %ST":                                 "may print nothing",
		"%ci %{+Q}hrl":                                "capture lists",
	} {
		f := parse(t, format)
		fields, err := Schema(f, &Lock{})
		if err == nil {
			_, err = Go(f, fields, Options{GoPackage: "x/p"})
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error containing %q", format, err, want)
		}
	}
}

// A field that may hold the byte after it is cut at the last such byte
// when the field after that byte cannot hold it: %ci may be IPv6.
func TestGoLastCut(t *testing.T) {
	for format, want := range map[string]string{
		"%ci:%cp [%t] %ft":      `p.UntilLast(':', ' ')`,
		"%ft %ci:%cp":           `p.UntilLast(':', 0)`,
		"%ci %[var(txn.a)]|%ST": `p.UntilLast('|', 0)`,
	} {
		f := parse(t, format)
		fields, err := Schema(f, &Lock{})
		if err != nil {
			t.Fatal(err)
		}
		code, err := Go(f, fields, Options{GoPackage: "x/p"})
		if err != nil || !strings.Contains(string(code), want) {
			t.Errorf("%s: %v, want %s in\n%s", format, err, want, code)
		}
	}
}

// The checked in examples are what the generator produces today. Run go
// generate in the example's directory when this fails.
func TestExampleUpToDate(t *testing.T) {
	if os.Getenv("HAPROXY_CATALOG") != "" {
		t.Skip("the examples are generated from the 3.4.10 catalog")
	}
	for pkg, format := range map[string]string{"prodv5": "prod-v5", "prodv6": "prod-v6", "httplog": "httplog"} {
		t.Run(pkg, func(t *testing.T) { exampleUpToDate(t, pkg, format) })
	}
}

func exampleUpToDate(t *testing.T, pkg, format string) {
	dir := "../examples/" + pkg
	raw, err := os.ReadFile("../logformat/testdata/formats/" + format + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	_, lf, _, err := logformat.ParseConfigLine(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	d := dialect(t)
	f, err := d.Parse(lf, logformat.LogFormat)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := LoadLock(filepath.Join(dir, "record.lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := Schema(f, lock)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Format: lf, HAProxy: d.Catalog.HAProxy.Version, Package: pkg,
		GoPackage: "github.com/davidbirdsong/haproxy-lfc/examples/" + pkg}
	parser, err := Go(f, fields, o)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]byte{"record.proto": Proto(fields, lock, o), "record_parse.go": parser} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s/%s is out of date; run go generate there", dir, name)
		}
	}
}
