package handscan

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/davidbirdsong/haproxy-lfc/logformat"
)

const formats = "../../logformat/testdata/formats/"

func readLines(t testing.TB) []string {
	raw, err := os.ReadFile(formats + "prod-v4.lines")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

func matcher(t *testing.T) *logformat.Matcher {
	raw, err := os.ReadFile(formats + "prod-v4.txt")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(raw))
	s = strings.TrimSuffix(strings.TrimPrefix(s, `log-format "`), `"`)
	d, err := logformat.Load(catalogPath("../../"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.Parse(s, logformat.LogFormat)
	if err != nil {
		t.Fatal(err)
	}
	m, err := logformat.NewMatcher(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func str(p *string) string {
	if p == nil {
		return "<null>"
	}
	return *p
}

func i64(n int64) string { return strconv.FormatInt(n, 10) }

// flatten lists r in the matcher's field order, rendered like render
// in the logformat tests.
func flatten(r *Record) []string {
	return []string{
		i64(r.Ts), i64(r.Ms), r.Ci.String(), i64(r.ST), i64(r.B), i64(r.U), r.Tsc,
		i64(r.TR), i64(r.Tw), i64(r.Tc), i64(r.Tr), i64(r.Ta),
		i64(r.Ac), i64(r.Fc), i64(r.Bc), i64(r.Sc), i64(r.Rc), i64(r.Sq), i64(r.Bq),
		str(r.TenantTier), str(r.LogRate), str(r.TenantID), str(r.RequestType), str(r.ReqID),
		str(r.TargetHost),
		r.Backend, r.Server, r.Method, r.Path,
	}
}

func render(v logformat.Value) string {
	switch {
	case v.Null:
		return "<null>"
	case v.Type == logformat.TypeInt:
		return i64(v.Int)
	case v.Type == logformat.TypeUint:
		return strconv.FormatUint(v.Uint, 10)
	case v.Type == logformat.TypeUnixTime:
		return i64(v.Time.Unix())
	case v.Type == logformat.TypeIP:
		return v.IP.String()
	}
	return v.Str
}

func TestAgreesWithMatcher(t *testing.T) {
	m := matcher(t)
	for i, line := range readLines(t) {
		vals, err := m.Match(line)
		if err != nil {
			t.Fatalf("line %d: matcher: %v", i+1, err)
		}
		var r Record
		if err := Parse(line, &r); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		got := flatten(&r)
		if len(got) != len(vals) {
			t.Fatalf("%d fields, matcher has %d", len(got), len(vals))
		}
		for j, v := range vals {
			if want := render(v); got[j] != want {
				t.Errorf("line %d: %s = %q, matcher says %q", i+1, m.Fields[j].Name, got[j], want)
			}
		}
	}
}

func TestRejects(t *testing.T) {
	good := readLines(t)[0]
	for _, line := range []string{
		"",
		"v3" + good[2:],
		good[:len(good)/2],
		strings.Replace(good, `"gold"`, `gold`, 1),
		strings.Replace(good, `|200|`, `|2x0|`, 1),
	} {
		var r Record
		if Parse(line, &r) == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	line := readLines(b)[0]
	var r Record
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := Parse(line, &r); err != nil {
			b.Fatal(err)
		}
	}
}

// catalogPath is the catalog the tests use: HAPROXY_CATALOG, or the 3.4.10
// catalog checked in. Set it with HAPROXY_BIN to test another release.
func catalogPath(root string) string {
	if p := os.Getenv("HAPROXY_CATALOG"); p != "" {
		return p
	}
	return root + "catalogs/v3.4.10.json"
}
