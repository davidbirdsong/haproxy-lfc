package extract

import (
	"os"
	"reflect"
	"testing"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

// Fixtures are verbatim v3.4.0 sources and excerpts of its keyword dumps.

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseAliases(t *testing.T) {
	aliases, err := ParseAliases(fixture(t, "log-v3.4.0.c"))
	if err != nil {
		t.Fatal(err)
	}
	if len(aliases) != 65 {
		t.Errorf("got %d aliases, want 65", len(aliases))
	}
	byName := map[string]catalog.Alias{}
	for _, a := range aliases {
		byName[a.Name] = a
	}

	want := catalog.Alias{
		Name: "ci", Kind: "LOG_FMT_CLIENTIP", Mode: "tcp",
		LogWait: []string{"LW_CLIP", "LW_XPRT"}, Comment: "client ip",
	}
	if got := byName["ci"]; !reflect.DeepEqual(got, want) {
		t.Errorf("ci = %+v, want %+v", got, want)
	}
	if !byName["o"].Global || byName["o"].LogWait != nil {
		t.Errorf("o = %+v, want global with no log-wait", byName["o"])
	}
	if byName["Ta"].Mode != "http" {
		t.Errorf("Ta mode = %q, want http", byName["Ta"].Mode)
	}
}

func TestParseNodeOptions(t *testing.T) {
	opts, err := ParseNodeOptions(fixture(t, "log-v3.4.0.c"), fixture(t, "log-t-v3.4.0.h"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range opts {
		names = append(names, o.Name)
	}
	if want := []string{"M", "Q", "X", "E", "bin", "json", "cbor"}; !reflect.DeepEqual(names, want) {
		t.Errorf("names = %v, want %v", names, want)
	}
	if opts[1].Macro != "LOG_OPT_QUOTE" || opts[1].Mask != 0x4 {
		t.Errorf("Q = %+v", opts[1])
	}
}

func TestParseTypecasts(t *testing.T) {
	got, err := ParseTypecasts(fixture(t, "log-v3.4.0.c"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"str", "sint", "bool", "raw"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	if _, err := ParseTypecasts(""); err == nil {
		t.Error("missing typecast message accepted")
	}
}

func TestParseFetchDump(t *testing.T) {
	ctxs, fetches, err := ParseFetchDump(fixture(t, "fetch-dump-v3.4.0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ctxs) != 22 || ctxs[0] != "frontend tcp-request connection rule" || ctxs[21] != "CLI parser" {
		t.Errorf("contexts = %q", ctxs)
	}
	byName := map[string]catalog.Fetch{}
	for _, f := range fetches {
		byName[f.Name] = f
	}
	for _, name := range []string{"base32+src", "spoe.engine-id", "src", "ssl_fc_sni"} {
		if _, ok := byName[name]; !ok {
			t.Errorf("missing fetch %q", name)
		}
	}

	acl := byName["acl"]
	if acl.Out != "bool" || len(acl.Args) != 12 || acl.Args[0].Optional || !acl.Args[1].Optional {
		t.Errorf("acl = %+v", acl)
	}
	if !byName["src"].InLogs || byName["base32+src"].InLogs {
		t.Errorf("in_logs: src=%v base32+src=%v", byName["src"].InLogs, byName["base32+src"].InLogs)
	}
	if byName["var"].Out != "any" {
		t.Errorf("var out = %q", byName["var"].Out)
	}
}

func TestParseConvDump(t *testing.T) {
	convs, err := ParseConvDump(fixture(t, "conv-dump-v3.4.0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]catalog.Converter{}
	for _, c := range convs {
		byName[c.Name] = c
	}
	// The dump prints "out => in": hex turns bin into str.
	if h := byName["hex"]; h.In != "bin" || h.Out != "str" {
		t.Errorf("hex = %+v, want bin => str", h)
	}
	if m := byName["map_str_int"]; m.In != "str" || m.Out != "sint" {
		t.Errorf("map_str_int = %+v, want str => sint", m)
	}
	want := []catalog.Arg{{Type: "IPv4 mask"}, {Type: "IPv6 mask", Optional: true}}
	if got := byName["ipmask"].Args; !reflect.DeepEqual(got, want) {
		t.Errorf("ipmask args = %+v, want %+v", got, want)
	}
}

func TestParseBuild(t *testing.T) {
	b, err := ParseBuild(fixture(t, "vv-v3.4.0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Target != "osx" || len(b.Options) == 0 {
		t.Errorf("build = %+v", b)
	}
	has := func(l []string, s string) bool {
		for _, x := range l {
			if x == s {
				return true
			}
		}
		return false
	}
	if !has(b.Features, "OPENSSL") || !has(b.Disabled, "LUA") {
		t.Errorf("features = %v, disabled = %v", b.Features, b.Disabled)
	}
}

func TestCheckVersion(t *testing.T) {
	const commit = "64a3353660000000000000000000000000000000"
	if err := checkVersion("3.4.0-64a335366", commit); err != nil {
		t.Error(err)
	}
	if err := checkVersion("3.4.0-deadbeef1", commit); err == nil {
		t.Error("mismatched hash accepted")
	}
	if err := checkVersion("3.4.0", commit); err == nil {
		t.Error("version without hash accepted")
	}
}

func TestCheckTreeVersion(t *testing.T) {
	for _, tc := range []struct {
		version, tree string
		ok            bool
	}{
		{"3.4.0-64a335366", "3.4.0", true},       // release tarball
		{"3.4.0", "3.4.0", true},                 // SUBVERS forced empty
		{"3.6-dev1-7832fb-12", "3.6-dev1", true}, // git describe
		{"3.4.0-64a335366-acme7", "3.4.0", true}, // EXTRAVERSION
		{"3.4.0acme", "3.4.0", true},             // EXTRAVERSION without '-'
		{"3.4.10-abc", "3.4.1", false},           // not a version boundary
		{"3.4.1.2", "3.4.1", false},              // not a version boundary
		{"3.6-dev10-abc", "3.6-dev1", false},     // not a version boundary
		{"3.4.0-64a335366", "3.6-dev1", false},   // different release
		{"3.4.0-64a335366", "", false},           // no usable VERSION file
		{"acme-haproxy-7", "3.4.0", false},       // VERSION overridden at build
	} {
		err := checkTreeVersion(tc.version, tc.tree)
		if (err == nil) != tc.ok {
			t.Errorf("checkTreeVersion(%q, %q) = %v, want ok=%v", tc.version, tc.tree, err, tc.ok)
		}
	}
}

func TestParseTreeVersion(t *testing.T) {
	for content, want := range map[string]string{
		"":                       "",
		"3.4.0\n":                "3.4.0",
		"$Format:%(describe)$\n": "",
	} {
		if got := parseTreeVersion(content); got != want {
			t.Errorf("VERSION %q: got %q, want %q", content, got, want)
		}
	}
}

func TestCheckFloor(t *testing.T) {
	for _, tc := range []struct {
		versions []string
		ok       bool
	}{
		{[]string{"3.0.0-abc", "3.0.0"}, true},
		{[]string{"3.6-dev1-7832fb-12", "3.6-dev1"}, true},
		{[]string{"10.0.0", ""}, true},
		{[]string{"acme-haproxy-7", "3.4.0"}, true}, // VERSION overridden at build
		{[]string{"3.4.0", ""}, true},               // no VERSION file
		{[]string{"2.9.0-abc", "2.9.0"}, false},
		{[]string{"2.8.5", ""}, false},
		{[]string{"3.4.0-abc", "2.8.0"}, false}, // tree below the floor
		{[]string{"acme-haproxy-7", ""}, false}, // release unknown
	} {
		if err := checkFloor(tc.versions...); (err == nil) != tc.ok {
			t.Errorf("checkFloor(%q) = %v, want ok=%v", tc.versions, err, tc.ok)
		}
	}
}

func TestParseCasts(t *testing.T) {
	casts, err := ParseCasts(fixture(t, "sample-v3.4.0.c"))
	if err != nil {
		t.Fatal(err)
	}
	if len(casts) != 10 {
		t.Errorf("got %d rows, want 10", len(casts))
	}
	for _, tc := range []struct{ from, to, want string }{
		{"str", "sint", "c_str2int"},
		{"str", "bin", "c_none"},
		{"ipv4", "addr", "c_none"},
		{"any", "str", "c_pseudo"},
	} {
		if got := casts[tc.from][tc.to]; got != tc.want {
			t.Errorf("casts[%s][%s] = %q, want %q", tc.from, tc.to, got, tc.want)
		}
	}
	if _, ok := casts["bin"]["sint"]; ok {
		t.Error("bin to sint should be impossible")
	}
	if len(casts["same"]) != 0 {
		t.Errorf("same row = %v, want empty", casts["same"])
	}
}
