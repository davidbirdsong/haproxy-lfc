package logformat

import (
	"errors"
	"os"
	"testing"
)

// catalogPath is the catalog the tests use: HAPROXY_CATALOG, or the 3.4.10
// catalog checked in. Set it with HAPROXY_BIN to test another release.
func catalogPath(root string) string {
	if p := os.Getenv("HAPROXY_CATALOG"); p != "" {
		return p
	}
	return root + "catalogs/v3.4.10.json"
}

func dialect(t *testing.T) *Dialect {
	t.Helper()
	d, err := Load(catalogPath("../"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

var parseCases = []struct{ format, want string }{
	// HAProxy's default TCP format (log.c, default_tcp_log_format).
	{"%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq",
		`%ci{M} ":" %cp{M} _ "[" %t{M} "]" _ %ft{M} _ %b{M} "/" %s{M} _ %Tw{M} "/" %Tc{M} "/" %Tt{M} _ %B{M} _ %ts{M} _ %ac{M} "/" %fc{M} "/" %bc{M} "/" %sc{M} "/" %rc{M} _ %sq{M} "/" %bq{M}`},
	// Per node options.
	{"%{+Q}r %{-M}CC %{+Q,+X}ci", `%r{M,Q} _ %CC _ %ci{M,Q,X}`},
	// Only the last sign of a word counts, unknown names are ignored.
	{"%{+Q-M}r %{+nope}r", `%r _ %r{M}`},
	// Literal percent, merged text, consecutive spaces.
	{"a%%b  c", `"a%b" _ "c"`},
	// A '%' before punctuation is silently dropped.
	{"x%:y", `"x:y"`},
	// Names and typecasts.
	{"%(client)ci %(bytes:sint)B %(raw:raw)[src]", `%(client)ci{M} _ %(bytes:sint)B{M} _ %(raw:raw)[src]:addr{M}`},
	// Sample expressions, argument quoting, converter typing.
	{"%[src,ipmask(24)]", `%[src,ipmask("24")]:addr{M}`},
	{"%[capture.req.hdr(0),lower]", `%[capture.req.hdr("0"),lower]:str{M}`},
	{`%[str("x,y"),field(2,'],')]`, `%[str("x,y"),field("2","],")]:str{M}`},
	// int to str is a real cast, so lower applies to an integer.
	{"%[bytes_in,lower]", `%[bytes_in,lower]:str{M}`},
	{`%[str(a\ b\"c\q)]`, `%[str("a b\"c\\q")]:str{M}`},
	{"%[bytes_in,div(2),add(1)]", `%[bytes_in,div("2"),add("1")]:sint{M}`},
	{"%[src,hex]", `%[src,hex]:str{M}`},
	{"%[always_true()]", `%[always_true]:bool{M}`},
	{"%[var(txn.x)]", `%[var("txn.x")]:any{M}`},
	// Trailing commas between converters are tolerated.
	{"%[src,,lower]", `%[src,lower]:str{M}`},
	// Global options: %o sets later defaults and emits no node, so the
	// separators around it merge. Encoding wins over +E.
	{"%ci %{+Q}o %ci %{+E}r", `%ci{M} _ %ci{M,Q} _ %r{M,Q,E}`},
	{"%{+json}o %(c)ci %{+E,+cbor}r", `_ %(c)ci{M,json} _ %r{M,json}`},
	// bin only counts globally, and the global options are those
	// common to every %o, so a second %o cannot add it.
	{"%{+cbor,+bin}o %B", `_ %B{M,bin,cbor}`},
	{"%{+cbor}o %{+bin}o %B", `_ %B{M,cbor}`},
	// +bin per node is dropped without global +bin.
	{"%{+bin}[src]", `%[src]:addr{M}`},
}

func TestParse(t *testing.T) {
	d := dialect(t)
	for _, tc := range parseCases {
		f, err := d.Parse(tc.format, LogFormat)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.format, err)
			continue
		}
		if got := f.String(); got != tc.want {
			t.Errorf("Parse(%q)\n got %s\nwant %s", tc.format, got, tc.want)
		}
	}
}

func TestParseGlobalOptions(t *testing.T) {
	d := dialect(t)
	for _, tc := range []struct {
		format string
		want   Options
	}{
		{"%ci", 0},
		{"%{+json}o %ci", OptMandatory | OptMergeSpaces | OptJSON},
		// The expression wide options are those common to every %o.
		{"%{+Q}o %ci %{+X}o", OptMandatory | OptMergeSpaces | OptQuote},
	} {
		f, err := d.Parse(tc.format, LogFormat)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.format, err)
		}
		if f.Options != tc.want {
			t.Errorf("Parse(%q).Options = %b, want %b", tc.format, f.Options, tc.want)
		}
	}
}

func TestParseSD(t *testing.T) {
	f, err := dialect(t).Parse(`[x@1 a="%ci"]`, LogFormatSD)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.String(), `"[x@1" _ "a=\"" %ci{M} "\"]" _`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

var errorCases = []string{
	"%",
	"%5",
	"% x",
	"%nope",
	"%{+Q}",
	"%{+Q",
	"%{+Q}-",
	"%(name",
	"%(na me)ci",
	"%(n:int)ci",
	"%(n:)ci",
	"%(n)",
	"%[",
	"%[src",
	"%[src x]",
	"%[]",
	"%[nope]",
	"%[src,nope]",
	"%[src(1)]",
	"%[always_true,ipmask(24)]", // bool cannot become addr
	"%[req.hdr(host)]",          // header values are gone at log time
	"%[src,ipmask]",
	"%[src,ipmask(24]",
	"%[src,div(x)]",
	"%[req.hdr(a,1,2)]",
	"%[base32+src]", // not usable in logs
}

func TestParseErrors(t *testing.T) {
	d := dialect(t)
	for _, format := range errorCases {
		_, err := d.Parse(format, LogFormat)
		var perr *Error
		if !errors.As(err, &perr) {
			t.Errorf("Parse(%q) = %v, want a parse error", format, err)
		}
	}
}
