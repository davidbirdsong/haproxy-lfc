// Package logformat parses HAProxy log-format strings into an intermediate
// representation (IR) resolved against a catalog.
//
// The parser mirrors lf_expr_compile() and sample_parse_expr() from HAProxy
// 3.x. Formats it reads have normally been accepted by HAProxy already, so it
// aims to produce the same nodes as HAProxy for valid input. For invalid input
// it reports a useful error, not necessarily HAProxy's.
package logformat

import (
	"fmt"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

// Options are the LOG_OPT_* flags of a node that matter for its output.
type Options uint32

const (
	OptMandatory Options = 1 << iota // +M: print "-" for an empty value
	OptQuote                         // +Q
	OptHexa                          // +X
	OptEsc                           // +E
	OptBin                           // +bin
	OptUTF8                          // +utf8
	OptJSON                          // +json
	OptCBOR                          // +cbor

	// OptMergeSpaces makes spaces separators. HAProxy carries it in the
	// node options, and it matters when comparing global options to
	// "none", so it is kept even though it never changes a value.
	OptMergeSpaces
)

// OptEncode covers both encoders.
const OptEncode = OptJSON | OptCBOR

var optByMacro = map[string]Options{
	"LOG_OPT_MANDATORY":   OptMandatory,
	"LOG_OPT_QUOTE":       OptQuote,
	"LOG_OPT_HEXA":        OptHexa,
	"LOG_OPT_ESC":         OptEsc,
	"LOG_OPT_BIN":         OptBin,
	"LOG_OPT_UTF8":        OptUTF8,
	"LOG_OPT_ENCODE_JSON": OptJSON,
	"LOG_OPT_ENCODE_CBOR": OptCBOR,
}

// optNames lists option names in display order.
var optNames = []struct {
	opt  Options
	name string
}{
	{OptMandatory, "M"}, {OptQuote, "Q"}, {OptHexa, "X"}, {OptEsc, "E"},
	{OptBin, "bin"}, {OptUTF8, "utf8"}, {OptJSON, "json"}, {OptCBOR, "cbor"},
}

// Dialect is a catalog indexed for parsing.
type Dialect struct {
	Catalog *catalog.Catalog

	aliases   map[string]*catalog.Alias
	options   map[string]Options
	typecasts map[string]bool
	fetches   map[string]*catalog.Fetch
	convs     map[string]*catalog.Converter
}

// NewDialect indexes c. It fails on a node option it does not know, since
// such an option may change how values print.
func NewDialect(c *catalog.Catalog) (*Dialect, error) {
	if c.SchemaVersion != catalog.SchemaVersion {
		return nil, fmt.Errorf("catalog schema version %d, want %d", c.SchemaVersion, catalog.SchemaVersion)
	}
	if c.Casts == nil {
		return nil, fmt.Errorf("catalog has no cast matrix, regenerate it")
	}
	d := &Dialect{
		Catalog:   c,
		aliases:   map[string]*catalog.Alias{},
		options:   map[string]Options{},
		typecasts: map[string]bool{},
		fetches:   map[string]*catalog.Fetch{},
		convs:     map[string]*catalog.Converter{},
	}
	for i := range c.Aliases {
		d.aliases[c.Aliases[i].Name] = &c.Aliases[i]
	}
	for _, o := range c.NodeOptions {
		opt, ok := optByMacro[o.Macro]
		if !ok {
			return nil, fmt.Errorf("unknown node option %s (%s)", o.Name, o.Macro)
		}
		d.options[o.Name] = opt
	}
	for _, t := range c.Typecasts {
		d.typecasts[t] = true
	}
	for i := range c.Fetches {
		d.fetches[c.Fetches[i].Name] = &c.Fetches[i]
	}
	for i := range c.Converters {
		d.convs[c.Converters[i].Name] = &c.Converters[i]
	}
	return d, nil
}

// Load reads a catalog file and indexes it.
func Load(path string) (*Dialect, error) {
	c, err := catalog.Load(path)
	if err != nil {
		return nil, err
	}
	return NewDialect(c)
}
