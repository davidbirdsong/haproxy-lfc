package logformat

import (
	"fmt"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

// Directive is the configuration keyword a format comes from. It decides
// the default node options.
type Directive int

const (
	LogFormat      Directive = iota // log-format
	LogFormatSD                     // log-format-sd
	ErrorLogFormat                  // error-log-format
)

// All three log directives compile with LOG_OPT_MANDATORY|LOG_OPT_MERGE_SPACES
// (proxy.c, postcheck of px->logformat*).
func (Directive) defaults() Options { return OptMandatory | OptMergeSpaces }

type Kind int

const (
	Text      Kind = iota // literal text
	Separator             // a space, printed once however many follow
	Alias                 // %ci, %Tw, ...
	Expr                  // %[fetch,conv...]
)

// Node is one element of a format.
type Node struct {
	Kind Kind
	Pos  int // byte offset in the format string
	End  int // byte offset after the node

	Text  string         // Text
	Alias *catalog.Alias // Alias
	Expr  *SampleExpr    // Expr

	Name     string  // from %(name), empty if unset
	Typecast string  // from %(name:type): "str", "sint", "bool", "raw" or empty
	Arg      string  // raw contents of %{...}
	Options  Options // effective options, after HAProxy's post-check
}

// SampleExpr is a resolved %[...] expression.
type SampleExpr struct {
	Fetch      *catalog.Fetch
	Args       []string // unquoted argument values
	Converters []Call

	// Type is the sample type after the last converter, computed the way
	// sample_parse_expr_cnv() does. "any" means only runtime knows.
	Type string
}

// Call is a converter applied in a sample expression.
type Call struct {
	Conv *catalog.Converter
	Args []string
}

// Format is a parsed log-format string.
type Format struct {
	Nodes []Node

	// Options common to every node, set through %o. Global encoding
	// (%{+json}o, %{+cbor}o) lives here.
	Options Options
}

// String renders options as "{M,Q}", or "" when none is visible.
func (o Options) String() string {
	var names []string
	for _, n := range optNames {
		if o&n.opt != 0 {
			names = append(names, n.name)
		}
	}
	if names == nil {
		return ""
	}
	return "{" + strings.Join(names, ",") + "}"
}

func (c Call) String() string { return c.Conv.Name + argString(c.Args) }

func (e *SampleExpr) String() string {
	var b strings.Builder
	b.WriteString(e.Fetch.Name)
	b.WriteString(argString(e.Args))
	for _, c := range e.Converters {
		b.WriteByte(',')
		b.WriteString(c.String())
	}
	return b.String()
}

func argString(args []string) string {
	if args == nil {
		return ""
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = fmt.Sprintf("%q", a)
	}
	return "(" + strings.Join(q, ",") + ")"
}

// String renders a node compactly, for tests and debugging:
// "text", _ for a separator, %(name:type)ci{M} for an alias and
// %[fetch,conv]:type{M} for an expression.
func (n Node) String() string {
	switch n.Kind {
	case Text:
		return fmt.Sprintf("%q", n.Text)
	case Separator:
		return "_"
	}
	var b strings.Builder
	b.WriteByte('%')
	if n.Name != "" || n.Typecast != "" {
		b.WriteString("(" + n.Name)
		if n.Typecast != "" {
			b.WriteString(":" + n.Typecast)
		}
		b.WriteByte(')')
	}
	if n.Kind == Alias {
		b.WriteString(n.Alias.Name)
	} else {
		b.WriteString("[" + n.Expr.String() + "]:" + n.Expr.Type)
	}
	b.WriteString(n.Options.String())
	return b.String()
}

// String renders all nodes separated by spaces.
func (f *Format) String() string {
	s := make([]string, len(f.Nodes))
	for i, n := range f.Nodes {
		s[i] = n.String()
	}
	return strings.Join(s, " ")
}
