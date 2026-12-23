package logformat

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

// Error is a parse error at a byte offset of the format string.
type Error struct {
	Pos int
	Msg string
}

func (e *Error) Error() string { return fmt.Sprintf("position %d: %s", e.Pos, e.Msg) }

func errorf(pos int, format string, args ...any) error {
	return &Error{Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

// Parse compiles a format string the way HAProxy compiles directive dir.
func (d *Dialect) Parse(format string, dir Directive) (*Format, error) {
	p := &parser{d: d, s: format, defopts: dir.defaults()}
	if err := p.run(); err != nil {
		return nil, err
	}
	if dir == LogFormatSD {
		// proxy.c appends a separator after compiling log-format-sd.
		p.addSep(len(format))
	}
	p.postcheck()
	return &Format{Nodes: p.nodes, Options: p.global}, nil
}

type parser struct {
	d       *Dialect
	s       string
	nodes   []Node
	defopts Options // options for the next node, changed by %o
	global  Options // lf_expr->nodes.options
}

func isAlpha(c byte) bool  { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool  { return isAlpha(c) || isDigit(c) }
func isIDChar(c byte) bool { return isAlnum(c) || strings.IndexByte(".-_+:", c) >= 0 }
func isNameChar(c byte) bool {
	return isAlnum(c) || c == '_' || c == '-'
}

// run walks the text areas and hands every '%' to percent(). Adjacent text
// is merged into one node and consecutive separators into one, which is
// what the emitter prints anyway.
func (p *parser) run() error {
	for i := 0; i < len(p.s); {
		switch c := p.s[i]; {
		case c == '%':
			next, err := p.percent(i)
			if err != nil {
				return err
			}
			i = next
		case c == ' ' && p.defopts&OptMergeSpaces != 0:
			p.addSep(i)
			i++
		default:
			p.addText(i, p.s[i:i+1])
			i++
		}
	}
	return nil
}

func (p *parser) addText(pos int, t string) {
	if n := len(p.nodes); n > 0 && p.nodes[n-1].Kind == Text {
		p.nodes[n-1].Text += t
		return
	}
	p.nodes = append(p.nodes, Node{Kind: Text, Pos: pos, Text: t})
}

func (p *parser) addSep(pos int) {
	if n := len(p.nodes); n > 0 && p.nodes[n-1].Kind == Separator {
		return
	}
	p.nodes = append(p.nodes, Node{Kind: Separator, Pos: pos})
}

// percent parses what follows the '%' at i and returns the offset of the
// first character after it. The sequence is
//
//	%[(name[:type])][{args}](alias|[expr])
//
// plus "%%" for a literal '%'.
func (p *parser) percent(start int) (int, error) {
	s := p.s
	j := start + 1
	node := Node{Pos: start}
	truncated := func() error { return errorf(start, "truncated format after %q", s[start:]) }

	if j < len(s) && s[j] == '(' {
		k := j + 1
		for k < len(s) && isNameChar(s[k]) {
			k++
		}
		node.Name = s[j+1 : k]
		if k < len(s) && s[k] == ':' {
			t := k + 1
			for t < len(s) && isNameChar(s[t]) {
				t++
			}
			node.Typecast = s[k+1 : t]
			k = t
		}
		if k >= len(s) {
			return 0, truncated()
		}
		if s[k] != ')' {
			return 0, errorf(k, "invalid character %q in custom name", s[k])
		}
		if node.Typecast != "" && !p.d.typecasts[node.Typecast] {
			return 0, errorf(k, "unexpected output type %q, supported types are %v", node.Typecast, p.d.Catalog.Typecasts)
		}
		if node.Typecast == "" && s[k-1] == ':' {
			return 0, errorf(k, "empty output type")
		}
		j = k + 1
	}
	if j >= len(s) {
		return 0, truncated()
	}

	// What may follow '%' or '%(name)'.
	switch c := s[j]; {
	case c == '{':
		k := strings.IndexByte(s[j+1:], '}')
		if k < 0 {
			return 0, truncated()
		}
		node.Arg = s[j+1 : j+1+k]
		j += k + 2
		// After '%{args}' only an expression or an alias may follow,
		// and the alias may start with a digit (isalnum in HAProxy).
		switch {
		case j < len(s) && s[j] == '[':
			return p.expr(node, j)
		case j < len(s) && isAlnum(s[j]):
			return p.alias(node, j)
		}
		return 0, errorf(start, "argument modifier %%{%s} without alias name", node.Arg)
	case c == '[':
		return p.expr(node, j)
	case isAlpha(c):
		return p.alias(node, j)
	case c == '%':
		p.addText(j, "%")
		return j + 1, nil
	case isDigit(c) || c == ' ' || c == '\t':
		return 0, errorf(j, "unexpected alias name near %q, use %%%% for a single '%%'", c)
	}
	// Any other character: HAProxy silently drops the '%' (and the custom
	// name) and reads the character as text.
	return j, nil
}

func (p *parser) alias(node Node, j int) (int, error) {
	k := j
	for k < len(p.s) && isAlnum(p.s[k]) {
		k++
	}
	name := p.s[j:k]
	a, ok := p.d.aliases[name]
	if !ok {
		return 0, errorf(j, "no such format alias %q, use %%%% for a literal '%%'", name)
	}
	node.Kind = Alias
	node.Alias = a
	node.Options = p.nodeOptions(node.Arg)
	node.End = k
	if a.Global {
		// %o sets the options of the nodes that follow, and the
		// expression wide options are those common to every %o.
		p.defopts = node.Options
		if p.global == 0 {
			p.global = node.Options
		} else {
			p.global &= node.Options
		}
		return k, nil
	}
	p.nodes = append(p.nodes, node)
	return k, nil
}

func (p *parser) expr(node Node, j int) (int, error) {
	e, k, err := p.sampleExpr(j + 1)
	if err != nil {
		return 0, err
	}
	if k >= len(p.s) {
		return 0, errorf(j, "missing ']' after %q", p.s[j+1:])
	}
	if p.s[k] != ']' {
		return 0, errorf(k, "expected ']' after %q, found %q", p.s[j+1:k], p.s[k])
	}
	node.Kind = Expr
	node.End = k + 1
	node.Expr = e
	node.Options = p.nodeOptions(node.Arg)
	p.nodes = append(p.nodes, node)
	return k + 1, nil
}

// nodeOptions applies a %{...} argument to the current default options, as
// parse_logformat_node_args() does: comma separated "+name" or "-name"
// words, unknown names ignored, and an encoder already set winning over a
// new one.
func (p *parser) nodeOptions(arg string) Options {
	opts := p.defopts
	if arg == "" {
		return opts
	}
	for _, word := range strings.Split(arg, ",") {
		// Only the last sign of a word counts.
		i := strings.LastIndexAny(word, "+-")
		if i < 0 {
			continue
		}
		opt, ok := p.d.options[word[i+1:]]
		if !ok {
			continue
		}
		switch {
		case word[i] == '-':
			opts &^= opt
		case opts&OptEncode != 0:
			opts |= opt &^ OptEncode
		default:
			opts |= opt
		}
	}
	return opts
}

// postcheck reproduces lf_expr_postcheck() for node options: global
// encoding overrides per node encoding, "bin" only counts when set
// globally, and encoding disables "+E".
func (p *parser) postcheck() {
	if p.global&OptEncode != 0 {
		p.global &^= OptEsc
	}
	for i := range p.nodes {
		n := &p.nodes[i]
		if n.Kind != Alias && n.Kind != Expr {
			continue
		}
		if p.global&OptEncode != 0 {
			n.Options &^= OptBin | OptEncode
			n.Options |= p.global & (OptBin | OptEncode)
		} else {
			n.Options &^= OptBin
			n.Options |= p.global & OptBin
		}
		if n.Options&OptEncode != 0 {
			n.Options &^= OptEsc
		}
	}
}

// sampleExpr parses "fetch[(args)][,conv[(args)]]..." starting at i and
// returns the offset of the first character that is not part of it.
func (p *parser) sampleExpr(i int) (*SampleExpr, int, error) {
	s := p.s
	k := i
	for k < len(s) && isIDChar(s[k]) {
		k++
	}
	if k == i {
		return nil, 0, errorf(i, "missing fetch method")
	}
	f, ok := p.d.fetches[s[i:k]]
	if !ok {
		return nil, 0, errorf(i, "unknown fetch method %q", s[i:k])
	}
	if !f.InLogs {
		return nil, 0, errorf(i, "sample fetch %q may not be used in logs", f.Name)
	}
	args, k, err := parseArgs(s, k, f.Args)
	if err != nil {
		return nil, 0, errorf(i, "fetch method %q: %v", f.Name, err)
	}
	e := &SampleExpr{Fetch: f, Args: args, Type: f.Out}

	for k < len(s) && s[k] == ',' {
		for k < len(s) && s[k] == ',' {
			k++
		}
		begin := k
		for k < len(s) && isIDChar(s[k]) {
			k++
		}
		c, ok := p.d.convs[s[begin:k]]
		if !ok {
			return nil, 0, errorf(begin, "unknown converter %q", s[begin:k])
		}
		cast, ok := p.d.Catalog.Casts[e.Type][c.In]
		if !ok {
			return nil, 0, errorf(begin, "converter %q cannot be applied to %s", c.Name, e.Type)
		}
		// A converter returning "same" keeps its input type, unless
		// reaching that input needed a real conversion.
		if c.Out != "same" {
			e.Type = c.Out
		} else if cast != catalog.CastNone {
			e.Type = c.In
		}
		var cargs []string
		if cargs, k, err = parseArgs(s, k, c.Args); err != nil {
			return nil, 0, errorf(begin, "converter %q: %v", c.Name, err)
		}
		e.Converters = append(e.Converters, Call{Conv: c, Args: cargs})
	}
	return e, k, nil
}

// parseArgs mirrors make_arg_list(): an optional parenthesized, comma
// separated list with single quotes, double quotes and backslash escapes.
// It returns the unquoted values and the offset after the list. Values are
// only checked for what decides the token boundaries and the argument
// count, not for semantic validity (addresses, regexes...).
func parseArgs(s string, i int, spec []catalog.Arg) ([]string, int, error) {
	required := 0
	for _, a := range spec {
		if !a.Optional {
			required++
		}
	}
	empty := i >= len(s) || s[i] != '('
	if !empty {
		i++
	}

	var out []string
	switch {
	case len(spec) == 0, empty && required == 0:
	case empty:
		// A mandatory argument without parentheses is one empty value.
		if err := checkArg(spec[0], ""); err != nil {
			return nil, 0, err
		}
		out = append(out, "")
	default:
		for len(out) < len(spec) {
			v, k, err := scanArg(s, i)
			if err != nil {
				return nil, 0, err
			}
			if err := checkArg(spec[len(out)], v); err != nil {
				return nil, 0, err
			}
			out = append(out, v)
			i = k
			if i >= len(s) || s[i] == ')' || len(out) >= len(spec) {
				break
			}
			i++ // comma
		}
	}

	if len(out) < required {
		return nil, 0, fmt.Errorf("missing arguments (got %d/%d), type %q expected", len(out), required, spec[len(out)].Type)
	}
	if !empty {
		if i >= len(s) || s[i] != ')' {
			return nil, 0, fmt.Errorf("expected ')'")
		}
		i++
	}
	return out, i, nil
}

// scanArg reads one argument value starting at i, up to an unquoted ',' or
// ')' or the end of the string.
func scanArg(s string, i int) (string, int, error) {
	var b strings.Builder
	squote, dquote := false, false
	for i < len(s) {
		c := s[i]
		switch {
		case c == '"' && !squote:
			dquote = !dquote
		case c == '\'' && !dquote:
			squote = !squote
		case c == '\\' && !squote:
			if i+1 >= len(s) {
				return "", 0, fmt.Errorf("unterminated escape")
			}
			switch n := s[i+1]; n {
			case '\\', ' ', '"', '\'':
				b.WriteByte(n)
				i++
			case 'r':
				b.WriteByte('\r')
				i++
			case 'n':
				b.WriteByte('\n')
				i++
			case 't':
				b.WriteByte('\t')
				i++
			default:
				b.WriteByte('\\') // a lone backslash
			}
		case !squote && !dquote && (c == ',' || c == ')'):
			return b.String(), i, nil
		default:
			b.WriteByte(c)
		}
		i++
	}
	return b.String(), i, nil
}

// checkArg rejects values HAProxy cannot parse for the types that matter
// here: integers, and types that may not be empty.
func checkArg(a catalog.Arg, v string) error {
	switch a.Type {
	case "integer":
		if v == "" {
			return fmt.Errorf("expected type %q, but got nothing", a.Type)
		}
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return fmt.Errorf("failed to parse %q as type %q", v, a.Type)
		}
	case "IPv4 address", "IPv4 mask", "IPv6 address", "IPv6 mask", "delay", "size", "Protocol buffers field number":
		if v == "" {
			return fmt.Errorf("expected type %q, but got nothing", a.Type)
		}
	}
	return nil
}
