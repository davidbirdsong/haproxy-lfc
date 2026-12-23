package logformat

import (
	"fmt"
	"strings"
)

type Severity int

const (
	SevInfo Severity = iota
	SevWarning
	SevError // the format cannot be parsed back reliably
)

func (s Severity) String() string {
	return [...]string{"info", "warning", "error"}[s]
}

// Code identifies a kind of issue. Each code has a section in
// docs/lint.md, under a heading named after it.
type Code string

const (
	CodeInjectable     Code = "injectable"      // fields cannot be told apart
	CodeGlued          Code = "glued"           // two fields with nothing in between
	CodeEncodedNode    Code = "encoded-node"    // one JSON/CBOR node in a text line
	CodeShape          Code = "shape"           // a node whose output is unknown
	CodeUnescapedQuote Code = "unescaped-quote" // +Q without +E
	CodeVanishing      Code = "vanishing"       // prints nothing when empty
	CodeCaptureList    Code = "capture-list"    // %hrl, %hsl
	CodeBinary         Code = "binary"          // raw binary sample
	CodeEncodedFormat  Code = "encoded-format"  // the whole line is JSON/CBOR
)

// Codes lists every issue code.
var Codes = []Code{CodeInjectable, CodeGlued, CodeEncodedNode, CodeShape, CodeUnescapedQuote,
	CodeVanishing, CodeCaptureList, CodeBinary, CodeEncodedFormat}

// DocBase is where the issue codes are documented.
const DocBase = "https://github.com/davidbirdsong/haproxy-lfc/blob/main/docs/lint.md"

// Doc returns the documentation link of the code.
func (c Code) Doc() string { return DocBase + "#" + string(c) }

// Issue is a problem found by Lint.
type Issue struct {
	Severity Severity
	Code     Code
	Pos      int // byte offset in the format string
	Msg      string
}

func (i Issue) String() string {
	return fmt.Sprintf("%s[%s] at %d: %s (see %s)", i.Severity, i.Code, i.Pos, i.Msg, i.Code.Doc())
}

// RejectedError is returned for formats whose lines cannot be split back
// into fields reliably. Issues holds the errors that caused it.
type RejectedError struct {
	Issues []Issue
}

func (e *RejectedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "format rejected, %d error(s):", len(e.Issues))
	for _, i := range e.Issues {
		b.WriteString("\n  ")
		b.WriteString(i.String())
	}
	return b.String()
}

// fixed lexemes have a structure that ends them whatever follows.
func (l Lex) fixed() bool {
	switch l {
	case LexHexIP, LexDate, LexDateTZ, LexMillis, LexTermState, LexTermStateCookie, LexCaptures:
		return true
	}
	return false
}

// contains reports whether a value of this lexeme may contain c,
// unescaped. Sets are realistic rather than paranoid: proxy names follow
// HAProxy's identifier rules, cookies follow RFC 6265.
func (l Lex) contains(c byte) bool {
	digit := c >= '0' && c <= '9'
	hex := digit || c >= 'A' && c <= 'F'
	switch l {
	case LexInt:
		return digit || c == '-'
	case LexUint, LexMillis:
		return digit
	case LexHex, LexHexIP:
		return hex
	case LexBool:
		return c == '0' || c == '1'
	case LexIP:
		return hex || c >= 'a' && c <= 'f' || c == ':' || c == '.' || strings.IndexByte("unix", c) >= 0
	case LexName:
		return isAlnum(c) || strings.IndexByte("_.:-<>~", c) >= 0
	case LexBase64:
		return isAlnum(c) || strings.IndexByte("+/=-_", c) >= 0
	case LexURLEnc:
		return isAlnum(c) || strings.IndexByte("-._~%", c) >= 0
	case LexPath:
		return c > ' ' && c < 0x7f && c != '"' && c != '?'
	case LexWord, LexQuery:
		return c > ' ' && c < 0x7f && c != '"'
	}
	return true // text, dates, lists: assume anything
}

// mayContain reports whether the printed field, prefixes and quotes
// included, may contain c.
func (s Shape) mayContain(c byte) bool {
	switch {
	case c == '"' && (s.Quoted || s.QuotedItems || s.Absent == AbsentQuotes):
		return true
	case c == '-' && s.Absent == AbsentDash, c == '+' && s.Plus:
		return true
	}
	return s.Lex.contains(c)
}

// open reports whether the field may contain the byte that follows it
// (0 at the end of the line), so that finding that byte does not tell
// where the field ends.
func (s Shape) open(next byte) bool {
	if s.Quoted {
		// Only the closing quote matters, unless escaping hides it.
		return s.Escaping == EscNone && s.Lex.contains('"')
	}
	if next == 0 || s.Lex.fixed() {
		return false
	}
	return s.mayContain(next)
}

// Open reports whether finding the byte that follows the field (0 at the
// end of the line) does not tell where the field ends.
func (s Shape) Open(next byte) bool { return s.open(next) }

// first returns the byte a non-empty printed value always starts with, or
// 0 when it varies.
func (s Shape) first() byte {
	switch {
	case s.Quoted:
		return '"'
	case s.Lex == LexCaptures:
		return '{'
	case s.Lex == LexQuery:
		return '?'
	}
	return 0
}

// fixHint tells how to make a free text field safe. Expressions can take
// url_enc, which keeps the value readable and needs no quotes; aliases
// can only be quoted.
func fixHint(n Node) string {
	if n.Kind == Expr {
		return "add the url_enc converter (%[...,url_enc]) or quote it with +Q,+E"
	}
	return "quote it with +Q,+E"
}

// Lint reports what prevents parsing lines of f back into fields.
//
// Splitting is ambiguous when a field may contain the text that ends it
// (it is "open") and that uncertainty reaches another field. An open field
// is settled by the next literal byte it cannot contain. Until then, a
// second open field, or a field that may contain the first one's
// delimiter, leaves more than one way to split the line.
func Lint(f *Format) []Issue {
	var issues []Issue
	add := func(sev Severity, code Code, n Node, format string, args ...any) {
		issues = append(issues, Issue{Severity: sev, Code: code, Pos: n.Pos, Msg: fmt.Sprintf(format, args...)})
	}

	if f.Options&OptEncode != 0 {
		enc := "JSON"
		if f.Options&OptCBOR != 0 {
			enc = "CBOR"
		}
		issues = append(issues, Issue{Severity: SevInfo, Code: CodeEncodedFormat, Msg: fmt.Sprintf("the format is %s encoded, decode lines as %s instead of splitting them", enc, enc)})
		return issues
	}

	shapes := make([]*Shape, len(f.Nodes))
	for i, n := range f.Nodes {
		if n.Kind != Alias && n.Kind != Expr {
			continue
		}
		s, err := ShapeOf(n)
		switch {
		case err == ErrEncoded:
			add(SevError, CodeEncodedNode, n, "%s is encoded on its own inside a text line, which is not supported", n)
			continue
		case err != nil:
			add(SevError, CodeShape, n, "%v", err)
			continue
		}
		shapes[i] = &s
	}

	var (
		pending      *Node // open field not settled yet
		pendingShape *Shape
		delim        byte // the byte that ends pending
	)
	ambiguous := func(n Node) {
		add(SevError, CodeInjectable, n, "%s and %s cannot be told apart: a %q inside %s, for example from a request header, "+
			"shifts the fields after it; %s",
			pending, n, delim, pending, fixHint(*pending))
		pending = nil
	}
	literal := func(c byte) {
		if pending != nil && !pendingShape.mayContain(c) {
			pending = nil
		}
	}

	for i, n := range f.Nodes {
		switch n.Kind {
		case Separator:
			literal(' ')
			continue
		case Text:
			for j := 0; j < len(n.Text) && pending != nil; j++ {
				literal(n.Text[j])
			}
			continue
		}
		s := shapes[i]
		if s == nil {
			continue
		}

		// What follows this field, as far as it can be known.
		var next byte
		if i+1 < len(f.Nodes) {
			switch m := f.Nodes[i+1]; {
			case m.Kind == Separator:
				next = ' '
			case m.Kind == Text:
				next = m.Text[0]
			case shapes[i+1] != nil:
				next = shapes[i+1].first()
				if !s.Quoted && !s.Lex.fixed() && (next == 0 || s.mayContain(next)) {
					add(SevError, CodeGlued, m, "%s directly follows %s with nothing in between", m, n)
				}
			}
		}

		if pending != nil && !s.Lex.fixed() && s.mayContain(delim) {
			ambiguous(n)
		}
		if s.Quoted {
			literal('"')
		}
		if s.open(next) {
			if pending != nil {
				ambiguous(n)
			}
			p := n
			pending, pendingShape, delim = &p, s, next
			if s.Quoted {
				delim = '"'
				hint := "add +E"
				if n.Kind == Expr {
					hint = "add +E, or use the url_enc converter instead of quotes"
				}
				add(SevWarning, CodeUnescapedQuote, n, "%s is quoted but a '\"' inside the value is not escaped, %s", n, hint)
			}
		} else if s.Quoted {
			literal('"')
		}

		if s.Vanish && s.first() == 0 && s.Lex != LexCaptureList {
			add(SevWarning, CodeVanishing, n, "%s prints nothing when empty, which shifts the fields after it; keep +M or add +Q", n)
		}
		if s.Lex == LexCaptureList {
			add(SevWarning, CodeCaptureList, n, "%s holds one value per capture, its length is only known from the configuration", n)
		}
		if n.Kind == Expr && n.Expr.Type == "bin" {
			add(SevWarning, CodeBinary, n, "%s is binary and printed raw, it may be cut at a NUL byte; add a hex or base64 converter", n)
		}
	}
	return issues
}
