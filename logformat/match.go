package logformat

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Field is a value node of a format, with how it prints.
type Field struct {
	Name  string // %(name), or the alias or expression text
	Node  Node
	Shape Shape
}

// Matcher splits text log lines of one format into typed values. It is
// built on an anchored RE2 expression, so a line is matched in linear time
// and, for formats that pass Lint, split the same way HAProxy built it.
type Matcher struct {
	Fields []Field
	re     *regexp.Regexp
	groups []int // capture group of each field
}

// Value is a decoded field. Null is set for absent values ("-", "" or
// nothing), in which case the other members are zero.
type Value struct {
	Type   Type
	Null   bool
	Int    int64
	Uint   uint64
	Bool   bool
	Str    string
	Strs   []string
	IP     netip.Addr
	Time   time.Time
	Prefix bool // printed with the '+' meta prefix (logasap, redispatch)
}

// lexPattern is the RE2 pattern of a printed value, without quotes,
// prefix or absent forms.
func lexPattern(l Lex, esc Escaping) string {
	switch l {
	case LexInt:
		return `-?[0-9]+`
	case LexUint:
		return `[0-9]+`
	case LexHex:
		return `[0-9A-F]+`
	case LexBool:
		return `[01]`
	case LexIP:
		return `[0-9A-Fa-f:.]+|unix`
	case LexHexIP:
		return `[0-9A-F]{8}|[0-9A-F]{32}`
	case LexDate:
		return `[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}`
	case LexDateTZ:
		return `[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}`
	case LexMillis:
		return `[0-9]{3}`
	case LexTermState:
		return `[^ ]{2}`
	case LexTermStateCookie:
		return `[^ ]{4}`
	case LexName:
		return `[A-Za-z0-9_.:<>~-]+`
	case LexBase64:
		return `[A-Za-z0-9+/=_-]+`
	case LexURLEnc:
		return `[A-Za-z0-9._~%-]+`
	case LexPath:
		return `<BADREQ>|[^ "?]+`
	case LexQuery:
		return `<BADREQ>|\?[^ "]*`
	case LexWord:
		return `[^ "]+`
	case LexCaptures:
		return `\{[^{}|]*(?:\|[^{}|]*)*\}`
	}
	return `.*` // LexText, LexCaptureList
}

// pattern is the RE2 pattern of a whole printed field.
func (s Shape) pattern() string {
	var v string
	switch {
	case s.Quoted && s.Escaping&EscBackslash != 0:
		v = `"(?:[^"\\]|\\.)*"`
	case s.Quoted && s.Escaping&EscHash != 0:
		v = `"[^"]*"`
	case s.Quoted && s.Lex == LexText:
		v = `".*"`
	case s.Quoted:
		v = `"(?:` + lexPattern(s.Lex, s.Escaping) + `)"`
	case s.QuotedItems:
		v = `"[^"]*"(?: "[^"]*")*`
	default:
		v = lexPattern(s.Lex, s.Escaping)
	}
	if s.Plus {
		v = `\+?(?:` + v + `)`
	}
	switch s.Absent {
	case AbsentDash:
		v += `|-`
	case AbsentQuotes:
		v += `|""`
	}
	return v
}

// NewMatcher compiles a matcher for a text format. Formats with lint
// errors are refused with a *RejectedError, since the split would be a
// guess that a client can steer. There is no override: fix the format.
func NewMatcher(f *Format) (*Matcher, error) {
	var rejected []Issue
	for _, i := range Lint(f) {
		if i.Severity == SevError || i.Code == CodeEncodedFormat {
			rejected = append(rejected, i)
		}
	}
	if rejected != nil {
		return nil, &RejectedError{Issues: rejected}
	}

	m := &Matcher{}
	var b strings.Builder
	b.WriteString(`^`)

	// The emitter prints a separator only when data was written since
	// the last one, and never at the start. dataLast tracks that. A
	// vanishing alias right after a separator becomes an optional group
	// that also takes the separator following it.
	const (
		spaceLast = iota // last byte printed is a space, or start of line
		dataLast
		unknownLast // after a vanishing alias not followed by a separator
	)
	state := spaceLast
	openOptional := false
	group := 0

	for _, n := range f.Nodes {
		switch n.Kind {
		case Separator:
			switch {
			case openOptional:
				b.WriteString(` )?`)
				openOptional = false
			case state == dataLast:
				b.WriteString(` `)
			case state == unknownLast:
				b.WriteString(` ?`)
			}
			state = spaceLast
			continue
		case Text:
			if openOptional {
				b.WriteString(`)?`)
				openOptional = false
			}
			b.WriteString(regexp.QuoteMeta(n.Text))
			state = dataLast
			continue
		}

		s, err := ShapeOf(n)
		if err != nil {
			return nil, err
		}
		if openOptional {
			b.WriteString(`)?`)
			openOptional = false
		}
		group++
		m.groups = append(m.groups, group)
		m.Fields = append(m.Fields, Field{Name: fieldName(n), Node: n, Shape: s})
		capture := `(` + s.pattern() + `)`

		switch {
		case !s.Vanish:
			b.WriteString(capture)
			state = dataLast
		case state == spaceLast:
			b.WriteString(`(?:` + capture)
			openOptional = true
		default:
			b.WriteString(capture + `?`)
			if state != dataLast {
				state = unknownLast
			}
		}
		// Count the groups inside the pattern so the next field gets
		// the right index.
		group += regexp.MustCompile(s.pattern()).NumSubexp()
	}
	if openOptional {
		b.WriteString(`)?`)
	}
	b.WriteString(`$`)

	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, fmt.Errorf("compiling %s: %w", b.String(), err)
	}
	m.re = re
	return m, nil
}

func fieldName(n Node) string {
	switch {
	case n.Name != "":
		return n.Name
	case n.Kind == Alias:
		return n.Alias.Name
	}
	return n.Expr.String()
}

// Pattern returns the regular expression lines are matched with.
func (m *Matcher) Pattern() string { return m.re.String() }

// Match splits line into one value per field.
func (m *Matcher) Match(line string) ([]Value, error) {
	sub := m.re.FindStringSubmatchIndex(line)
	if sub == nil {
		return nil, fmt.Errorf("line does not match the format")
	}
	vals := make([]Value, len(m.Fields))
	for i, f := range m.Fields {
		g := m.groups[i]
		var raw string
		if sub[2*g] >= 0 {
			raw = line[sub[2*g]:sub[2*g+1]]
		}
		v, err := decode(f.Shape, raw)
		if err != nil {
			return nil, fmt.Errorf("field %s: %w", f.Name, err)
		}
		vals[i] = v
	}
	return vals, nil
}

func decode(s Shape, raw string) (Value, error) {
	v := Value{Type: s.Type}
	if s.Plus && strings.HasPrefix(raw, "+") {
		raw, v.Prefix = raw[1:], true
	}
	switch {
	case raw == "":
		v.Null = true
		return v, nil
	case raw == `""` && (s.Absent == AbsentQuotes || s.Quoted):
		v.Null = true
		return v, nil
	case raw == "-" && s.Absent == AbsentDash:
		v.Null = true
		return v, nil
	}

	if s.QuotedItems || s.Lex == LexCaptureList {
		v.Strs = splitList(raw, s)
		return v, nil
	}
	if s.Quoted {
		raw = raw[1 : len(raw)-1]
	}
	if s.Type == TypeStrings {
		// Split before unescaping: an escaped '|' is part of a value.
		v.Strs = strings.Split(raw[1:len(raw)-1], "|")
		for i := range v.Strs {
			v.Strs[i] = unescape(v.Strs[i], s.Escaping)
		}
		return v, nil
	}
	text := unescape(raw, s.Escaping)

	var err error
	switch s.Type {
	case TypeInt:
		v.Int, err = strconv.ParseInt(text, 10, 64)
	case TypeUint:
		base := 10
		if s.Lex == LexHex {
			base = 16
		}
		v.Uint, err = strconv.ParseUint(text, base, 64)
	case TypeUnixTime:
		var sec int64
		if s.Lex == LexHex {
			var u uint64
			u, err = strconv.ParseUint(text, 16, 64)
			sec = int64(u)
		} else {
			sec, err = strconv.ParseInt(text, 10, 64)
		}
		v.Time = time.Unix(sec, 0).UTC()
	case TypeBool:
		v.Bool = text == "1"
	case TypeIP:
		v.IP, err = parseIP(text, s.Lex)
	case TypeTimeLocal:
		v.Time, err = time.Parse("02/Jan/2006:15:04:05.000", text)
	case TypeTimeOffset:
		v.Time, err = time.Parse("02/Jan/2006:15:04:05 -0700", text)
	default:
		v.Str = text
	}
	return v, err
}

func parseIP(text string, l Lex) (netip.Addr, error) {
	if text == "unix" {
		return netip.Addr{}, nil
	}
	if l != LexHexIP {
		return netip.ParseAddr(text)
	}
	b := make([]byte, len(text)/2)
	for i := range b {
		x, err := strconv.ParseUint(text[2*i:2*i+2], 16, 8)
		if err != nil {
			return netip.Addr{}, err
		}
		b[i] = byte(x)
	}
	a, _ := netip.AddrFromSlice(b)
	return a, nil
}

// unescape undoes #XX, %XX and backslash escaping.
func unescape(s string, esc Escaping) string {
	if esc == EscNone || strings.IndexAny(s, `#%\`) < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '#' && esc&EscHash != 0 && i+2 < len(s),
			c == '%' && esc&EscPercent != 0 && i+2 < len(s):
			// HAProxy prints upper case hex digits only.
			if hi, lo := upperHex(s[i+1]), upperHex(s[i+2]); hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		case c == '\\' && esc&EscBackslash != 0 && i+1 < len(s):
			i++
			c = s[i]
		}
		b.WriteByte(c)
	}
	return b.String()
}

func upperHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// splitList splits a capture list: space separated words, each "-" when
// absent, or each quoted with +Q.
func splitList(raw string, s Shape) []string {
	var out []string
	if !s.QuotedItems {
		for _, w := range strings.Split(raw, " ") {
			if w == "-" {
				w = ""
			}
			out = append(out, unescape(w, s.Escaping))
		}
		return out
	}
	for _, w := range strings.Split(raw[1:len(raw)-1], `" "`) {
		out = append(out, unescape(w, s.Escaping))
	}
	return out
}
