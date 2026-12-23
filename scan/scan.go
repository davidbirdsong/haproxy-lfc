// Package scan is the runtime of generated log line parsers. A generated
// parser walks a line once, left to right, with a Scanner: Lit for the
// format's literal text, Until, Fixed, Quoted or Braced to cut a field, and
// the decoding methods to type it. The first failure is recorded and every
// later call becomes a no-op, so generated code checks Err once at the end.
package scan

import (
	"errors"
	"net/netip"
	"strings"
)

var ErrSyntax = errors.New("scan: line does not match the format")

// Escaping applied inside a printed value, as a bit set.
type Escaping int

const (
	Hash      Escaping = 1 << iota // #XX (URL and capture aliases)
	Backslash                      // \" \\ \] (+E)
	Percent                        // %XX (the url_enc converter)
)

type Scanner struct {
	s   string
	i   int
	err error
}

func New(line string) Scanner { return Scanner{s: line} }

func (p *Scanner) Fail() {
	if p.err == nil {
		p.err = ErrSyntax
	}
	p.i = len(p.s)
}

// Err returns the first failure, or ErrSyntax if the line has unread bytes.
func (p *Scanner) Err() error {
	if p.err == nil && p.i != len(p.s) {
		return ErrSyntax
	}
	return p.err
}

// Lit consumes literal text of the format.
func (p *Scanner) Lit(l string) {
	if !strings.HasPrefix(p.s[p.i:], l) {
		p.Fail()
		return
	}
	p.i += len(l)
}

// Until returns the text up to, not including, the next c. With c == 0 it
// returns the rest of the line.
func (p *Scanner) Until(c byte) string {
	if c == 0 {
		v := p.s[p.i:]
		p.i = len(p.s)
		return v
	}
	j := strings.IndexByte(p.s[p.i:], c)
	if j < 0 {
		p.Fail()
		return ""
	}
	v := p.s[p.i : p.i+j]
	p.i += j
	return v
}

// UntilLast returns the text up to, not including, the last c before the
// next stop (the end of the line when stop is 0). It cuts a field that may
// hold c when the field after c cannot, as an IPv6 address before ":port".
func (p *Scanner) UntilLast(c, stop byte) string {
	end := len(p.s)
	if stop != 0 {
		j := strings.IndexByte(p.s[p.i:], stop)
		if j < 0 {
			p.Fail()
			return ""
		}
		end = p.i + j
	}
	j := strings.LastIndexByte(p.s[p.i:end], c)
	if j < 0 {
		p.Fail()
		return ""
	}
	v := p.s[p.i : p.i+j]
	p.i += j
	return v
}

// Fixed returns the next n bytes.
func (p *Scanner) Fixed(n int) string {
	if len(p.s)-p.i < n {
		p.Fail()
		return ""
	}
	v := p.s[p.i : p.i+n]
	p.i += n
	return v
}

// Quoted reads a double quoted value and returns its contents, escapes
// left in place. With backslash, \" does not end the value.
func (p *Scanner) Quoted(backslash bool) string {
	if p.i >= len(p.s) || p.s[p.i] != '"' {
		p.Fail()
		return ""
	}
	start := p.i + 1
	for j := start; j < len(p.s); j++ {
		switch {
		case p.s[j] == '"':
			p.i = j + 1
			return p.s[start:j]
		case p.s[j] == '\\' && backslash:
			j++
		}
	}
	p.Fail()
	return ""
}

// Braced reads {a|b|c} and returns a|b|c. Captures escape braces, so the
// first '}' ends the value.
func (p *Scanner) Braced() string {
	if p.i >= len(p.s) || p.s[p.i] != '{' {
		p.Fail()
		return ""
	}
	j := strings.IndexByte(p.s[p.i:], '}')
	if j < 0 {
		p.Fail()
		return ""
	}
	v := p.s[p.i+1 : p.i+j]
	p.i += j + 1
	return v
}

// TrimPlus removes the '+' HAProxy prefixes to estimated or redispatched
// values, and reports whether it was there.
func TrimPlus(raw string) (string, bool) {
	if strings.HasPrefix(raw, "+") {
		return raw[1:], true
	}
	return raw, false
}

// Int decodes a decimal integer, optionally negative, in the int64 range.
func (p *Scanner) Int(raw string) int64 {
	neg := strings.HasPrefix(raw, "-")
	if neg {
		raw = raw[1:]
	}
	n := p.Uint(raw, 10)
	switch {
	case neg && n <= 1<<63:
		return int64(-n)
	case !neg && n < 1<<63:
		return int64(n)
	}
	p.Fail()
	return 0
}

// Uint decodes an unsigned integer in base 10 or 16 (upper case digits,
// as HAProxy prints them), in the uint64 range.
func (p *Scanner) Uint(raw string, base int) uint64 {
	if raw == "" {
		p.Fail()
		return 0
	}
	var n uint64
	for i := 0; i < len(raw); i++ {
		d, ok := digit(raw[i], base)
		if !ok || n > (^uint64(0)-uint64(d))/uint64(base) {
			p.Fail()
			return 0
		}
		n = n*uint64(base) + uint64(d)
	}
	return n
}

func digit(c byte, base int) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case base == 16 && c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// Set is a class of bytes a printed value may hold.
type Set [256]bool

func set(in func(c byte) bool) *Set {
	var s Set
	for i := range s {
		s[i] = in(byte(i))
	}
	return &s
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

// The alphabets of the values HAProxy prints, as logformat's shapes
// describe them.
var (
	Name     = set(func(c byte) bool { return alnum(c) || strings.IndexByte("_.:<>~-", c) >= 0 })
	Word     = set(func(c byte) bool { return c != ' ' && c != '"' })
	Path     = set(func(c byte) bool { return c != ' ' && c != '"' && c != '?' })
	URLEnc   = set(func(c byte) bool { return alnum(c) || strings.IndexByte("._~%-", c) >= 0 })
	Base64   = set(func(c byte) bool { return alnum(c) || strings.IndexByte("+/=_-", c) >= 0 })
	HexDigit = set(func(c byte) bool { return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' })
	NoSpace  = set(func(c byte) bool { return c != ' ' })
	Captures = set(func(c byte) bool { return c != '{' && c != '}' })
	ipChars  = set(func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
	})
)

// Check fails unless raw is not empty and holds only bytes of s.
func (p *Scanner) Check(raw string, s *Set) {
	if raw == "" {
		p.Fail()
		return
	}
	p.CheckAll(raw, s)
}

// CheckAll fails unless raw holds only bytes of s.
func (p *Scanner) CheckAll(raw string, s *Set) {
	for i := 0; i < len(raw); i++ {
		if !s[raw[i]] {
			p.Fail()
			return
		}
	}
}

// URLPart checks a path (query false) or a query string (query true),
// which may also be <BADREQ> for requests HAProxy could not parse.
func (p *Scanner) URLPart(raw string, query bool) {
	switch {
	case raw == "<BADREQ>":
	case !query:
		p.Check(raw, Path)
	case !strings.HasPrefix(raw, "?"):
		p.Fail()
	default:
		p.CheckAll(raw[1:], Word)
	}
}

func (p *Scanner) Bool(raw string) bool {
	switch raw {
	case "0":
		return false
	case "1":
		return true
	}
	p.Fail()
	return false
}

// IP appends the 4 or 16 bytes of a printed address to dst. "unix"
// (unix sockets) appends nothing.
func (p *Scanner) IP(dst []byte, raw string) []byte {
	if raw == "unix" {
		return dst
	}
	p.Check(raw, ipChars)
	a, err := netip.ParseAddr(raw)
	if err != nil {
		p.Fail()
		return dst
	}
	if a.Is4() {
		b := a.As4()
		return append(dst, b[:]...)
	}
	b := a.As16()
	return append(dst, b[:]...)
}

// HexIP appends an address printed with +X (8 or 32 hex digits).
func (p *Scanner) HexIP(dst []byte, raw string) []byte {
	if len(raw) != 8 && len(raw) != 32 {
		p.Fail()
		return dst
	}
	for i := 0; i < len(raw); i += 2 {
		dst = append(dst, byte(p.Uint(raw[i:i+2], 16)))
	}
	return dst
}

// DateMs decodes 02/Jan/2006:15:04:05.000 to milliseconds since the epoch,
// reading the wall clock as UTC. HAProxy prints %t and %tr in the local
// time of the host without an offset, so for those the result is only
// absolute if the host runs in UTC.
func (p *Scanner) DateMs(raw string) int64 {
	if len(raw) != 24 || raw[20] != '.' {
		p.Fail()
		return 0
	}
	return p.wall(raw)*1000 + int64(p.Uint(raw[21:24], 10))
}

// DateTZ decodes 02/Jan/2006:15:04:05 -0700 to seconds since the epoch.
func (p *Scanner) DateTZ(raw string) int64 {
	if len(raw) != 26 || raw[20] != ' ' || (raw[21] != '+' && raw[21] != '-') {
		p.Fail()
		return 0
	}
	off := int64(p.Uint(raw[22:24], 10))*3600 + int64(p.Uint(raw[24:26], 10))*60
	if raw[21] == '+' {
		off = -off
	}
	return p.wall(raw) + off
}

// wall decodes the 02/Jan/2006:15:04:05 prefix as UTC seconds.
func (p *Scanner) wall(raw string) int64 {
	if raw[2] != '/' || raw[6] != '/' || raw[11] != ':' || raw[14] != ':' || raw[17] != ':' {
		p.Fail()
		return 0
	}
	m := month(raw[3:6])
	if m == 0 {
		p.Fail()
		return 0
	}
	d := int64(p.Uint(raw[0:2], 10))
	y := int64(p.Uint(raw[7:11], 10))
	hh, mm, ss := int64(p.Uint(raw[12:14], 10)), int64(p.Uint(raw[15:17], 10)), int64(p.Uint(raw[18:20], 10))
	if d < 1 || d > monthDays(y, m) || hh > 23 || mm > 59 || ss > 59 {
		p.Fail()
		return 0
	}
	return daysFromCivil(y, m, d)*86400 + hh*3600 + mm*60 + ss
}

func monthDays(y, m int64) int64 {
	switch m {
	case 2:
		if y%4 == 0 && (y%100 != 0 || y%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

func month(s string) int64 {
	const names = "JanFebMarAprMayJunJulAugSepOctNovDec"
	for i := 0; i < len(names); i += 3 {
		if names[i:i+3] == s {
			return int64(i/3 + 1)
		}
	}
	return 0
}

// daysFromCivil is Howard Hinnant's algorithm.
func daysFromCivil(y, m, d int64) int64 {
	if m <= 2 {
		y--
	}
	era := y / 400
	yoe := y - era*400
	mp := (m + 9) % 12
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

// Unescape undoes the escaping of a value. It only allocates when the
// value holds an escape.
func Unescape(raw string, esc Escaping) string {
	if esc == 0 || strings.IndexAny(raw, `#%\`) < 0 {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case (c == '#' && esc&Hash != 0 || c == '%' && esc&Percent != 0) && i+2 < len(raw):
			hi, ok1 := digit(raw[i+1], 16)
			lo, ok2 := digit(raw[i+2], 16)
			if ok1 && ok2 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		case c == '\\' && esc&Backslash != 0 && i+1 < len(raw):
			i++
			c = raw[i]
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Split splits captures on '|' into dst, unescaping each. Escaped pipes
// are part of a value since splitting comes first.
func Split(dst []string, raw string, esc Escaping) []string {
	dst = dst[:0]
	for {
		j := strings.IndexByte(raw, '|')
		if j < 0 {
			return append(dst, Unescape(raw, esc))
		}
		dst = append(dst, Unescape(raw[:j], esc))
		raw = raw[j+1:]
	}
}
