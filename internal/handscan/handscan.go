// Package handscan is a hand-written parser for the prod-v4 format
// (logformat/testdata/formats/prod-v4.txt). It is the target for generated
// parsers: what the generator should emit, and the speed it should reach.
// Its tests check it against the regex matcher.
package handscan

import (
	"errors"
	"net/netip"
	"strings"
)

// Record holds one prod-v4 line. Variables are nil when absent or empty.
type Record struct {
	Ts, Ms                         int64
	Ci                             netip.Addr
	ST, B, U                       int64
	Tsc                            string
	TR, Tw, Tc, Tr, Ta             int64
	Ac, Fc, Bc, Sc, Rc             int64
	Sq, Bq                         int64
	TenantTier, LogRate, TenantID  *string
	RequestType, ReqID, TargetHost *string
	Backend, Server, Method, Path  string
}

var ErrSyntax = errors.New("line does not match prod-v4")

type scanner struct {
	s   string
	i   int
	err error
}

func (p *scanner) fail() { p.err = ErrSyntax; p.i = len(p.s) }

func (p *scanner) lit(l string) {
	if !strings.HasPrefix(p.s[p.i:], l) {
		p.fail()
		return
	}
	p.i += len(l)
}

// until returns the text up to c and skips c.
func (p *scanner) until(c byte) string {
	j := strings.IndexByte(p.s[p.i:], c)
	if j < 0 {
		p.fail()
		return ""
	}
	v := p.s[p.i : p.i+j]
	p.i += j + 1
	return v
}

// int reads a decimal integer followed by c.
func (p *scanner) int(c byte) int64 {
	i, neg := p.i, false
	if i < len(p.s) && p.s[i] == '-' {
		neg, i = true, i+1
	}
	start := i
	var n int64
	for i < len(p.s) && p.s[i] >= '0' && p.s[i] <= '9' {
		n = n*10 + int64(p.s[i]-'0')
		i++
	}
	if i == start || i >= len(p.s) || p.s[i] != c {
		p.fail()
		return 0
	}
	p.i = i + 1
	if neg {
		return -n
	}
	return n
}

// quoted reads a +Q,+E value followed by c: '"', '\' and ']' are
// backslash escaped.
func (p *scanner) quoted(c byte) *string {
	if p.i >= len(p.s) || p.s[p.i] != '"' {
		p.fail()
		return nil
	}
	p.i++
	start, esc := p.i, false
	for {
		j := strings.IndexAny(p.s[p.i:], `"\`)
		if j < 0 {
			p.fail()
			return nil
		}
		p.i += j
		if p.s[p.i] == '"' {
			break
		}
		esc = true
		p.i += 2
	}
	v := p.s[start:p.i]
	p.i++
	if p.i >= len(p.s) || p.s[p.i] != c {
		p.fail()
		return nil
	}
	p.i++
	if v == "" {
		return nil
	}
	if esc {
		var b strings.Builder
		for k := 0; k < len(v); k++ {
			if v[k] == '\\' && k+1 < len(v) {
				k++
			}
			b.WriteByte(v[k])
		}
		v = b.String()
	}
	return &v
}

func Parse(line string, r *Record) error {
	p := scanner{s: line}
	var err error
	p.lit("v4|")
	r.Ts = p.int('.')
	r.Ms = p.int('|')
	if r.Ci, err = netip.ParseAddr(p.until('|')); err != nil {
		return ErrSyntax
	}
	r.ST = p.int('|')
	r.B = p.int('|')
	r.U = p.int('|')
	r.Tsc = p.until('|')
	r.TR, r.Tw, r.Tc, r.Tr, r.Ta = p.int('/'), p.int('/'), p.int('/'), p.int('/'), p.int('|')
	r.Ac, r.Fc, r.Bc, r.Sc, r.Rc = p.int('/'), p.int('/'), p.int('/'), p.int('/'), p.int('|')
	r.Sq, r.Bq = p.int('/'), p.int('|')
	r.TenantTier = p.quoted('|')
	r.LogRate = p.quoted('|')
	r.TenantID = p.quoted('|')
	r.RequestType = p.quoted('|')
	r.ReqID = p.quoted('|')
	r.TargetHost = p.quoted('|')
	r.Backend = p.until('|')
	r.Server = p.until('|')
	r.Method = p.until(' ')
	if p.err != nil {
		return p.err
	}
	r.Path = line[p.i:]
	return nil
}
