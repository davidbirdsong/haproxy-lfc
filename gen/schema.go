// Package gen generates, from a log format, a protobuf schema for its
// records and a Go parser that fills the protoc generated message.
package gen

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/logformat"
)

// Field is one field of the generated message.
type Field struct {
	Name     string // proto field name
	Number   int
	Type     string // proto type: sint64, uint64, int64, bool, bytes, string, repeated string
	Optional bool   // proto3 optional, for scalars that may be absent
	Comment  string

	// Value fields come from a node of the format. A plus field records
	// the '+' prefix of the value field before it.
	Node  *logformat.Node
	Shape logformat.Shape
	Plus  bool
}

// GoName is the Go field name protoc-gen-go gives the field.
func (f *Field) GoName() string { return goCamelCase(f.Name) }

// Schema lists the fields of a format, numbered from lock. Fields new to
// the lock are numbered after every number it holds, and fields of the
// lock missing from the format become reserved, so numbers are never
// reused.
func Schema(f *logformat.Format, lock *Lock) ([]Field, error) {
	var rejected []logformat.Issue
	for _, i := range logformat.Lint(f) {
		if i.Severity == logformat.SevError || i.Code == logformat.CodeEncodedFormat {
			rejected = append(rejected, i)
		}
	}
	if rejected != nil {
		return nil, &logformat.RejectedError{Issues: rejected}
	}

	var fields []Field
	seen := map[string]string{}
	for i := range f.Nodes {
		n := &f.Nodes[i]
		if n.Kind != logformat.Alias && n.Kind != logformat.Expr {
			continue
		}
		name, err := fieldName(n)
		if err != nil {
			return nil, err
		}
		if prev, dup := seen[name]; dup {
			return nil, fmt.Errorf("%s and %s are both named %q; name one with %%(name)", prev, n, name)
		}
		seen[name] = n.String()
		s, err := logformat.ShapeOf(*n)
		if err != nil {
			return nil, err
		}
		typ := protoType(s)
		fields = append(fields, Field{
			Name:     name,
			Type:     typ,
			Optional: s.Absent != logformat.AbsentNever && isScalar(typ),
			Comment:  comment(n, s),
			Node:     n,
			Shape:    s,
		})
		if s.Plus {
			fields = append(fields, Field{
				Name:    name + "_plus",
				Type:    "bool",
				Comment: "the '+' prefix of " + name + " (option logasap estimate, or a redispatch for retries)",
				Plus:    true,
			})
		}
	}
	if err := lock.assign(fields); err != nil {
		return nil, err
	}
	return fields, nil
}

func isScalar(typ string) bool {
	switch typ {
	case "sint64", "uint64", "int64", "bool":
		return true
	}
	return false
}

func protoType(s logformat.Shape) string {
	switch s.Type {
	case logformat.TypeInt:
		return "sint64" // timers print -1
	case logformat.TypeUint:
		return "uint64"
	case logformat.TypeUnixTime, logformat.TypeTimeLocal, logformat.TypeTimeOffset:
		return "int64"
	case logformat.TypeBool:
		return "bool"
	case logformat.TypeIP:
		return "bytes"
	case logformat.TypeStrings:
		return "repeated string"
	}
	return "string"
}

func comment(n *logformat.Node, s logformat.Shape) string {
	var src, what string
	if n.Kind == logformat.Alias {
		src, what = "%"+n.Alias.Name, n.Alias.Comment
	} else {
		src, what = "%["+n.Expr.String()+"]", "sample expression"
	}
	switch s.Type {
	case logformat.TypeIP:
		what += "; 4 or 16 bytes, empty on unix sockets"
	case logformat.TypeUnixTime, logformat.TypeTimeOffset:
		what += "; seconds since the epoch"
	case logformat.TypeTimeLocal:
		what += "; milliseconds since the epoch, reading HAProxy's local wall clock as UTC"
	}
	if s.Absent != logformat.AbsentNever && !s.Plus && protoType(s) == "string" {
		what += "; empty when absent"
	}
	return src + ": " + what
}

// fieldName is the proto name of a node: %(name) when set, the alias's
// name from the table, or for var() the variable name without its scope.
func fieldName(n *logformat.Node) (string, error) {
	var name string
	switch {
	case n.Name != "":
		name = snake(n.Name)
	case n.Kind == logformat.Alias:
		name = aliasNames[n.Alias.Name]
		if name == "" {
			return "", fmt.Errorf("%s has no field name; name it with %%(name)", n)
		}
	case n.Expr.Fetch.Name == "var" && len(n.Expr.Args) > 0:
		v := n.Expr.Args[0]
		for _, scope := range []string{"proc.", "sess.", "txn.", "req.", "res.", "check."} {
			v = strings.TrimPrefix(v, scope)
		}
		name = snake(v)
	default:
		return "", fmt.Errorf("%s has no field name; name it with %%(name)", n)
	}
	if !validName(name) {
		return "", fmt.Errorf("%s: %q is not a valid field name; name it with %%(name)", n, name)
	}
	return name, nil
}

// snake turns tenantID, tenant.id or tenant-id into tenant_id.
func snake(s string) string {
	var b strings.Builder
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.' || c == '-' || c == '_':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
				b.WriteByte('_')
			}
		case upper(c):
			if i > 0 && (lower(s[i-1]) || upper(s[i-1]) && i+1 < len(s) && lower(s[i+1])) {
				b.WriteByte('_')
			}
			b.WriteByte(c + 'a' - 'A')
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSuffix(b.String(), "_")
}

func validName(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
		if c == '_' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			return false // protoc-gen-go would keep the underscore
		}
	}
	return true
}

// goCamelCase follows protoc-gen-go's GoCamelCase for the names
// validName accepts: tenant_id becomes TenantId.
func goCamelCase(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_' && i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z':
		case c >= '0' && c <= '9':
			b = append(b, c)
		default:
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			b = append(b, c)
			for ; i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'; i++ {
				b = append(b, s[i+1])
			}
		}
	}
	return string(b)
}

// Lock records the field numbers of a message across format changes. It
// is meant to be committed next to the format.
type Lock struct {
	Fields   map[string]LockedField `json:"fields"`
	Reserved map[string]LockedField `json:"reserved,omitempty"`
}

type LockedField struct {
	Number int    `json:"number"`
	Type   string `json:"type"`
}

func LoadLock(path string) (*Lock, error) {
	l := &Lock{}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

func (l *Lock) Save(path string) error {
	raw, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func (l *Lock) assign(fields []Field) error {
	if l.Fields == nil {
		l.Fields = map[string]LockedField{}
	}
	if l.Reserved == nil {
		l.Reserved = map[string]LockedField{}
	}
	max := 0
	for _, m := range []map[string]LockedField{l.Fields, l.Reserved} {
		for _, lf := range m {
			if lf.Number > max {
				max = lf.Number
			}
		}
	}
	used := map[string]bool{}
	for i := range fields {
		f := &fields[i]
		used[f.Name] = true
		lf, ok := l.Fields[f.Name]
		if !ok {
			// A field that comes back keeps its number if its type
			// did not change.
			if r, ok := l.Reserved[f.Name]; ok && r.Type == f.Type {
				lf = r
				delete(l.Reserved, f.Name)
			} else {
				max++
				lf = LockedField{Number: max, Type: f.Type}
			}
			l.Fields[f.Name] = lf
		}
		if lf.Type != f.Type {
			return fmt.Errorf("field %s changed type from %s to %s, which breaks readers; name it differently with %%(name)",
				f.Name, lf.Type, f.Type)
		}
		f.Number = lf.Number
	}
	for name, lf := range l.Fields {
		if !used[name] {
			l.Reserved[name] = lf
			delete(l.Fields, name)
		}
	}
	return nil
}

// reserved lists the reserved fields by number.
func (l *Lock) reserved() []string {
	names := make([]string, 0, len(l.Reserved))
	for n := range l.Reserved {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return l.Reserved[names[i]].Number < l.Reserved[names[j]].Number })
	return names
}
