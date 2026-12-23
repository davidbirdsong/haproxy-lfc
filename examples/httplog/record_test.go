package httplog

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/davidbirdsong/haproxy-lfc/gen"
	"github.com/davidbirdsong/haproxy-lfc/logformat"
)

const testdata = "../../logformat/testdata/formats/"

func lines(t testing.TB) []string {
	raw, err := os.ReadFile(testdata + "httplog.lines")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

// reference returns the regex matcher of the format and the schema
// fields, in the matcher's order with plus fields after their value.
func reference(t testing.TB) (*logformat.Matcher, []gen.Field) {
	d, err := logformat.Load(catalogPath("../../"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(testdata + "httplog.txt")
	if err != nil {
		t.Fatal(err)
	}
	dir, format, _, err := logformat.ParseConfigLine(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.Parse(format, dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := logformat.NewMatcher(f)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := gen.LoadLock("record.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	fields, err := gen.Schema(f, lock)
	if err != nil {
		t.Fatal(err)
	}
	return m, fields
}

// diff compares the generated parser's record with the matcher's values
// for the same line.
func diff(m *logformat.Matcher, fields []gen.Field, line string, rec *Record) []string {
	vals, err := m.Match(line)
	if err != nil {
		return []string{"matcher: " + err.Error()}
	}
	var out []string
	msg := rec.ProtoReflect()
	i := 0
	for _, f := range fields {
		fd := msg.Descriptor().Fields().ByName(protoreflect.Name(f.Name))
		got := render(msg.Get(fd), fd)
		var want string
		if f.Plus {
			want = strconv.FormatBool(vals[i-1].Prefix)
		} else {
			want = expected(vals[i])
			i++
		}
		if got != want {
			out = append(out, f.Name+": parser "+strconv.Quote(got)+", matcher "+strconv.Quote(want))
		}
	}
	return out
}

func render(v protoreflect.Value, fd protoreflect.FieldDescriptor) string {
	switch fd.Kind() {
	case protoreflect.BytesKind:
		if len(v.Bytes()) == 0 {
			return ""
		}
		a, _ := netip.AddrFromSlice(v.Bytes())
		return a.String()
	case protoreflect.StringKind:
		return v.String()
	case protoreflect.BoolKind:
		return strconv.FormatBool(v.Bool())
	case protoreflect.Uint64Kind:
		return strconv.FormatUint(v.Uint(), 10)
	}
	return strconv.FormatInt(v.Int(), 10)
}

func expected(v logformat.Value) string {
	switch {
	case v.Null && (v.Type == logformat.TypeString || v.Type == logformat.TypeIP):
		return ""
	case v.Type == logformat.TypeInt:
		return strconv.FormatInt(v.Int, 10)
	case v.Type == logformat.TypeUint:
		return strconv.FormatUint(v.Uint, 10)
	case v.Type == logformat.TypeUnixTime || v.Type == logformat.TypeTimeOffset:
		return strconv.FormatInt(v.Time.Unix(), 10)
	case v.Type == logformat.TypeTimeLocal:
		// The matcher reads the wall clock as UTC, as the parser does.
		return strconv.FormatInt(v.Time.UnixMilli(), 10)
	case v.Type == logformat.TypeIP:
		a := v.IP
		if a.Is4In6() {
			a = a.Unmap()
		}
		return a.String()
	}
	return v.Str
}

func TestAgreesWithMatcher(t *testing.T) {
	m, fields := reference(t)
	var rec Record
	for i, line := range lines(t) {
		if err := ParseRecord(line, &rec); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		for _, d := range diff(m, fields, line, &rec) {
			t.Errorf("line %d: %s", i+1, d)
		}
	}
}

// The generated parser accepts exactly the lines the matcher accepts,
// and decodes them the same way.
func FuzzAgreesWithMatcher(f *testing.F) {
	m, fields := reference(f)
	for _, l := range lines(f) {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, line string) {
		var rec Record
		err := ParseRecord(line, &rec)
		_, merr := m.Match(line)
		switch {
		case err != nil && merr != nil:
			return
		case err != nil:
			t.Fatalf("parser refuses a line the matcher accepts: %v\n%q", err, line)
		case merr != nil:
			t.Fatalf("parser accepts a line the matcher refuses: %v\n%q", merr, line)
		}
		for _, d := range diff(m, fields, line, &rec) {
			t.Errorf("%s\n%q", d, line)
		}
	})
}

func TestRoundTrip(t *testing.T) {
	batch := &RecordBatch{}
	for _, line := range lines(t) {
		rec := &Record{}
		if err := ParseRecord(line, rec); err != nil {
			t.Fatal(err)
		}
		batch.Records = append(batch.Records, rec)
	}
	wire, err := proto.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	var back RecordBatch
	if err := proto.Unmarshal(wire, &back); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(batch, &back) {
		t.Fatal("round trip changed the batch")
	}
	text := len(strings.Join(lines(t), "\n")) + 1
	t.Logf("%d lines: %d bytes of text, %d bytes of protobuf", len(batch.Records), text, len(wire))
}

func TestNoAllocs(t *testing.T) {
	line := lines(t)[0]
	var rec Record
	ParseRecord(line, &rec)
	if n := testing.AllocsPerRun(100, func() { ParseRecord(line, &rec) }); n != 0 {
		t.Errorf("%v allocations per line, want 0", n)
	}
}

func BenchmarkParse(b *testing.B) {
	line := lines(b)[0]
	var rec Record
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		if err := ParseRecord(line, &rec); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseMarshal(b *testing.B) {
	line := lines(b)[0]
	var rec Record
	var buf []byte
	opts := proto.MarshalOptions{}
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		if err := ParseRecord(line, &rec); err != nil {
			b.Fatal(err)
		}
		var err error
		if buf, err = opts.MarshalAppend(buf[:0], &rec); err != nil {
			b.Fatal(err)
		}
	}
}

// catalogPath is the catalog the tests use: HAPROXY_CATALOG, or the 3.4.10
// catalog checked in. Set it with HAPROXY_BIN to test another release.
func catalogPath(root string) string {
	if p := os.Getenv("HAPROXY_CATALOG"); p != "" {
		return p
	}
	return root + "catalogs/v3.4.10.json"
}
