package logformat

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// liveFormats are matched against real HAProxy output. Together they use
// every alias at least once.
var liveFormats = []string{
	builtinFormats["tcp"],
	builtinFormats["http"],
	builtinFormats["https"],
	builtinFormats["clf-tcp"],
	// %bi and %bp are missing: HAProxy refuses them in a log-profile,
	// so they cannot be twinned.
	"%ci:%cp %fi:%fp %si:%sp [%t] [%T] [%Tl] [%tr] [%trg] [%trl] %Ts.%ms %pid %rt %lc %H %OG %ft %f %b %s",
	"%{+X}ci %{+X}cp %{+X}Ts %{+X}ms %{+X}rt %{+X}lc %{+X}pid %{+X}si",
	"%HM %HU %HP %HPO %HQ %HV %ST %{+Q}r %ID %CC %CS %tsc %ts %rc %sc %ac %fc %bc %sq %bq",
	"%Th %Ti %TR %Tq %Tw %Tc %Tr %Td %Ta %Tt %Tu %B %U %sslc %sslv",
	"%hr %hs %{+Q}hr %{+E}hr %HQ %{+Q}HQ %{-M}CC %ST",
	"%[bytes_in] %[always_true] %[src] %[src,hex] %[capture.req.hdr(0),base64] %{-M,+Q,+E}[str()] %{+Q,+E}[var(txn.none)] %{+Q,+E}[capture.req.hdr(1)] %[str(a b)]",
	"%{+Q,+E}o %ci %b %s %CC %HU %hr %ST %[str(x)] %[capture.req.hdr(1)]",
	"%{+Q}hrl %ST",
	"%ST %{+Q}hsl",
	// url_enc keeps hostile values in one field without quotes, numbers
	// (log_rate is an integer) included.
	"%ci|%[var(txn.target_host),url_enc]|%[var(txn.req_id),url_enc]|%[var(txn.log_rate),url_enc]|%[var(txn.none),url_enc]|%ST",
}

// liveRequests are sent raw, so every byte is controlled.
var liveRequests = []string{
	"GET /p?a=1&b=%22 HTTP/1.1\r\nHost: x\r\nConnection: close\r\nUser-Agent: agent \"q\" {x|y}\r\nX-Foo: a\"b\\c]d\r\nCookie: SID=abc\r\n\r\n",
	"GET /plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
	"POST /a/b%20c?x HTTP/1.0\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc",
	"BLAH\r\n\r\n",
	// Values that break pipe-delimited formats, through variables.
	"GET /h HTTP/1.1\r\nHost: evil|host\"x\r\nX-Request-Id: a\\b]c|d\r\nConnection: close\r\n\r\n",
}

// The live corpus must exercise every alias, except those HAProxy refuses
// in a log-profile.
func TestLiveCoversAliases(t *testing.T) {
	d := dialect(t)
	used := map[string]bool{"bi": true, "bp": true}
	for _, format := range liveFormats {
		f, err := d.Parse(format, LogFormat)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range f.Nodes {
			if n.Kind == Alias {
				used[n.Alias.Name] = true
			}
		}
	}
	for _, a := range d.Catalog.Aliases {
		if !a.Global && !used[a.Name] {
			t.Errorf("%%%s is not in the live corpus", a.Name)
		}
	}
}

// TestLive starts HAProxy, logs each request twice, once with the format
// under test and once with the same fields JSON encoded through a log
// profile, and requires the text fields to decode to the JSON values.
//
//	HAPROXY_BIN=/path/to/haproxy go test ./logformat -run Live
func TestLive(t *testing.T) {
	bin := os.Getenv("HAPROXY_BIN")
	if bin == "" {
		t.Skip("HAPROXY_BIN not set")
	}
	d := dialect(t)
	formats := append(liveFormats, readFormat(t, "prod-v4"))
	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			f, err := d.Parse(format, LogFormat)
			if err != nil {
				t.Fatal(err)
			}
			m, err := NewMatcher(f)
			if err != nil {
				t.Fatal(err)
			}
			lines := runLive(t, bin, format, twinFormat(format, f))
			if len(lines) != 2*len(liveRequests) {
				t.Fatalf("got %d lines, want %d:\n%s", len(lines), 2*len(liveRequests), strings.Join(lines, "\n"))
			}
			for i := 0; i < len(lines); i += 2 {
				checkLine(t, m, lines[i], lines[i+1])
			}
		})
	}
}

// twinFormat rebuilds format with every value node JSON encoded and named
// f0, f1... in field order.
func twinFormat(format string, f *Format) string {
	var b strings.Builder
	b.WriteString("%{+json}o")
	i := 0
	for _, n := range f.Nodes {
		if n.Kind != Alias && n.Kind != Expr {
			continue
		}
		src := format[n.Pos+1 : n.End] // without the '%'
		if strings.HasPrefix(src, "(") {
			src = src[strings.IndexByte(src, ')')+1:]
		}
		fmt.Fprintf(&b, " %%(f%d)%s", i, src)
		i++
	}
	return b.String()
}

func cfgString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func runLive(t *testing.T, bin, format, twin string) []string {
	fe, be := freePort(t), freePort(t)
	// One thread: the text line and its twin are rendered one after the
	// other, and live counters (%ac, %bc...) must not move in between.
	cfg := fmt.Sprintf(`global
    nbthread 1
    log stdout format raw local0
log-profile twin
    on any format %s
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 2s
frontend f
    bind 127.0.0.1:%d
    log stdout format raw local0
    log stdout format raw profile twin local0
    capture request header User-Agent len 40
    capture request header X-Foo len 40
    capture response header Server len 20
    capture cookie SID len 20
    unique-id-format %%{+X}o%%ci-%%rt
    http-request set-var(txn.tenantTier) str(gold)
    http-request set-var(txn.log_rate) int(1)
    http-request set-var(txn.target_host) req.hdr(host)
    http-request set-var(txn.req_id) req.hdr(x-request-id)
    log-format %s
    default_backend b
backend b
    server s 127.0.0.1:%d
frontend srv
    bind 127.0.0.1:%d
    http-request return status 200 content-type text/plain string ok hdr Server test
`, cfgString(twin), fe, cfgString(format), be, be)
	path := filepath.Join(t.TempDir(), "haproxy.cfg")
	if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmd := exec.Command(bin, "-db", "-f", path)
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	// Probe the backend frontend, which does not log.
	for deadline := time.Now().Add(3 * time.Second); ; {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", be))
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("haproxy did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", fe)
	for _, req := range liveRequests {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(req))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		bufio.NewReader(c).ReadString(0)
		c.Close()
	}
	waitLines(&out, 2*len(liveRequests))
	return strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
}

func waitLines(out *bytes.Buffer, n int) {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if bytes.Count(out.Bytes(), []byte("\n")) >= n {
			return
		}
	}
}

func checkLine(t *testing.T, m *Matcher, text, twin string) {
	t.Helper()
	vals, err := m.Match(text)
	if err != nil {
		t.Errorf("%v\n  line:  %s\n  regex: %s", err, text, m.Pattern())
		return
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(twin), &want); err != nil {
		t.Errorf("twin line %q: %v", twin, err)
		return
	}
	for i, f := range m.Fields {
		j := want[fmt.Sprintf("f%d", i)]
		if s, ok := j.(string); ok && f.Shape.Escaping&EscPercent != 0 {
			// The twin prints the encoded text, the matcher decodes it.
			if j, err = url.PathUnescape(s); err != nil {
				t.Errorf("field %s: %v", f.Name, err)
			}
		}
		if f.Node.Kind == Alias {
			switch f.Node.Alias.Kind {
			case "LOG_FMT_LOGCNT":
				continue // counts emitted lines, the twin is one ahead
			case "LOG_FMT_COUNTER":
				// Without a stream (session errors), each emission
				// takes a new value from a global counter.
				if n, ok := j.(float64); ok && int64(n) == vals[i].Int+1 {
					continue
				}
				if x, ok := j.(string); ok {
					if u, err := strconv.ParseUint(x, 16, 64); err == nil && u == vals[i].Uint+1 {
						continue
					}
				}
			}
		}
		if msg := compare(vals[i], j); msg != "" {
			t.Errorf("field %s: %s\n  line: %s\n  json: %s", f.Name, msg, text, twin)
		}
	}
}

// compare checks a decoded text value against HAProxy's JSON rendering of
// the same field and returns a description of the difference, if any.
func compare(v Value, j any) string {
	mismatch := func() string { return fmt.Sprintf("text decoded to %+v, json has %#v", v, j) }
	if j == nil || j == "" {
		if v.Null || v.Str == "" && v.Type == TypeString || isEmptyList(v) {
			return ""
		}
		return mismatch()
	}
	if v.Null {
		return mismatch()
	}
	switch v.Type {
	case TypeInt:
		if n, ok := j.(float64); ok && int64(n) == v.Int {
			return ""
		}
	case TypeUint:
		switch x := j.(type) {
		case float64:
			if uint64(x) == v.Uint {
				return ""
			}
		case string: // ports in hex stay strings in JSON
			if u, err := strconv.ParseUint(x, 16, 64); err == nil && u == v.Uint {
				return ""
			}
		}
	case TypeUnixTime:
		switch x := j.(type) {
		case float64:
			if int64(x) == v.Time.Unix() {
				return ""
			}
		case string: // hex with +X stays a string in JSON
			if u, err := strconv.ParseUint(x, 16, 64); err == nil && int64(u) == v.Time.Unix() {
				return ""
			}
		}
	case TypeBool:
		if b, ok := j.(bool); ok && b == v.Bool {
			return ""
		}
	case TypeIP:
		s, _ := j.(string)
		if s == "unix" && !v.IP.IsValid() {
			return ""
		}
		if a, err := netip.ParseAddr(s); err == nil && a == v.IP {
			return ""
		}
		if a, err := parseIP(s, LexHexIP); err == nil && a == v.IP {
			return ""
		}
	case TypeTimeLocal:
		if s, ok := j.(string); ok && s == v.Time.Format("02/Jan/2006:15:04:05.000") {
			return ""
		}
	case TypeTimeOffset:
		if s, ok := j.(string); ok && s == v.Time.Format("02/Jan/2006:15:04:05 -0700") {
			return ""
		}
	case TypeStrings:
		switch x := j.(type) {
		case string: // {a|b} stays a string in JSON
			if x == "{"+strings.Join(escapeAll(v.Strs), "|")+"}" {
				return ""
			}
		case []any: // capture lists keep their #XX escaping in JSON
			if len(x) == len(v.Strs) {
				same := true
				for i, e := range escapeAll(v.Strs) {
					s, _ := x[i].(string)
					same = same && s == e
				}
				if same {
					return ""
				}
			}
		}
	default:
		switch x := j.(type) {
		case string:
			if x == v.Str {
				return ""
			}
		case float64: // a variable holding an integer prints as text
			if strconv.FormatFloat(x, 'f', -1, 64) == v.Str {
				return ""
			}
		}
	}
	return mismatch()
}

func isEmptyList(v Value) bool {
	for _, s := range v.Strs {
		if s != "" {
			return false
		}
	}
	return v.Type == TypeStrings
}

// escapeAll re-applies capture escaping, to compare with the JSON form.
func escapeAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		var b strings.Builder
		for j := 0; j < len(s); j++ {
			if c := s[j]; c < 32 || c >= 127 || strings.IndexByte("\"#{|}", c) >= 0 {
				fmt.Fprintf(&b, "#%02X", c)
			} else {
				b.WriteByte(c)
			}
		}
		out[i] = b.String()
	}
	return out
}
