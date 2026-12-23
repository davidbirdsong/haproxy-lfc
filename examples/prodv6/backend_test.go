package prodv6

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests run HAProxy with its log backend ("mode log") spreading log
// lines over UDP to decoders, here UDP sockets read by the test, and parse
// every datagram with the generated parser.
//
//	HAPROXY_BIN=/path/to/haproxy go test ./examples/prodv6 -run Backend -v

// decoder is a UDP log receiver.
type decoder struct {
	conn *net.UDPConn
	mu   sync.Mutex
	got  []string
}

func newDecoder(t *testing.T) *decoder {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadBuffer(8 << 20)
	d := &decoder{conn: c}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			// HAProxy's raw format ends each datagram with a newline;
			// framing is the receiver's business, not the parser's.
			line := strings.TrimSuffix(string(buf[:n]), "\n")
			d.mu.Lock()
			d.got = append(d.got, line)
			d.mu.Unlock()
		}
	}()
	t.Cleanup(func() { c.Close() })
	return d
}

func (d *decoder) addr() string { return d.conn.LocalAddr().String() }

func (d *decoder) lines() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.got...)
}

// deadAddr is a UDP address nobody listens on.
func deadAddr(t *testing.T) string {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	a := c.LocalAddr().String()
	c.Close()
	return a
}

type lbConfig struct {
	balance  string   // balance line of the log backend
	servers  []string // UDP addresses
	logLen   int      // "len" of the log directive, 0 for the default (1024)
	uriLen   int      // tune.http.logurilen, 0 for the default (1024)
	nbthread int
}

// startHAProxy runs HAProxy with the prod-v6 format and returns the
// address of its HTTP frontend.
func startHAProxy(t *testing.T, c lbConfig) string {
	bin := os.Getenv("HAPROXY_BIN")
	if bin == "" {
		t.Skip("HAPROXY_BIN not set")
	}
	raw, err := os.ReadFile(testdata + "prod-v6.txt")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fe := l.Addr().String()
	l.Close()

	length := ""
	if c.logLen > 0 {
		length = fmt.Sprintf("len %d ", c.logLen)
	}
	var servers strings.Builder
	for i, s := range c.servers {
		fmt.Fprintf(&servers, "    server d%d udp@%s\n", i+1, s)
	}
	tune := ""
	if c.uriLen > 0 {
		tune = fmt.Sprintf("tune.http.logurilen %d", c.uriLen)
	}
	cfg := fmt.Sprintf(`global
    nbthread %d
    %s
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 2s
frontend f
    bind %s
    log backend@decoders %sformat raw local0
    http-request set-var(txn.tenantTier) str(gold)
    http-request set-var(txn.log_rate) int(1)
    http-request set-var(txn.tenantID) req.hdr(x-tenant)
    http-request set-var(txn.request_type) str(api)
    http-request set-var(txn.req_id) req.hdr(x-request-id)
    http-request set-var(txn.target_host) req.hdr(host)
    %s
    http-request return status 200
backend decoders
    mode log
    %s
%s`, max(c.nbthread, 1), tune, fe, length, strings.TrimSpace(string(raw)), c.balance, servers.String())
	path := filepath.Join(t.TempDir(), "haproxy.cfg")
	if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-db", "-f", path)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		// A TCP probe would log a line, so wait for the port with a
		// listen attempt instead.
		if l, err := net.Listen("tcp", fe); err != nil {
			break
		} else {
			l.Close()
		}
		if time.Now().After(deadline) {
			t.Fatal("haproxy did not start")
		}
	}
	return fe
}

// send makes n requests from the given number of concurrent clients.
func send(t *testing.T, fe string, n, clients int, header func(i int) http.Header, path func(i int) string) {
	var wg sync.WaitGroup
	next := make(chan int)
	for c := 0; c < clients; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := &http.Client{Timeout: 2 * time.Second}
			for i := range next {
				p := "/api/v1/items"
				if path != nil {
					p = path(i)
				}
				req, _ := http.NewRequest("GET", "http://"+fe+p, nil)
				if header != nil {
					req.Header = header(i)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Error(err)
					continue
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
}

// wait returns the lines of the decoders once want of them arrived, or
// whatever arrived after the time out.
func wait(ds []*decoder, want int) [][]string {
	deadline := time.Now().Add(3 * time.Second)
	for {
		var out [][]string
		total := 0
		for _, d := range ds {
			l := d.lines()
			out = append(out, l)
			total += len(l)
		}
		if total >= want || time.Now().After(deadline) {
			if total >= want {
				time.Sleep(100 * time.Millisecond) // catch extras
				out = out[:0]
				for _, d := range ds {
					out = append(out, d.lines())
				}
			}
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// parseAll parses every line and returns the log counters seen and the
// number of lines for requests, as opposed to connections closed without
// one (400 <BADREQ>), which HAProxy logs unless "option dontlognull".
func parseAll(t *testing.T, lines [][]string) (lc []uint64, requests int) {
	var rec Record
	for _, ls := range lines {
		for _, l := range ls {
			if err := ParseRecord(l, &rec); err != nil {
				t.Fatalf("%v: %q", err, l)
			}
			lc = append(lc, rec.LogCounter)
			if rec.HttpPath != "<BADREQ>" {
				requests++
			}
		}
	}
	return lc, requests
}

// loss estimates the lines lost from the log counters received: the range
// of values seen minus the lines received. %lc is read before it is
// incremented, so two threads may print the same value, but the value
// after it is then never printed, and this estimate stays exact. dups
// counts the values printed more than once.
func loss(lc []uint64) (lost, dups int) {
	if len(lc) == 0 {
		return 0, 0
	}
	sort.Slice(lc, func(i, j int) bool { return lc[i] < lc[j] })
	for i := 1; i < len(lc); i++ {
		if lc[i] == lc[i-1] {
			dups++
		}
	}
	return int(lc[len(lc)-1]-lc[0]+1) - len(lc), dups
}

func TestBackendRoundRobin(t *testing.T) {
	d1, d2 := newDecoder(t), newDecoder(t)
	fe := startHAProxy(t, lbConfig{balance: "balance roundrobin", servers: []string{d1.addr(), d2.addr()}, nbthread: 4})
	const n = 4000
	send(t, fe, n, 32, nil, nil)
	got := wait([]*decoder{d1, d2}, n)
	lc, requests := parseAll(t, got)
	lost, dups := loss(lc)
	total := len(got[0]) + len(got[1])
	t.Logf("decoder 1: %d lines, decoder 2: %d lines (%d requests, %d connection lines); "+
		"log counter: %d values printed twice, %d lines lost", len(got[0]), len(got[1]), requests, total-requests, dups, lost)
	if requests != n {
		t.Errorf("received %d request lines for %d requests", requests, n)
	}
	if lost != 0 {
		t.Errorf("the log counter estimates %d lost lines, none were", lost)
	}
	if len(got[0]) < total*45/100 || len(got[1]) < total*45/100 {
		t.Errorf("uneven split: %d / %d", len(got[0]), len(got[1]))
	}
}

// With one decoder down, the lines sent to it are lost, and the log
// counter shows how many.
func TestBackendDecoderDown(t *testing.T) {
	d1 := newDecoder(t)
	fe := startHAProxy(t, lbConfig{balance: "balance roundrobin", servers: []string{d1.addr(), deadAddr(t)}, nbthread: 1})
	const n = 1000
	send(t, fe, n, 1, nil, nil)
	got := wait([]*decoder{d1}, n)
	lc, _ := parseAll(t, got)
	estimate, _ := loss(lc)
	lost := n - len(got[0])
	t.Logf("received %d of %d lines; the log counter estimates %d lost", len(got[0]), n, estimate)
	if estimate < lost-2 || estimate > lost {
		// Lines lost before the first or after the last line received
		// are outside the range seen, so allow one at each end.
		t.Errorf("lost %d lines, but the log counter estimates %d", lost, estimate)
	}
	if len(got[0]) == n {
		t.Error("no line was lost: the dead decoder received nothing, so HAProxy must have stopped sending to it")
	}
}

// log-hash on the tenant field keeps every tenant on one decoder.
func TestBackendLogHash(t *testing.T) {
	d1, d2 := newDecoder(t), newDecoder(t)
	fe := startHAProxy(t, lbConfig{balance: "balance log-hash 'field(16,|)'", servers: []string{d1.addr(), d2.addr()}, nbthread: 4})
	const n = 2000
	send(t, fe, n, 16, func(i int) http.Header {
		return http.Header{"X-Tenant": {fmt.Sprintf("t-%d", i%20)}}
	}, nil)
	got := wait([]*decoder{d1, d2}, n)
	where := map[string]map[int]int{}
	var rec Record
	for d, ls := range got {
		for _, l := range ls {
			if err := ParseRecord(l, &rec); err != nil {
				t.Fatalf("%v: %q", err, l)
			}
			if rec.HttpPath == "<BADREQ>" {
				continue // connection lines have no tenant
			}
			if where[rec.TenantId] == nil {
				where[rec.TenantId] = map[int]int{}
			}
			where[rec.TenantId][d]++
		}
	}
	t.Logf("decoder 1: %d lines, decoder 2: %d lines, %d tenants", len(got[0]), len(got[1]), len(where))
	for tenant, ds := range where {
		if len(ds) != 1 {
			t.Errorf("tenant %s went to %d decoders: %v", tenant, len(ds), ds)
		}
	}
	if len(got[0]) == 0 || len(got[1]) == 0 {
		t.Error("all tenants hashed to one decoder")
	}
}

// Two limits truncate: the log directive's len cuts the line, which the
// end marker makes the parser refuse, and tune.http.logurilen cuts the URI
// inside its field, which no format can reveal.
func TestBackendTruncation(t *testing.T) {
	long := "/api/v1/" + strings.Repeat("x", 1500)
	for _, tc := range []struct {
		logLen, uriLen int
		parses         bool
		pathLen        int
	}{
		{0, 0, false, 0},              // line cut at 1024 bytes: refused
		{4096, 0, true, 1019},         // URI cut at 1024 bytes ("GET " + 1019 + NUL): parses, path silently short
		{4096, 4096, true, len(long)}, // both raised: complete
	} {
		t.Run(fmt.Sprintf("len=%d,logurilen=%d", tc.logLen, tc.uriLen), func(t *testing.T) {
			d := newDecoder(t)
			fe := startHAProxy(t, lbConfig{balance: "balance roundrobin", servers: []string{d.addr()}, logLen: tc.logLen, uriLen: tc.uriLen})
			send(t, fe, 1, 1, nil, func(int) string { return long })
			got := wait([]*decoder{d}, 1)
			if len(got[0]) != 1 {
				t.Fatalf("got %d lines", len(got[0]))
			}
			var rec Record
			err := ParseRecord(got[0][0], &rec)
			t.Logf("line of %d bytes: parse error %v", len(got[0][0]), err)
			if (err == nil) != tc.parses {
				t.Errorf("parses = %v, want %v", err == nil, tc.parses)
			}
			if err == nil && len(rec.HttpPath) != tc.pathLen {
				t.Errorf("path of %d bytes, want %d", len(rec.HttpPath), tc.pathLen)
			}
		})
	}
}

// A health check takes a dead decoder out. Checks on log backend servers
// are TCP connects, so a UDP decoder answers them on a TCP port. This test
// gives it with "check port": before 3.4.8 a plain "check" on a udp@ server
// could crash HAProxy at startup (fixed upstream in 1d84ea775, GH #3528).
func TestBackendHealthCheck(t *testing.T) {
	d1 := newDecoder(t)
	health, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { health.Close() })
	go func() {
		for {
			c, err := health.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	port := func(l net.Listener) string { return fmt.Sprint(l.Addr().(*net.TCPAddr).Port) }
	fe := startHAProxy(t, lbConfig{balance: "balance roundrobin", nbthread: 1, servers: []string{
		d1.addr() + " check inter 200ms port " + port(health),
		deadAddr(t) + " check inter 200ms port " + port(closed),
	}})
	time.Sleep(time.Second) // a check or two
	const n = 200
	send(t, fe, n, 1, nil, nil)
	got := wait([]*decoder{d1}, n)
	t.Logf("the live decoder received %d of %d lines", len(got[0]), n)
	if len(got[0]) != n {
		t.Errorf("lost %d lines to the dead decoder", n-len(got[0]))
	}
}
