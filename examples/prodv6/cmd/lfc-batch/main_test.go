package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/davidbirdsong/haproxy-lfc/examples/prodv6"
)

func sampleLines(t *testing.T) []string {
	raw, err := os.ReadFile("../../../../logformat/testdata/formats/prod-v6.lines")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

// input repeats the sample lines n times and adds a line that does not
// parse, a line longer than the read buffer, and a last line without a
// newline. It returns the input and the lines that parse.
func input(t *testing.T, n int) (string, []string) {
	sample := sampleLines(t)
	var in strings.Builder
	var good []string
	for i := 0; i < n; i++ {
		for _, l := range sample {
			in.WriteString(l + "\n")
			good = append(good, l)
		}
	}
	in.WriteString("not a log line\n")
	in.WriteString(strings.Repeat("x", 100<<10) + "\n")
	in.WriteString(sample[0])
	return in.String(), append(good, sample[0])
}

// decode reads the batch files of dir in order, checking their size.
func decode(t *testing.T, dir string, maxBytes int) []*prodv6.Record {
	files, _ := filepath.Glob(filepath.Join(dir, "*.bin"))
	var recs []*prodv6.Record
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if len(b) > maxBytes {
			t.Errorf("%s: %d bytes, more than %d", f, len(b), maxBytes)
		}
		var batch prodv6.RecordBatch
		if err := proto.Unmarshal(b, &batch); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, batch.Records...)
	}
	return recs
}

// same requires the records to equal parsing the lines directly.
func same(t *testing.T, recs []*prodv6.Record, lines []string) {
	if len(recs) != len(lines) {
		t.Fatalf("%d records for %d lines", len(recs), len(lines))
	}
	for i, l := range lines {
		var rec prodv6.Record
		if err := prodv6.ParseRecord(l, &rec); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(recs[i], &rec) {
			t.Fatalf("record %d differs from line %q", i, l)
		}
	}
}

func TestBatch(t *testing.T) {
	in, good := input(t, 500)
	dir := t.TempDir()
	var rejects bytes.Buffer
	st, err := run(strings.NewReader(in), &rejects, dir, 4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", st)
	if st.rejected != 2 || !strings.HasPrefix(rejects.String(), "not a log line\nxxx") {
		t.Errorf("rejected %d lines: %.40q", st.rejected, rejects.String())
	}
	if st.files < 2 {
		t.Errorf("%d files", st.files)
	}
	same(t, decode(t, dir, 4096), good)
}

// TestShip runs the ship script as s6-log would, with a kcat stand in.
func TestShip(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "lfc-batch")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	in, good := input(t, 50)

	ship := func(t *testing.T, input, kcatStatus string) (archive string, capture, tmp string, err error) {
		capture, tmp = t.TempDir(), t.TempDir()
		kcat := filepath.Join(t.TempDir(), "kcat")
		script := "#!/bin/sh\n" +
			`echo "$@" > "` + capture + `/argv"` + "\n" +
			`for a in "$@"; do case "$a" in *.bin) cp "$a" "` + capture + `/";; esac; done` + "\n" +
			"exit " + kcatStatus + "\n"
		if err := os.WriteFile(kcat, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("./ship")
		cmd.Env = append(os.Environ(), "LFC_BATCH="+bin, "KCAT="+kcat, "TMPDIR="+tmp,
			"KAFKA_BROKERS=k:9092", "KAFKA_TOPIC=haproxy.v6")
		cmd.Stdin = strings.NewReader(input)
		var out bytes.Buffer
		cmd.Stdout = &out
		err = cmd.Run()
		return out.String(), capture, tmp, err
	}
	cleaned := func(t *testing.T, tmp string) {
		if left, _ := os.ReadDir(tmp); len(left) != 0 {
			t.Errorf("left behind in TMPDIR: %v", left)
		}
	}

	t.Run("delivered", func(t *testing.T) {
		archive, capture, tmp, err := ship(t, in, "0")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(archive, "not a log line\nxxx") || strings.Count(archive, "\n") != 2 {
			t.Errorf("archive: %.40q", archive)
		}
		argv, _ := os.ReadFile(filepath.Join(capture, "argv"))
		if !strings.HasPrefix(string(argv), "-P -b k:9092 -t haproxy.v6 -z zstd -H format=prodv6 ") {
			t.Errorf("kcat arguments: %s", argv)
		}
		same(t, decode(t, capture, 900_000), good)
		cleaned(t, tmp)
	})
	t.Run("kcat fails", func(t *testing.T) {
		_, _, tmp, err := ship(t, in, "1")
		if err == nil {
			t.Error("ship succeeded, so s6-log would not retry")
		}
		cleaned(t, tmp)
	})
	t.Run("nothing parses", func(t *testing.T) {
		archive, capture, tmp, err := ship(t, "junk\n", "1")
		if err != nil || archive != "junk\n" {
			t.Errorf("%v, archive %q", err, archive)
		}
		if _, err := os.Stat(filepath.Join(capture, "argv")); err == nil {
			t.Error("kcat ran")
		}
		cleaned(t, tmp)
	})
}
