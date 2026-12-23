// Command lfc-batch turns prod-v6 log lines into protobuf batch files.
//
// It parses the lines of stdin with the generated prodv6 parser and
// writes the records into -dir as prodv6.RecordBatch messages of at most
// -max-bytes each, one per file (000000.bin, 000001.bin, ...). Lines that
// do not parse are written to stdout.
//
// The ship script next to it uses lfc-batch as an s6-log processor and
// sends the files to Kafka with kcat, one file per message.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/davidbirdsong/haproxy-lfc/examples/prodv6"
)

type stats struct {
	lines, rejected, files, bytes int
}

func main() {
	dir := flag.String("dir", "", "directory for the batch files (required)")
	maxBytes := flag.Int("max-bytes", 900_000, "largest batch file; keep it under the broker's message.max.bytes")
	flag.Parse()
	if *dir == "" {
		flag.Usage()
		os.Exit(2)
	}

	out := bufio.NewWriter(os.Stdout)
	st, err := run(os.Stdin, out, *dir, *maxBytes)
	if ferr := out.Flush(); err == nil {
		err = ferr
	}
	fmt.Fprintf(os.Stderr, "lfc-batch: %d lines, %d rejected, %d files, %d bytes\n", st.lines, st.rejected, st.files, st.bytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lfc-batch:", err)
		os.Exit(1)
	}
}

func run(in io.Reader, rejects io.Writer, dir string, maxBytes int) (st stats, err error) {
	var (
		batch   []byte // a RecordBatch, built one record at a time
		scratch []byte
		rec     prodv6.Record
		opts    proto.MarshalOptions
	)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		path := filepath.Join(dir, fmt.Sprintf("%06d.bin", st.files))
		if err := os.WriteFile(path, batch, 0o600); err != nil {
			return err
		}
		st.files++
		st.bytes += len(batch)
		batch = batch[:0]
		return nil
	}

	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLine(r)
		if err == io.EOF {
			break
		}
		if err != nil && err != errTooLong {
			return st, err
		}
		st.lines++
		if err == nil {
			err = prodv6.ParseRecord(string(line), &rec)
		}
		if err != nil {
			st.rejected++
			rejects.Write(line)
			rejects.Write([]byte{'\n'})
			continue
		}
		// Strings in rec alias the read buffer, so marshal before the
		// next read. A RecordBatch on the wire is its records, each
		// behind the tag of field 1 and a length.
		if scratch, err = opts.MarshalAppend(scratch[:0], &rec); err != nil {
			return st, err
		}
		if len(batch)+protowire.SizeTag(1)+protowire.SizeBytes(len(scratch)) > maxBytes {
			if err := flush(); err != nil {
				return st, err
			}
		}
		batch = protowire.AppendTag(batch, 1, protowire.BytesType)
		batch = protowire.AppendBytes(batch, scratch)
	}
	return st, flush()
}

var errTooLong = errors.New("line longer than the read buffer")

// readLine returns the next line without its newline. The line is only
// valid until the next call. A line longer than the buffer is returned
// cut to the buffer size, with errTooLong, and the rest of it is skipped.
func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case err == nil:
		return line[:len(line)-1], nil
	case err == bufio.ErrBufferFull:
		line = append([]byte(nil), line...) // the skipping below reuses the buffer
		for err == bufio.ErrBufferFull {
			_, err = r.ReadSlice('\n')
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
		return line, errTooLong
	case err == io.EOF && len(line) > 0:
		return line, nil // last line without a newline
	}
	return nil, err
}
