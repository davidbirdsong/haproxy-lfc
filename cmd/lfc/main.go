// Command lfc is the HAProxy log-format compiler. It extracts the
// log-format dialect of an HAProxy build into a catalog, lints the formats
// of a configuration against a catalog, and generates a protobuf schema
// and a Go parser for a format.
//
//	lfc extract -repo ~/src/haproxy -ref v3.4.0 -bin ./haproxy -o catalogs/v3.4.0.json
//	lfc extract -src . -bin ./haproxy -o logformat-catalog.json    # post-build step on a custom build
//
//	lfc lint -catalog catalogs/v3.4.10.json haproxy.cfg...
//	lfc lint -catalog catalogs/v3.4.10.json -f '%ci|%ST'
//
//	lfc gen -catalog catalogs/v3.4.10.json -config format.txt \
//	    -lock record.lock.json -go-package example.com/logs/record -out record
//	protoc --go_out=. --go_opt=paths=source_relative record/record.proto
//
// Run "lfc <command> -h" for the flags of a command.
package main

import (
	"fmt"
	"os"
)

var commands = []struct {
	name, help string
	run        func(args []string)
}{
	{"extract", "write the log-format catalog of an HAProxy build", extractCmd},
	{"lint", "check the log formats of a configuration", lintCmd},
	{"gen", "generate a protobuf schema and a Go parser for a format", genCmd},
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: lfc <command> [flags]\n\ncommands:")
	for _, c := range commands {
		fmt.Fprintf(os.Stderr, "  %-8s %s\n", c.name, c.help)
	}
	fmt.Fprintln(os.Stderr, "\nRun \"lfc <command> -h\" for the flags of a command.")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	for _, c := range commands {
		if c.name == os.Args[1] {
			c.run(os.Args[2:])
			return
		}
	}
	usage()
}
