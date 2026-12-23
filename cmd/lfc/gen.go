package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/gen"
	"github.com/davidbirdsong/haproxy-lfc/logformat"
)

// genCmd generates a protobuf schema and a Go parser for a log format. It
// writes <out>/<name>.proto and <out>/<name>_parse.go, and keeps field
// numbers stable in the lock file across format changes.
func genCmd(args []string) {
	fs := flag.NewFlagSet("lfc gen", flag.ExitOnError)
	catalog := fs.String("catalog", "", "catalog JSON of the HAProxy build (required)")
	config := fs.String("config", "", `file holding the log-format line, as in the configuration (required)`)
	lockPath := fs.String("lock", "", "field number lock file, created when missing (required)")
	goPkg := fs.String("go-package", "", "Go import path of the generated package (required)")
	protoPkg := fs.String("proto-package", "", "proto package (default: the Go package name)")
	message := fs.String("message", "Record", "message name")
	out := fs.String("out", ".", "output directory")
	name := fs.String("name", "record", "base name of the output files")
	fs.Parse(args)
	if *catalog == "" || *config == "" || *lockPath == "" || *goPkg == "" {
		fs.Usage()
		os.Exit(2)
	}
	if err := run(*catalog, *config, *lockPath, *goPkg, *protoPkg, *message, *out, *name); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(catalog, config, lockPath, goPkg, protoPkg, message, out, name string) error {
	d, err := logformat.Load(catalog)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	dir, format, ok, err := logformat.ParseConfigLine(strings.TrimSpace(string(raw)))
	if err != nil || !ok {
		return fmt.Errorf("%s: not a log-format line (%v)", config, err)
	}
	f, err := d.Parse(format, dir)
	if err != nil {
		return err
	}
	lock, err := gen.LoadLock(lockPath)
	if err != nil {
		return err
	}
	fields, err := gen.Schema(f, lock)
	if err != nil {
		return err
	}
	if protoPkg == "" {
		protoPkg = goPkg[strings.LastIndexByte(goPkg, '/')+1:]
	}
	o := gen.Options{Format: format, HAProxy: d.Catalog.HAProxy.Version, Package: protoPkg, GoPackage: goPkg, Message: message}
	parser, err := gen.Go(f, fields, o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, name+".proto"), gen.Proto(fields, lock, o), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, name+"_parse.go"), parser, 0o644); err != nil {
		return err
	}
	return lock.Save(lockPath)
}
