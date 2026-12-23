package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/logformat"
)

// TODO: check log-profile formats too. Since HAProxy 3.1 a log-profile
// step ("on <step> format ..." and "sd ...") replaces the format for the
// log targets using that profile, so a configuration whose log-format
// lines pass can still emit injectable lines. See
// doc/configuration.txt, "log-profile", and cfg_parse_log_profile in
// src/log.c.
var directives = logformat.Directives

// lintCmd checks the log formats of HAProxy configuration files, or a
// format given with -f, and exits with status 1 when a format cannot be
// parsed back reliably.
func lintCmd(args []string) {
	fs := flag.NewFlagSet("lfc lint", flag.ExitOnError)
	catalog := fs.String("catalog", "", "catalog JSON of the HAProxy build (required)")
	format := fs.String("f", "", "check this log-format string instead of configuration files")
	quiet := fs.Bool("q", false, "report errors only")
	fs.Parse(args)
	if *catalog == "" || (*format == "") == (fs.NArg() == 0) {
		fmt.Fprintln(os.Stderr, "usage: lfc lint -catalog FILE (-f FORMAT | haproxy.cfg...)")
		os.Exit(2)
	}
	d, err := logformat.Load(*catalog)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	l := linter{d: d, quiet: *quiet}
	if *format != "" {
		l.check("-f", logformat.LogFormat, *format)
	}
	for _, path := range fs.Args() {
		if err := l.file(path); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	if l.checked == 0 {
		fmt.Fprintln(os.Stderr, "no log-format found")
		os.Exit(2)
	}
	if l.rejected > 0 {
		fmt.Fprintf(os.Stderr, "\n%d of %d format(s) REJECTED: their lines cannot be split back into fields reliably.\n", l.rejected, l.checked)
		fmt.Fprintf(os.Stderr, "Each error names its code; see %s\n", logformat.DocBase)
		os.Exit(1)
	}
}

type linter struct {
	d                 *logformat.Dialect
	quiet             bool
	checked, rejected int
}

func (l *linter) file(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		kw, rest, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		dir, ok := directives[kw]
		if !ok {
			continue
		}
		where := fmt.Sprintf("%s:%d", path, n)
		format, err := logformat.UnquoteArg(strings.TrimSpace(rest))
		if err != nil {
			fmt.Printf("%s: %v\n", where, err)
			l.checked++
			l.rejected++
			continue
		}
		l.check(where, dir, format)
	}
	return sc.Err()
}

func (l *linter) check(where string, dir logformat.Directive, format string) {
	l.checked++
	f, err := l.d.Parse(format, dir)
	if err != nil {
		fmt.Printf("%s: HAProxy would refuse this format: %v\n", where, err)
		l.rejected++
		return
	}
	errors := 0
	for _, i := range logformat.Lint(f) {
		if i.Severity == logformat.SevError {
			errors++
		} else if l.quiet {
			continue
		}
		fmt.Printf("%s: %s\n", where, i)
	}
	if errors > 0 {
		l.rejected++
	}
}
