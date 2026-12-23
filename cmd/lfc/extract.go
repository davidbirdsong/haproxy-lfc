package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"

	"github.com/davidbirdsong/haproxy-lfc/internal/extract"
)

// Features that add sample fetches or converters. A catalog built without
// them is missing keywords, which is worth a warning.
var keywordFeatures = []string{"OPENSSL", "QUIC"}

// extractCmd writes the log-format catalog of one HAProxy release as JSON.
func extractCmd(args []string) {
	var in extract.Inputs
	var outPath string
	fs := flag.NewFlagSet("lfc extract", flag.ExitOnError)
	fs.StringVar(&in.Repo, "repo", ".", "HAProxy git repository, used with -ref")
	fs.StringVar(&in.Ref, "ref", "", "release tag or commit to read sources from")
	fs.StringVar(&in.Src, "src", "", "source tree to read sources from, instead of -ref")
	fs.StringVar(&in.Binary, "bin", "", "haproxy binary built from those sources (required)")
	fs.StringVar(&outPath, "o", "", "output file (default stdout)")
	fs.BoolVar(&in.Strict, "strict", false, "fail when the binary version does not match the -src tree")
	fs.Parse(args)
	if (in.Ref == "") == (in.Src == "") || in.Binary == "" {
		fmt.Fprintln(os.Stderr, "lfc extract: -bin and exactly one of -ref or -src are required")
		fs.Usage()
		os.Exit(2)
	}
	in.Warn = func(msg string) { fmt.Fprintln(os.Stderr, "lfc extract: warning:", msg) }

	c, err := extract.Run(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lfc extract:", err)
		os.Exit(1)
	}
	for _, f := range keywordFeatures {
		if !slices.Contains(c.Build.Features, f) {
			fmt.Fprintf(os.Stderr, "lfc extract: warning: binary built without %s, its keywords are missing\n", f)
		}
	}

	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "lfc extract:", err)
		os.Exit(1)
	}
	b = append(b, '\n')
	if outPath == "" {
		os.Stdout.Write(b)
		return
	}
	if err := os.WriteFile(outPath, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "lfc extract:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%s: %d aliases, %d node options, %d fetches, %d converters\n",
		outPath, len(c.Aliases), len(c.NodeOptions), len(c.Fetches), len(c.Converters))
}
