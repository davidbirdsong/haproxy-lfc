package extract

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

var (
	// "#    / / / ... / _.--- logs" : one header line per context column.
	fetchHeader = regexp.MustCompile(`^#[ /]*_\.-+ (.+)$`)
	// "[ Y . Y ] name(args): out"
	fetchRow = regexp.MustCompile(`^\[ ((?:[Y.] )+)\] ([^\s(:]+)(?:\((.*)\))?: (\S+)$`)
	// "name(args): out => in". The dump prints the OUTPUT type first
	// (smp_dump_conv_kw() in src/sample.c), which is easy to misread.
	convRow = regexp.MustCompile(`^([^\s(:]+)(?:\((.*)\))?: (\S+) => (\S+)$`)

	versionLine = regexp.MustCompile(`^HAProxy version (\S+)`)
)

// ParseArgs parses an argument list as printed by the keyword dumps, e.g.
// "string[,integer,integer]". Everything after the first '[' is optional.
func ParseArgs(s string) []catalog.Arg {
	if s == "" {
		return nil
	}
	req, opt, _ := strings.Cut(s, "[")
	opt = strings.ReplaceAll(opt, "]", "")
	var out []catalog.Arg
	for i, part := range []string{req, opt} {
		for _, t := range strings.Split(part, ",") {
			if t = strings.TrimSpace(t); t != "" {
				out = append(out, catalog.Arg{Type: t, Optional: i == 1})
			}
		}
	}
	return out
}

// ParseFetchDump parses the output of "haproxy -dKsmp". It returns the
// context column names and the fetches.
func ParseFetchDump(dump string) ([]string, []catalog.Fetch, error) {
	var ctxs []string
	var out []catalog.Fetch
	logsCol := -1
	for _, l := range strings.Split(dump, "\n") {
		if m := fetchHeader.FindStringSubmatch(l); m != nil {
			if m[1] == "logs" {
				logsCol = len(ctxs)
			}
			ctxs = append(ctxs, m[1])
			continue
		}
		if !strings.HasPrefix(l, "[") {
			continue
		}
		m := fetchRow.FindStringSubmatch(l)
		if m == nil {
			return nil, nil, fmt.Errorf("fetch dump: unrecognized row %q", l)
		}
		cols := strings.Fields(m[1])
		if len(cols) != len(ctxs) {
			return nil, nil, fmt.Errorf("fetch dump: %s has %d context columns, header has %d", m[2], len(cols), len(ctxs))
		}
		f := catalog.Fetch{Name: m[2], Args: ParseArgs(m[3]), Out: m[4], Contexts: strings.Join(cols, "")}
		if logsCol >= 0 {
			f.InLogs = cols[logsCol] == "Y"
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("fetch dump: no fetches")
	}
	if logsCol < 0 {
		return nil, nil, fmt.Errorf("fetch dump: no \"logs\" context column")
	}
	return ctxs, out, nil
}

// ParseConvDump parses the output of "haproxy -dKcnv".
func ParseConvDump(dump string) ([]catalog.Converter, error) {
	var out []catalog.Converter
	for _, l := range strings.Split(dump, "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		m := convRow.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("converter dump: unrecognized row %q", l)
		}
		out = append(out, catalog.Converter{Name: m[1], Args: ParseArgs(m[2]), Out: m[3], In: m[4]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("converter dump: no converters")
	}
	return out, nil
}

// ParseVersion extracts the version string from "haproxy -v".
func ParseVersion(v string) (string, error) {
	first, _, _ := strings.Cut(v, "\n")
	m := versionLine.FindStringSubmatch(first)
	if m == nil {
		return "", fmt.Errorf("version: unrecognized %q", first)
	}
	return m[1], nil
}

// ParseBuild extracts build target, options and features from "haproxy -vv".
func ParseBuild(vv string) (catalog.Build, error) {
	var b catalog.Build
	found := false
	for _, l := range strings.Split(vv, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			switch strings.TrimSpace(k) {
			case "TARGET":
				b.Target = strings.TrimSpace(v)
			case "OPTIONS":
				b.Options = strings.Fields(v)
			}
		}
		if rest, ok := strings.CutPrefix(l, "Feature list :"); ok {
			found = true
			for _, f := range strings.Fields(rest) {
				switch f[0] {
				case '+':
					b.Features = append(b.Features, f[1:])
				case '-':
					b.Disabled = append(b.Disabled, f[1:])
				}
			}
		}
	}
	if !found {
		return b, fmt.Errorf("build: no \"Feature list\" in -vv output")
	}
	return b, nil
}
