// Package extract builds a catalog.Catalog from HAProxy sources and from the
// keyword dumps of a binary built from those same sources.
package extract

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

// The tables below are static arrays in src/log.c, so they cannot be read
// from a binary. Each row is a single line in every release since 3.0, which
// keeps line-oriented matching reliable. Every parser fails loudly when the
// shape it expects is missing, so a layout change upstream is noticed rather
// than producing a silently short catalog.

var (
	aliasTableStart = regexp.MustCompile(`logformat_aliases\[\]\s*=\s*\{`)
	aliasRow        = regexp.MustCompile(`^\s*\{\s*"([^"]+)",\s*(LOG_FMT_\w+),\s*(PR_MODE_\w+),\s*([^,]+?),\s*(\w+)\s*\},?\s*(?:/\*\s*(.*?)\s*\*/)?\s*$`)
	aliasTerminator = regexp.MustCompile(`^\s*\{\s*0\s*,`)

	optTableStart = regexp.MustCompile(`node_args_list\[\]\s*=\s*\{`)
	optRow        = regexp.MustCompile(`^\s*\{\s*"([^"]+)",\s*(LOG_OPT_\w+)\s*\},?`)
	optTerminator = regexp.MustCompile(`^\s*\{\s*0\s*,`)

	optDefine = regexp.MustCompile(`^#define\s+(LOG_OPT_\w+)\s+(0x[0-9a-fA-F]+)`)

	castTableStart = regexp.MustCompile(`sample_casts\[SMP_TYPES\]\[SMP_TYPES\]\s*=\s*\{`)
	castHeader     = regexp.MustCompile(`^\s*/\*\s*to:\s*(.*?)\s*\*/\s*$`)
	castRow        = regexp.MustCompile(`^\s*/\*\s*(?:from:)?\s*(\w+)\s*\*/\s*\{(.*)\},?\s*$`)
	castTerminator = regexp.MustCompile(`^\};`)

	// The error message for a bad "%(name:type)" lists what is accepted.
	typecastMsg = regexp.MustCompile(`Supported types are: ([a-z, ]+)"`)
)

// tableLines returns the lines of the array starting at start, up to (not
// including) its terminator row.
func tableLines(src string, start, term *regexp.Regexp, what string) ([]string, error) {
	loc := start.FindStringIndex(src)
	if loc == nil {
		return nil, fmt.Errorf("%s: table not found", what)
	}
	var out []string
	for _, l := range strings.Split(src[loc[1]:], "\n") {
		if term.MatchString(l) {
			return out, nil
		}
		out = append(out, l)
	}
	return nil, fmt.Errorf("%s: table terminator not found", what)
}

// ParseAliases extracts logformat_aliases[] from src/log.c.
func ParseAliases(logC string) ([]catalog.Alias, error) {
	lines, err := tableLines(logC, aliasTableStart, aliasTerminator, "logformat_aliases")
	if err != nil {
		return nil, err
	}
	var out []catalog.Alias
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "//") {
			continue
		}
		m := aliasRow.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("logformat_aliases: unrecognized row %q", t)
		}
		a := catalog.Alias{
			Name:    m[1],
			Kind:    m[2],
			Mode:    strings.ToLower(strings.TrimPrefix(m[3], "PR_MODE_")),
			Global:  m[2] == "LOG_FMT_GLOBAL",
			Comment: m[6],
		}
		for _, lw := range strings.Split(m[4], "|") {
			if lw = strings.TrimSpace(lw); lw != "" && lw != "0" {
				a.LogWait = append(a.LogWait, lw)
			}
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("logformat_aliases: no rows")
	}
	return out, nil
}

// ParseNodeOptions extracts node_args_list[] from src/log.c and resolves the
// masks from the LOG_OPT_* defines in include/haproxy/log-t.h.
func ParseNodeOptions(logC, logTH string) ([]catalog.NodeOption, error) {
	masks := map[string]uint32{}
	for _, l := range strings.Split(logTH, "\n") {
		if m := optDefine.FindStringSubmatch(l); m != nil {
			v, err := strconv.ParseUint(m[2], 0, 32)
			if err != nil {
				return nil, fmt.Errorf("log-t.h: %s: %w", m[1], err)
			}
			masks[m[1]] = uint32(v)
		}
	}

	lines, err := tableLines(logC, optTableStart, optTerminator, "node_args_list")
	if err != nil {
		return nil, err
	}
	var out []catalog.NodeOption
	for _, l := range lines {
		m := optRow.FindStringSubmatch(l)
		if m == nil {
			continue // comments such as "// global"
		}
		mask, ok := masks[m[2]]
		if !ok {
			return nil, fmt.Errorf("node_args_list: %s is not defined in log-t.h", m[2])
		}
		out = append(out, catalog.NodeOption{Name: m[1], Macro: m[2], Mask: mask})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("node_args_list: no rows")
	}
	return out, nil
}

// ParseTypecasts extracts the types accepted by "%(name:type)" from the
// parser's own error message in src/log.c.
func ParseTypecasts(logC string) ([]string, error) {
	m := typecastMsg.FindStringSubmatch(logC)
	if m == nil {
		return nil, fmt.Errorf("typecasts: error message not found")
	}
	var out []string
	for _, t := range strings.Split(m[1], ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out, nil
}

// ParseCasts extracts the sample_casts[][] matrix from src/sample.c. The
// column names come from the "to:" comment above the rows, the row names
// from the comment opening each row.
func ParseCasts(sampleC string) (map[string]map[string]string, error) {
	lines, err := tableLines(sampleC, castTableStart, castTerminator, "sample_casts")
	if err != nil {
		return nil, err
	}
	var cols []string
	out := map[string]map[string]string{}
	for _, l := range lines {
		if m := castHeader.FindStringSubmatch(l); m != nil {
			for _, c := range strings.Fields(m[1]) {
				cols = append(cols, strings.ToLower(c))
			}
			continue
		}
		m := castRow.FindStringSubmatch(l)
		if m == nil {
			if strings.TrimSpace(l) != "" {
				return nil, fmt.Errorf("sample_casts: unrecognized row %q", strings.TrimSpace(l))
			}
			continue
		}
		if cols == nil {
			return nil, fmt.Errorf("sample_casts: row before column header")
		}
		cells := strings.Split(m[2], ",")
		if len(cells) != len(cols) {
			return nil, fmt.Errorf("sample_casts: row %s has %d cells, header has %d", m[1], len(cells), len(cols))
		}
		row := map[string]string{}
		for i, c := range cells {
			if c = strings.TrimSpace(c); c != "NULL" {
				row[cols[i]] = c
			}
		}
		out[strings.ToLower(m[1])] = row
	}
	if len(out) != len(cols) {
		return nil, fmt.Errorf("sample_casts: %d rows for %d columns", len(out), len(cols))
	}
	return out, nil
}
