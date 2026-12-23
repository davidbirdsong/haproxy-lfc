package logformat

import (
	"fmt"
	"strings"
)

// Directives maps configuration keywords to their directive.
var Directives = map[string]Directive{
	"log-format":       LogFormat,
	"log-format-sd":    LogFormatSD,
	"error-log-format": ErrorLogFormat,
}

// ParseConfigLine reads a `log-format "..."` configuration line. ok is
// false when the line holds no log format directive.
func ParseConfigLine(line string) (dir Directive, format string, ok bool, err error) {
	kw, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	dir, ok = Directives[kw]
	if !ok {
		return 0, "", false, nil
	}
	format, err = UnquoteArg(strings.TrimSpace(rest))
	return dir, format, true, err
}

// UnquoteArg reads a configuration argument the way HAProxy does for the
// common cases: double quotes with backslash escapes, single quotes taken
// literally, or a bare rest of line. Environment variables in double
// quotes are left as is.
func UnquoteArg(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("empty log-format")
	}
	switch s[0] {
	case '\'':
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unterminated single quote")
		}
		return s[1 : end+1], nil
	case '"':
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			switch c := s[i]; {
			case c == '\\' && i+1 < len(s):
				i++
				b.WriteByte(s[i])
			case c == '"':
				return b.String(), nil
			default:
				b.WriteByte(c)
			}
		}
		return "", fmt.Errorf("unterminated double quote")
	}
	return s, nil
}
