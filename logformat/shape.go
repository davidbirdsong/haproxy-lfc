package logformat

import "fmt"

// Lex is the grammar of a printed value, before quoting and prefixes.
type Lex int

const (
	LexInt             Lex = iota // -?[0-9]+
	LexUint                       // [0-9]+
	LexHex                        // [0-9A-F]+, from +X
	LexBool                       // 0 or 1
	LexIP                         // IPv4, IPv6, or "unix" for unix sockets
	LexHexIP                      // 8 or 32 hex digits, from +X
	LexDate                       // 26/Apr/2024:09:39:58.774 (local time, no offset)
	LexDateTZ                     // 26/Apr/2024:09:39:58 +0200
	LexMillis                     // 3 digits
	LexTermState                  // 2 characters, see sess_term_cond and sess_fin_state
	LexTermStateCookie            // 4 characters, the above plus cookie states
	LexName                       // identifiers and keywords: proxy, server, host, cipher...
	LexWord                       // a run without spaces or '"' (URL parts, cookies)
	LexPath                       // a LexWord without '?'
	LexQuery                      // '?' followed by a LexWord
	LexBase64                     // base64 or base64url text
	LexURLEnc                     // [A-Za-z0-9._~-] and %XX, from the url_enc converter
	LexText                       // anything, spaces included
	LexCaptures                   // {a|b|c}
	LexCaptureList                // a b c, one word or "-" per capture
)

// Type is the decoded type of a field, for the schema.
type Type string

const (
	TypeInt        Type = "int"
	TypeUint       Type = "uint"
	TypeBool       Type = "bool"
	TypeIP         Type = "ip"
	TypeTimeLocal  Type = "time_local"  // wall clock of the HAProxy host, offset unknown
	TypeTimeOffset Type = "time_offset" // wall clock with a UTC offset
	TypeUnixTime   Type = "unix_seconds"
	TypeString     Type = "string"
	TypeStrings    Type = "strings"
)

// Absent tells what a field prints when it has no value.
type Absent int

const (
	AbsentNever   Absent = iota // always has a value
	AbsentDash                  // prints "-"
	AbsentQuotes                // prints ""
	AbsentNothing               // prints nothing
)

// Escaping applied inside a value.
type Escaping int

const (
	EscNone      Escaping = 0
	EscHash      Escaping = 1 << iota // #XX for '"', '#', non-printables (and {|} in captures)
	EscBackslash                      // \" \\ \] from +E
	EscPercent                        // %XX from the url_enc converter
)

// Shape describes how a node prints in a text (non-encoded) log line.
type Shape struct {
	Lex    Lex
	Type   Type
	Quoted bool // wrapped in double quotes (+Q)

	// QuotedItems is set for capture lists with +Q, where each item is
	// quoted rather than the whole field.
	QuotedItems bool
	Plus        bool // may be prefixed by '+' (option logasap, redispatch)
	Absent      Absent
	Escaping    Escaping

	// Vanish is set when the node may print nothing at all, which also
	// merges the separators around it. Only aliases do this: an empty
	// sample expression still counts as written data.
	Vanish bool
}

// Text renderers in log.c, by what they do with options.
func textShape(lex Lex, typ Type, o Options) Shape {
	// lf_text_len(): +Q quotes, +E escapes, an empty value prints ""
	// with +Q, "-" with +M, nothing otherwise.
	s := Shape{Lex: lex, Type: typ, Quoted: o&OptQuote != 0}
	switch {
	case o&OptQuote != 0:
		s.Absent = AbsentQuotes
	case o&OptMandatory != 0:
		s.Absent = AbsentDash
	default:
		s.Absent = AbsentNothing
	}
	if o&OptEsc != 0 {
		s.Escaping = EscBackslash
	}
	return s
}

func encodedShape(lex Lex, o Options) Shape {
	// LOG_VARTEXT_START() + lf_encode_*(): +Q quotes, '#' escaping with
	// +E adding backslashes, no "-" for an empty value.
	s := Shape{Lex: lex, Type: TypeString, Quoted: o&OptQuote != 0, Escaping: EscHash}
	if o&OptEsc != 0 {
		s.Escaping |= EscBackslash
	}
	return s
}

func intShape(lex Lex, typ Type) Shape { return Shape{Lex: lex, Type: typ} }

// ErrEncoded is returned for nodes of a JSON or CBOR encoded format, whose
// lines are decoded as a whole rather than field by field.
var ErrEncoded = fmt.Errorf("encoded node has no text shape")

// ShapeOf returns how n prints in a text log line. It fails for nodes that
// are not values (text, separators) and for encoded nodes.
func ShapeOf(n Node) (Shape, error) {
	if n.Options&OptEncode != 0 {
		return Shape{}, ErrEncoded
	}
	switch n.Kind {
	case Alias:
		return aliasShape(n.Alias.Kind, n.Options)
	case Expr:
		return exprShape(n.Expr, n.Options), nil
	}
	return Shape{}, fmt.Errorf("node %s has no value", n)
}

// exprShape follows the LOG_FMT_EXPR branch of sess_build_logline(): in
// text mode the sample is converted to a string and printed with
// lf_text_len().
func exprShape(e *SampleExpr, o Options) Shape {
	var s Shape
	if n := len(e.Converters); n > 0 && e.Type == "str" {
		// Some converters tell more about the text than its type.
		switch e.Converters[n-1].Conv.Name {
		case "hex":
			return textShape(LexHex, TypeString, o)
		case "base64", "ub64enc":
			return textShape(LexBase64, TypeString, o)
		case "url_enc":
			// Every byte outside the RFC 3986 unreserved set is
			// percent encoded (sample_conf_url_enc_init, http_conv.c).
			s = textShape(LexURLEnc, TypeString, o)
			s.Escaping |= EscPercent
			return s
		}
	}
	switch e.Type {
	case "sint":
		s = textShape(LexInt, TypeInt, o)
	case "bool":
		s = textShape(LexBool, TypeBool, o)
	case "addr", "ipv4", "ipv6":
		s = textShape(LexIP, TypeIP, o)
	default: // str, meth, bin, any
		s = textShape(LexText, TypeString, o)
	}
	return s
}

// aliasShape follows the alias switch of sess_build_logline(), by
// LOG_FMT_* kind.
func aliasShape(kind string, o Options) (Shape, error) {
	hexa := o&OptHexa != 0
	var s Shape
	switch kind {
	case "LOG_FMT_CLIENTIP", "LOG_FMT_FRONTENDIP", "LOG_FMT_BACKENDIP", "LOG_FMT_SERVERIP":
		// lf_ip(), or lf_text_len(NULL) without an address.
		s = textShape(LexIP, TypeIP, o)
		if hexa {
			s.Lex, s.Quoted = LexHexIP, false // lf_rawtext() ignores +Q
		}
	case "LOG_FMT_CLIENTPORT", "LOG_FMT_FRONTENDPORT", "LOG_FMT_BACKENDPORT", "LOG_FMT_SERVERPORT":
		// lf_port() is an integer (or the listener id on unix
		// sockets), but a missing address goes through lf_text_len().
		s = textShape(LexInt, TypeInt, o)
		s.Quoted = false
		if hexa {
			s.Lex, s.Type = LexHex, TypeUint
		}
	case "LOG_FMT_DATE", "LOG_FMT_tr":
		s = Shape{Lex: LexDate, Type: TypeTimeLocal}
	case "LOG_FMT_DATEGMT", "LOG_FMT_trg", "LOG_FMT_DATELOCAL", "LOG_FMT_trl":
		s = Shape{Lex: LexDateTZ, Type: TypeTimeOffset}
	case "LOG_FMT_TS":
		s = intShape(LexInt, TypeUnixTime)
		if hexa {
			s.Lex = LexHex
		}
	case "LOG_FMT_MS":
		s = intShape(LexMillis, TypeUint)
		if hexa {
			s.Lex = LexHex
		}
	case "LOG_FMT_FRONTEND", "LOG_FMT_BACKEND", "LOG_FMT_SERVER", "LOG_FMT_HOSTNAME",
		"LOG_FMT_ORIGIN", "LOG_FMT_SSL_CIPHER", "LOG_FMT_SSL_VERSION":
		s = textShape(LexName, TypeString, o)
	case "LOG_FMT_FRONTEND_XPRT":
		// Frontend name plus '~' for SSL, inside LOG_VARTEXT so +Q
		// quotes it, but written with lf_rawtext(): never "-".
		s = Shape{Lex: LexName, Type: TypeString, Quoted: o&OptQuote != 0}
	case "LOG_FMT_CCLIENT", "LOG_FMT_CSERVER":
		s = textShape(LexWord, TypeString, o)
	case "LOG_FMT_UNIQUEID":
		s = textShape(LexText, TypeString, o)
	case "LOG_FMT_Th", "LOG_FMT_Ti", "LOG_FMT_TR", "LOG_FMT_TQ", "LOG_FMT_TW", "LOG_FMT_TC",
		"LOG_FMT_Tr", "LOG_FMT_TD", "LOG_FMT_STATUS", "LOG_FMT_BYTES_UP", "LOG_FMT_ACTCONN",
		"LOG_FMT_FECONN", "LOG_FMT_BECONN", "LOG_FMT_SRVQUEUE", "LOG_FMT_BCKQUEUE":
		s = intShape(LexInt, TypeInt)
	case "LOG_FMT_Ta", "LOG_FMT_TT", "LOG_FMT_TU", "LOG_FMT_BYTES", "LOG_FMT_RETRIES":
		s = intShape(LexInt, TypeInt)
		s.Plus = true
	case "LOG_FMT_SRVCONN":
		s = intShape(LexUint, TypeUint)
	case "LOG_FMT_COUNTER", "LOG_FMT_PID":
		s = intShape(LexInt, TypeInt)
		if hexa {
			s.Lex, s.Type = LexHex, TypeUint
		}
	case "LOG_FMT_LOGCNT":
		s = intShape(LexUint, TypeUint)
		if hexa {
			s.Lex = LexHex
		}
	case "LOG_FMT_TERMSTATE":
		s = Shape{Lex: LexTermState, Type: TypeString}
	case "LOG_FMT_TERMSTATE_CK":
		s = Shape{Lex: LexTermStateCookie, Type: TypeString}
	case "LOG_FMT_HDRREQUEST", "LOG_FMT_HDRRESPONS":
		s = encodedShape(LexCaptures, o)
		s.Type, s.Vanish = TypeStrings, true // nothing without captures
	case "LOG_FMT_HDRREQUESTLIST", "LOG_FMT_HDRRESPONSLIST":
		s = encodedShape(LexCaptureList, o)
		s.Type, s.Vanish = TypeStrings, true
		s.Quoted, s.QuotedItems = false, s.Quoted
	case "LOG_FMT_REQ":
		s = encodedShape(LexText, o)
	case "LOG_FMT_HTTP_METHOD", "LOG_FMT_HTTP_URI", "LOG_FMT_HTTP_VERSION":
		s = encodedShape(LexWord, o)
	case "LOG_FMT_HTTP_PATH", "LOG_FMT_HTTP_PATH_ONLY":
		s = encodedShape(LexPath, o)
	case "LOG_FMT_HTTP_QUERY":
		// Empty without a query string, and lf_encode_chunk() has no
		// "-" fallback.
		s = encodedShape(LexQuery, o)
		if s.Quoted {
			s.Absent = AbsentQuotes
		} else {
			s.Absent, s.Vanish = AbsentNothing, true
		}
	default:
		return Shape{}, fmt.Errorf("no shape for alias kind %s", kind)
	}
	if s.Absent == AbsentNothing && !s.Vanish {
		// Aliases that print nothing merge the separators around them.
		s.Vanish = true
	}
	return s, nil
}
