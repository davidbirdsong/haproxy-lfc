// Package catalog describes the log-format dialect of one HAProxy release:
// which aliases, node options, typecasts, sample fetches and converters a
// log-format string may use, and the types they produce.
//
// A catalog is generated per release by "lfc extract" and checked in
// under catalogs/. It is not specific to any configuration.
package catalog

import (
	"encoding/json"
	"os"
)

// SchemaVersion is bumped whenever the JSON layout changes incompatibly.
const SchemaVersion = 1

type Catalog struct {
	SchemaVersion int `json:"schema_version"`

	HAProxy Source `json:"haproxy"`
	Build   Build  `json:"build"`

	// Typecasts accepted in "%(name:type)". "raw" is the special case
	// that dumps the sample as-is when an encoder is active.
	Typecasts []string `json:"typecasts"`

	NodeOptions []NodeOption `json:"node_options"`
	Aliases     []Alias      `json:"aliases"`

	// FetchContexts names the columns of Fetch.Contexts, in order.
	FetchContexts []string    `json:"fetch_contexts"`
	Fetches       []Fetch     `json:"fetches"`
	Converters    []Converter `json:"converters"`

	// Casts is HAProxy's sample cast matrix: Casts[from][to] names the
	// cast function. A missing entry means the cast is impossible, and
	// CastNone means the types are compatible without conversion. It
	// decides whether a converter accepts its input and what a converter
	// with output type "same" returns.
	Casts map[string]map[string]string `json:"casts"`
}

// CastNone is the cast function for compatible types.
const CastNone = "c_none"

// Values of Source.VersionCheck.
const (
	VersionCheckCommit = "commit" // binary version hash matches Ref's commit
	VersionCheckTree   = "tree"   // binary version matches the tree's VERSION file
	VersionCheckNone   = "none"   // the binary could not be tied to the sources
)

// Source identifies the HAProxy release the catalog was extracted from.
// Ref and Commit are empty when the catalog was extracted from a plain
// source tree rather than a git ref.
type Source struct {
	Ref     string `json:"ref,omitempty"`    // git ref, e.g. "v3.4.0"
	Commit  string `json:"commit,omitempty"` // full commit hash of Ref
	Version string `json:"version"`          // as reported by "haproxy -v"

	// VersionCheck tells how the binary was tied to the sources, one of
	// the VersionCheck* constants.
	VersionCheck string `json:"version_check"`
}

// Build records how the binary used for the keyword dump was built.
// Fetches and converters depend on build options (OpenSSL, QUIC, device
// detection libraries...), so a catalog is only as complete as its build.
type Build struct {
	Target   string   `json:"target"`
	Options  []string `json:"options"`
	Features []string `json:"features"` // enabled features (the "+" entries)
	Disabled []string `json:"disabled"` // disabled features (the "-" entries)
}

// NodeOption is a "%{+X}" style flag.
type NodeOption struct {
	Name  string `json:"name"`  // "Q", "X", "json", ...
	Macro string `json:"macro"` // "LOG_OPT_QUOTE", ...
	Mask  uint32 `json:"mask"`
}

// Alias is a "%name" log-format alias such as "%ci" or "%Tw".
type Alias struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // internal enum, e.g. "LOG_FMT_CLIENTIP"

	// Mode is the minimal proxy mode the alias needs: "tcp" works
	// everywhere, "http" requires an HTTP proxy.
	Mode string `json:"mode"`

	// LogWait lists the LW_* information the alias waits for before
	// the line may be emitted.
	LogWait []string `json:"log_wait,omitempty"`

	// Global is true for "%o", which sets options for the nodes that
	// follow it instead of emitting a value.
	Global bool `json:"global,omitempty"`

	Comment string `json:"comment,omitempty"`
}

// Arg is one argument of a fetch or converter.
type Arg struct {
	Type     string `json:"type"` // "string", "integer", "IPv4 mask", ...
	Optional bool   `json:"optional,omitempty"`
}

// Fetch is a sample fetch usable in "%[...]".
type Fetch struct {
	Name string `json:"name"`
	Args []Arg  `json:"args,omitempty"`
	Out  string `json:"out"` // sample type: "str", "sint", "bool", "addr", ...

	// Contexts has one character per Catalog.FetchContexts entry, 'Y'
	// where the fetch may be used and '.' where it may not, as printed
	// by "haproxy -dKsmp".
	Contexts string `json:"contexts"`

	// InLogs is the "logs" context, extracted for convenience.
	InLogs bool `json:"in_logs"`
}

// Converter is a sample converter usable after a fetch: "%[src,ipmask(24)]".
type Converter struct {
	Name string `json:"name"`
	Args []Arg  `json:"args,omitempty"`
	In   string `json:"in"`
	Out  string `json:"out"`
}

// Load reads a catalog from a JSON file.
func Load(path string) (*Catalog, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
