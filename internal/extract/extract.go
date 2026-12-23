package extract

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/davidbirdsong/haproxy-lfc/catalog"
)

// Inputs locates the sources and the binary for one release. Sources come
// either from a git repository at a ref (Repo and Ref) or from a plain source
// tree (Src), such as a build directory with local patches.
type Inputs struct {
	Repo   string // HAProxy git repository, used with Ref
	Ref    string // tag or commit, e.g. "v3.4.0"
	Src    string // HAProxy source tree, used instead of Repo and Ref
	Binary string // haproxy binary built from those sources

	// Strict makes a binary that cannot be verified against Src an error
	// instead of a warning. Ref mode is always strict.
	Strict bool

	// Warn receives non-fatal problems, such as a version that cannot be
	// verified against Src. It may be nil.
	Warn func(msg string)
}

func (in Inputs) warn(format string, args ...any) {
	if in.Warn != nil {
		in.Warn(fmt.Sprintf(format, args...))
	}
}

func (in Inputs) readSource(path string) (string, error) {
	if in.Src != "" {
		b, err := os.ReadFile(filepath.Join(in.Src, path))
		return string(b), err
	}
	return run("git", "-C", in.Repo, "show", in.Ref+":"+path)
}

// MinRelease is the oldest supported HAProxy release. 3.0 introduced named
// fields, typecasts and the json/cbor encoders, and reworked the emitter.
var MinRelease = [2]int{3, 0}

// Run builds the catalog for in.
func Run(in Inputs) (*catalog.Catalog, error) {
	if (in.Src == "") == (in.Ref == "") {
		return nil, fmt.Errorf("exactly one of a ref or a source tree is required")
	}

	v, err := run(in.Binary, "-v")
	if err != nil {
		return nil, err
	}
	version, err := ParseVersion(v)
	if err != nil {
		return nil, err
	}
	// A missing VERSION file is not an error here: the binary version
	// may still tell the release.
	versionFile, _ := in.readSource("VERSION")
	treeVersion := parseTreeVersion(versionFile)
	if err := checkFloor(version, treeVersion); err != nil {
		return nil, err
	}

	logC, err := in.readSource("src/log.c")
	if err != nil {
		return nil, err
	}
	logTH, err := in.readSource("include/haproxy/log-t.h")
	if err != nil {
		return nil, err
	}
	sampleC, err := in.readSource("src/sample.c")
	if err != nil {
		return nil, err
	}

	src := catalog.Source{Ref: in.Ref, Version: version}
	if in.Src != "" {
		src.VersionCheck = catalog.VersionCheckTree
		if err := checkTreeVersion(version, treeVersion); err != nil {
			if in.Strict {
				return nil, err
			}
			in.warn("%v", err)
			src.VersionCheck = catalog.VersionCheckNone
		}
	} else {
		commit, err := run("git", "-C", in.Repo, "rev-parse", in.Ref+"^{commit}")
		if err != nil {
			return nil, err
		}
		src.Commit = strings.TrimSpace(commit)
		if err := checkVersion(version, src.Commit); err != nil {
			return nil, err
		}
		src.VersionCheck = catalog.VersionCheckCommit
	}

	c := &catalog.Catalog{SchemaVersion: catalog.SchemaVersion, HAProxy: src}

	if c.Aliases, err = ParseAliases(logC); err != nil {
		return nil, err
	}
	if c.NodeOptions, err = ParseNodeOptions(logC, logTH); err != nil {
		return nil, err
	}
	if c.Typecasts, err = ParseTypecasts(logC); err != nil {
		return nil, err
	}

	vv, err := run(in.Binary, "-vv")
	if err != nil {
		return nil, err
	}
	if c.Build, err = ParseBuild(vv); err != nil {
		return nil, err
	}

	// "-c -f /dev/null" makes the binary dump and exit without a config.
	// It exits non-zero on the empty config, so only the output matters.
	smp, _ := run(in.Binary, "-dKsmp", "-q", "-c", "-f", "/dev/null")
	if c.FetchContexts, c.Fetches, err = ParseFetchDump(smp); err != nil {
		return nil, err
	}
	cnv, _ := run(in.Binary, "-dKcnv", "-q", "-c", "-f", "/dev/null")
	if c.Converters, err = ParseConvDump(cnv); err != nil {
		return nil, err
	}
	if c.Casts, err = ParseCasts(sampleC); err != nil {
		return nil, err
	}
	if err := checkTypes(c); err != nil {
		return nil, err
	}
	return c, nil
}

// checkTypes makes sure every type used by a fetch or converter is a row of
// the cast matrix, so consumers can look any of them up.
func checkTypes(c *catalog.Catalog) error {
	check := func(kind, name, typ string) error {
		if _, ok := c.Casts[typ]; !ok {
			return fmt.Errorf("%s %s uses type %q, which is not in the cast matrix", kind, name, typ)
		}
		return nil
	}
	for _, f := range c.Fetches {
		if err := check("fetch", f.Name, f.Out); err != nil {
			return err
		}
	}
	for _, v := range c.Converters {
		if err := check("converter", v.Name, v.In); err != nil {
			return err
		}
		if err := check("converter", v.Name, v.Out); err != nil {
			return err
		}
	}
	return nil
}

// checkVersion makes sure the binary was built from the requested commit.
// HAProxy versions look like "3.4.0-64a335366": the suffix after the last
// '-' is an abbreviated commit hash.
func checkVersion(version, commit string) error {
	i := strings.LastIndexByte(version, '-')
	if i < 0 {
		return fmt.Errorf("binary version %q carries no commit hash, cannot verify it matches %s", version, commit)
	}
	if h := version[i+1:]; !strings.HasPrefix(commit, h) {
		return fmt.Errorf("binary is %s, built from %s, but the ref resolves to %s", version, h, commit)
	}
	return nil
}

var releaseRE = regexp.MustCompile(`^(\d+)\.(\d+)`)

// checkFloor refuses releases older than MinRelease. Each version that
// names a release is checked, so a binary and a tree that disagree are both
// held to the floor. Versions that name no release (an overridden VERSION)
// are skipped, but at least one must name one.
func checkFloor(versions ...string) error {
	found := false
	for _, v := range versions {
		m := releaseRE.FindStringSubmatch(v)
		if m == nil {
			continue
		}
		found = true
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		if major < MinRelease[0] || (major == MinRelease[0] && minor < MinRelease[1]) {
			return fmt.Errorf("HAProxy %s is not supported, the oldest supported release is %d.%d", v, MinRelease[0], MinRelease[1])
		}
	}
	if !found {
		return fmt.Errorf("cannot tell the HAProxy release from binary version %q or the VERSION file", versions[0])
	}
	return nil
}

// parseTreeVersion returns the first line of a VERSION file, or "" when it
// is empty or still holds an unexpanded git archive placeholder.
func parseTreeVersion(content string) string {
	line, _, _ := strings.Cut(content, "\n")
	line = strings.TrimSpace(line)
	if strings.Contains(line, "$Format") {
		return ""
	}
	return line
}

// checkTreeVersion checks that the binary version starts with the tree's
// VERSION. The Makefile appends SUBVERS and EXTRAVERSION, and any of the
// three may be overridden on the make command line, so a mismatch means
// "unverified", not "wrong". The prefix must end on a version boundary so
// that "3.4.1" does not match "3.4.10".
func checkTreeVersion(version, treeVersion string) error {
	if treeVersion == "" {
		return fmt.Errorf("source tree has no usable VERSION file, cannot verify binary version %s", version)
	}
	rest, ok := strings.CutPrefix(version, treeVersion)
	if !ok || (rest != "" && (rest[0] == '.' || (rest[0] >= '0' && rest[0] <= '9'))) {
		return fmt.Errorf("binary version %s does not match source tree VERSION %s", version, treeVersion)
	}
	return nil
}

func run(name string, args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}
