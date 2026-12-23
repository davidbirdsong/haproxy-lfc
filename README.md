# haproxy-lfc

A compiler for HAProxy `log-format` strings (lfc: log-format compiler). A format goes in; a protobuf schema and a Go parser for its lines come out, much as `protoc` turns a `.proto` into code.

```
your haproxy.cfg                      lfc gen                 record.proto   ──▶ any language (Rust, Python, ...)
(its log-format line)  ──▶  lfc lint  ──▶  (with the catalog  ──▶   record_parse.go
                                            of your HAProxy)        record.pb.go   ──▶ Go: ParseRecord(line, &rec)
```

The input is the `log-format` directive of your HAProxy configuration; `lfc lint` and `lfc gen` are the two commands you run on it.

The Go side imports the generated package as a library and turns each log line into a typed record. Whatever sits at the other end of the pipe compiles the same `record.proto` in its own language and never sees HAProxy syntax.

## Using it

1. **Install the command.**

   ```sh
   go install github.com/davidbirdsong/haproxy-lfc/cmd/lfc@latest
   ```

2. **Pick a catalog.** A catalog records the log-format dialect of one HAProxy build: its aliases, options, fetches and converters, and the types they produce. `catalogs/` holds catalogs for 3.4.0 and 3.4.10. For another release, or a build with its own flags or patches, extract one (see [Catalogs](#catalogs)).

3. **Lint the configuration.** The lint refuses formats whose lines cannot be split back into fields reliably, and exits with status 1, so it can gate a deployment:

   ```sh
   lfc lint -catalog catalogs/v3.4.10.json /etc/haproxy/haproxy.cfg
   ```

   The usual error is free text, such as a request header copied into a variable, which can hold the separator and shift every field after it. End such expressions with `url_enc`. Every error has a code documented in [docs/lint.md](docs/lint.md).

4. **Generate the schema and the parser.** `-config` takes a file holding the `log-format` line as written in the configuration:

   ```sh
   lfc gen -catalog catalogs/v3.4.10.json -config format.txt \
       -lock record.lock.json -go-package example.com/logs/accessv1 -out accessv1
   protoc --go_out=. --go_opt=paths=source_relative accessv1/record.proto
   ```

5. **Commit the output.**

   | File | Role | Who needs it |
   |---|---|---|
   | `record.proto` | The `Record` message and `RecordBatch` | Everyone. This is the contract. |
   | `record.lock.json` | Field numbers and types, kept across format changes | Whoever regenerates |
   | `record_parse.go` | `ParseRecord(line, *Record) error` | Go programs |
   | `record.pb.go` | The Go types, from `protoc-gen-go` | Go programs |

`examples/httplog` (the format of `option httplog` without header captures) and `examples/prodv6` (a pipe separated custom format) are generated packages you can read. [examples/README.md](examples/README.md) describes them, along with a small pipeline that ships s6-log rotations to Kafka with `kcat`.

## In Go: the generated package is a library

The generated code imports `github.com/davidbirdsong/haproxy-lfc/scan` and `google.golang.org/protobuf`, so add both to the module that holds it (`go get github.com/davidbirdsong/haproxy-lfc google.golang.org/protobuf`). Then:

```go
import (
	"google.golang.org/protobuf/proto"

	accessv1 "example.com/logs/accessv1"
)

var rec accessv1.Record
if err := accessv1.ParseRecord(line, &rec); err != nil {
	// the line does not match the format: count it and keep it somewhere
}

// Use the typed fields directly, for example as columns of a database insert...
status, backend := rec.StatusCode, rec.Backend

// ...or forward records as protobuf.
batch := &accessv1.RecordBatch{Records: []*accessv1.Record{&rec}}
wire, err := proto.Marshal(batch)
```

* **Fast and allocation free.** Parsing into the same record again reuses its buffers: about 500 ns a line and no allocations on an M1 Max.
* **Strings share memory with the line.** Copy the line first if its buffer is reused before the record is used up.
* **A line parses whole or fails.** Every field is checked against the bytes HAProxy prints it with and numbers against their range, so the parser accepts exactly the lines the format can produce.

[docs/consuming.md](docs/consuming.md) has a full receiver with batching, and notes on truncated lines and lines without requests.

## On the other end: the .proto

`record.proto` is all another language needs. Generate code from it with that language's protobuf tooling (`prost-build` for Rust, `protoc --python_out` for Python) and decode `RecordBatch`. Keep one batch per message (datagram, Kafka message); on a stream, put a length before each batch. [docs/consuming.md](docs/consuming.md#what-the-fields-hold) describes what each field type holds: absent values, addresses as 4 or 16 bytes, dates, and the `_plus` flags.

**Changing the format.** Edit the format and run `lfc gen` again with the same lock file:

* a new field takes the next free number;
* a removed field becomes `reserved`, so its number is never reused;
* a field that comes back with the same type gets its old number back;
* a field whose type changes is refused. Give it a new name instead.

So every version generated from one lock is wire compatible, and readers only need the newest `.proto`. While versions overlap in a rollout, start the format with a literal version (`v6|...`) and route each line to the parser package generated for it.

How fields are named and typed:

* Names come from a table for aliases (`%ci` is `client_ip`), from the variable for `var()` (`txn.tenantID` is `tenant_id`), and from `%(name)` otherwise.
* Integers are `sint64` (timers print `-1`), addresses `bytes`, `%Ts` and dates with an offset `int64` seconds, `%tr` style dates `int64` milliseconds, text `string`. Fields with HAProxy's `+` prefix get a companion `<name>_plus` bool.

## Limitations

**Formats the generator refuses.** Each error names the field and the fix.

* Header captures (`%hr`, `%hs`, `%hrl`, `%hsl`). They print nothing at all when the frontend declares no capture, which the format alone does not tell, and their items have no names. Save each header in a variable and log `%[var(txn.user_agent),url_enc]` instead. So the unmodified `option httplog` format is refused; `option tcplog` works.
* Sample expressions without a name. Write `%(name)[...]`.
* Quoted text whose quotes are not escaped. Add `+E` next to `+Q`.
* Two fields that may both contain the byte that separates them. A field that may hold the byte after it is fine when the field after that byte cannot hold it: `%ci:%cp` with IPv6 addresses is cut at the last colon.

**What the records can and cannot tell.**

* `%t`, `%tr` and `%trg` print local time without an offset, and are read as UTC. They are exact only on hosts running in UTC; `%Ts.%ms` is exact everywhere.
* An absent text value and an empty one look the same, and a `url_enc` value of exactly `-` reads as absent.
* HAProxy cuts lines longer than the `len` of the `log` directive (1024 by default). Ending the format with a literal the last field cannot hold (such as ` ;`) makes the parser refuse cut lines. `tune.http.logurilen` cuts the URI inside its field, which no format can reveal, so raise both.

**Linting.**

* Free text expressions (`str` and `any` typed, which includes variables) must end with `url_enc` or be quoted with `+Q,+E`, unless at most one of them is left as is. See [injectable](docs/lint.md#injectable).
* `lfc lint` reads `log-format` lines with the common quoting (double quotes with backslash escapes, single quotes). It does not expand environment variables, follow `defaults` inheritance, or check `log-profile` formats (`on <step> format`), so a configuration with log profiles is not fully covered.
* HAProxy behaviors behind many errors: every `log-format` compiles with `+M`, so absent text prints `-`; `+Q` alone does not escape a `"` inside plain text values (`%b`, `%CC`, `%[...]`); an empty alias prints nothing and merges the separators around it, while an empty `%[...]` keeps both; `%HQ` prints nothing without a query string.

**Scope.**

* Go is the only language the generator writes parsers in. Other languages read the records, not the lines.
* JSON and CBOR encoded formats are recognized but not decoded.
* HAProxy 3.0 and later. A catalog describes one build, so use the catalog of the binary that writes the logs.

**Maintenance.**

* Alias shapes (`logformat/shape.go`) are written by hand from the emitter in `src/log.c`. `TestShapeCoversCatalog` fails when a release adds an alias without a shape, and `TestLive` catches a shape that is wrong.
* Reading `src/log.c` relies on each table row staying on one line, which holds for every release from 3.0 to 3.5. When the layout changes, the extractor fails with an error naming the row it could not read, rather than producing a short catalog.
* `-strict` only covers the version check. A binary built without OpenSSL or QUIC still produces a catalog, with a warning.

## Catalogs

A catalog describes a build, not a configuration. One catalog serves every log-format string that build can run.

### When you need to extract a catalog

| Your situation | What to do |
|---|---|
| You run an unmodified upstream release | Use the checked in catalog in `catalogs/` if one exists for your release. Otherwise extract one with `-ref` and contribute it. |
| You build HAProxy yourself with your own flags | Extract during your build with `-src`. Build options decide which fetches and converters exist (OpenSSL adds `ssl_*`, device detection libraries add their own), so an upstream catalog may list keywords you lack or miss keywords you have. |
| You carry local patches | Extract during your build with `-src`. Only your own sources and binary know about a patched alias or a new fetch. |
| You upgrade HAProxy | Extract again. Aliases and options change between releases, even stable ones (the `raw` typecast arrived in 3.2, the `+utf8` option in 3.5 and in 3.4.10). |
| You only change `haproxy.cfg` | Nothing. The catalog does not depend on configuration. |

Each run takes under a second.

### Supported releases

HAProxy 3.0 and later. Releases before 3.0 lack named fields (`%(name)`), typecasts and the `+json`/`+cbor` encoders, and use an older emitter, so supporting them would double the work of the parser generator for releases that are on their way out.

The extractor enforces the floor: it reads the release from both the binary version and the `VERSION` file of the sources, and exits with status 1 when either is older than 3.0. If neither names a release (for example a build with `VERSION` overridden and no `VERSION` file), it refuses too.

Source tables are tested on every `.0` release from 3.0 to 3.5. The full run with a binary is tested on 3.4.0 and 3.4.10. Stable releases are tagged in their own repositories (`https://git.haproxy.org/git/haproxy-3.4.git`), not in the development repository.

### How to extract

The extractor needs two things: the HAProxy sources and a binary built from exactly those sources. The alias and option tables are static arrays in `src/log.c`, so they are read from source. Fetches and converters are registered when HAProxy starts, so they are read by running the binary with `-dKsmp` and `-dKcnv`.

#### From an upstream release (`-ref`)

Use this mode to produce the catalogs checked in under `catalogs/`. `scripts/build-haproxy.sh` exports the tag with `git archive` (your repository is left untouched) and builds it:

```sh
scripts/build-haproxy.sh ~/src/haproxy-3.4 v3.4.10 /tmp/hb TARGET=linux-glibc \
  USE_OPENSSL=1 USE_QUIC=1 USE_PCRE2=1 USE_PCRE2_JIT=1

lfc extract -repo ~/src/haproxy-3.4 -ref v3.4.10 \
  -bin /tmp/hb/v3.4.10/haproxy -o catalogs/v3.4.10.json
```

Build with every feature that registers sample keywords, otherwise the catalog is incomplete. The extractor warns when OpenSSL or QUIC is missing. Lua is not needed, because Lua fetches only exist once a script registers them.

On macOS with Homebrew, point the build at the Homebrew libraries:

```sh
scripts/build-haproxy.sh ~/src/haproxy-3.4 v3.4.10 /tmp/hb TARGET=osx \
  USE_OPENSSL=1 USE_QUIC=1 \
  SSL_INC=/opt/homebrew/opt/openssl@3/include SSL_LIB=/opt/homebrew/opt/openssl@3/lib \
  USE_PCRE2=1 USE_PCRE2_JIT=1 PCRE2_CONFIG=/opt/homebrew/opt/pcre2/bin/pcre2-config
```

#### From your own build (`-src`)

Run the extractor as a post build step, from the build tree, with the binary you are about to ship:

```sh
make TARGET=linux-glibc USE_OPENSSL=1 ...    # your usual build
lfc extract -strict -src . -bin ./haproxy -o haproxy-catalog.json
```

Use `-strict` in CI. Without it, a version mismatch only prints a warning (see below).

The binary must run on the build host, because the keyword lists come from executing it. For a cross compiled build, run the step on matching hardware, under emulation, or on a target host after installation.

### Version checks

The extractor makes sure the binary and the sources belong together, so a catalog never mixes the alias table of one release with the keywords of another. The outcome is recorded in `haproxy.version_check`:

| Value | Mode | Meaning |
|---|---|---|
| `commit` | `-ref` | The commit hash in `haproxy -v` matches the ref. A mismatch is always fatal. |
| `tree` | `-src` | The binary version starts with the tree's `VERSION` file, on a version boundary (`3.4.1` does not match `3.4.10`). |
| `none` | `-src` | The version could not be matched. The extractor warns and writes the catalog anyway, unless `-strict` is set, in which case it exits with status 1 and writes nothing. |

The `-src` check is loose because the HAProxy Makefile builds the version string from `VERSION`, `SUBVERS` and `EXTRAVERSION`, and any of them can be overridden on the make command line. A build with `EXTRAVERSION=-acme7` still passes. A build with `VERSION=` overridden to something unrelated does not, and needs to run without `-strict`.

### What to do with the JSON

**Upstream releases:** commit the catalog to `catalogs/<tag>.json`. Output is deterministic, so a diff between two releases shows exactly how the dialect changed:

```sh
diff <(jq -r '.fetches[].name' catalogs/v3.4.0.json) <(jq -r '.fetches[].name' catalogs/v3.4.10.json)
```

**Your own builds:** ship the catalog with the binary, for example as `/usr/share/haproxy/haproxy-catalog.json` inside the same package. The log tooling should then use the catalog of the binary that actually wrote the logs, not one picked by version number.

Tools reading a catalog should check two fields before trusting it:

* `schema_version`: the layout version of the JSON, currently `1`. Refuse versions you do not know.
* `haproxy.version_check`: treat `none` as unverified, since its source tables and keyword lists may come from different builds.

### Catalog layout

| Field | Content | Source |
|---|---|---|
| `haproxy` | ref, commit, version string, version check result | `git`, `haproxy -v` |
| `build` | target, make options, enabled and disabled features | `haproxy -vv` |
| `typecasts` | types accepted in `%(name:type)` | `src/log.c` |
| `node_options` | `%{+X}` flags with their `LOG_OPT_*` masks | `src/log.c`, `include/haproxy/log-t.h` |
| `aliases` | name, internal kind, required proxy mode (`tcp` works everywhere, `http` needs an HTTP proxy), log wait flags | `src/log.c` |
| `fetch_contexts` | names of the contexts a fetch can be used in | `haproxy -dKsmp` |
| `fetches` | name, arguments, output type, a `Y`/`.` string over `fetch_contexts`, and `in_logs` | `haproxy -dKsmp` |
| `converters` | name, arguments, input type, output type | `haproxy -dKcnv` |
| `casts` | the sample cast matrix: `casts[from][to]` names the cast function, absent means impossible, `c_none` means no conversion | `sample_casts[][]` in `src/sample.c` |

HAProxy's converter dump prints the output type first (`hex: str => bin` means bin in, str out). The catalog stores `in` and `out` as named fields, so consumers never deal with that order.

## Packages for tooling

Package `logformat` is what `lfc lint` and `lfc gen` are built on, and can be used directly. It compiles a format string the way HAProxy does (a port of `lf_expr_compile()` and `sample_parse_expr()`) and resolves it against a catalog:

```go
d, err := logformat.Load("catalogs/v3.4.10.json")
f, err := d.Parse(`%ci:%cp [%tr] %{+Q}r %[src,ipmask(24)]`, logformat.LogFormat)
fmt.Println(f)
// %ci{M} ":" %cp{M} _ "[" %tr{M} "]" _ %r{M,Q} _ %[src,ipmask("24")]:addr{M}
```

Each node is literal text, a separator, an alias or a sample expression, with its custom name, typecast and effective options (after HAProxy's own post-check rules). Sample expressions carry their resolved output type, computed through the converter chain with the cast matrix.

`Lint` reports what prevents splitting lines back into fields, and `NewMatcher` builds a regular expression matcher for formats without lint errors. It needs no generated code, at about ten times the cost of a generated parser:

```go
for _, issue := range logformat.Lint(f) {
	fmt.Println(issue)
}
m, err := logformat.NewMatcher(f) // a *logformat.RejectedError if the lint found errors
vals, err := m.Match(line)        // one typed Value per m.Fields entry
```

## Tests

```sh
go test ./...                                  # unit tests, no HAProxy needed
HAPROXY_BIN=/path/to/haproxy go test ./...     # adds the tests that run HAProxy
go test ./logformat ./internal/handscan -run XXX -bench .
```

The tests that run HAProxy hold the code to it:

* `TestOracle` runs `haproxy -c` on every test format and requires the same accept or reject decision as the parser.
* `TestLive` logs every request twice (once with the format under test, once with the same fields JSON encoded through a `log-profile`) and requires every decoded text field to equal HAProxy's own JSON value. Its corpus covers every alias except `%bi` and `%bp`, which HAProxy refuses inside a log-profile.
* `FuzzAgreesWithMatcher` in each example requires the generated parser to accept exactly the lines the regex matcher accepts, with the same values.

The binary must match the catalog version: 3.4.10 by default. To test another release, point `HAPROXY_CATALOG` at its catalog (absolute path) and `HAPROXY_BIN` at a binary of that release. `scripts/build-haproxy.sh` builds one. `TestExampleUpToDate` is skipped then, since the examples are generated from the 3.4.10 catalog.

```sh
HAPROXY_CATALOG=$PWD/catalogs/v3.4.0.json HAPROXY_BIN=/tmp/hb/v3.4.0/haproxy go test ./...
```

Formats used by the tests live in `logformat/testdata/formats`. Each `<name>.txt` holds the `log-format` line as written in the configuration, and `<name>.lines` holds sample lines. `prod-v3` is a pipe separated format with unquoted variables; `TestProdV3Lint` pins its 6 injectable errors. `internal/handscan` is a hand written parser for `prod-v4`, kept as a benchmark baseline for the generated parsers.
