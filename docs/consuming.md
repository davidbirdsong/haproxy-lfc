# Using a generated schema

A log format goes in; a protobuf schema and a Go parser come out. The schema is the contract between whoever owns the HAProxy configuration and everyone who reads the records, in any language. This page covers producing the schema, parsing lines in Go, reading the records elsewhere, and what each field type means.

## What gets generated

For a format, `lfc gen` writes these files into one directory, which becomes one Go package:

| File | Role | Who needs it |
|---|---|---|
| `record.proto` | The `Record` message and `RecordBatch` | Everyone. This is the contract. |
| `record.lock.json` | Field numbers and types, kept across format changes | Whoever regenerates. Commit it. |
| `record_parse.go` | `ParseRecord(line, *Record) error` | Go receivers |
| `record.pb.go` | The Go types, from `protoc-gen-go` | Go receivers |

`examples/httplog` is generated from `option httplog` (without the `%hr %hs` captures), `examples/prodv6` from a pipe separated custom format.

## Producing the schema

1. **Get a catalog for your HAProxy version.** Catalogs describe every alias, fetch and converter of a release. The repository holds `catalogs/v3.4.0.json` and `catalogs/v3.4.10.json`; extract one for your version as described in the README. A catalog from another release may accept a format your HAProxy prints differently.

2. **Lint the configuration.**

   ```sh
   go run ./cmd/lfc lint -catalog catalogs/v3.4.10.json haproxy.cfg
   ```

   Formats with errors are refused by every later step. The usual error is free text, such as a request header in a variable, which can hold the separator and shift every field after it. End such expressions with `url_enc`. See [lint.md](lint.md).

3. **Generate.**

   ```sh
   go run ./cmd/lfc gen -catalog catalogs/v3.4.10.json -config format.txt \
       -lock record.lock.json -go-package example.com/logs/accessv1 -out accessv1
   protoc --go_out=. --go_opt=paths=source_relative accessv1/record.proto
   ```

   `-config` takes a file holding the `log-format` line. Field names come from a table for aliases (`%ci` is `client_ip`), from the variable name for `var()` (`txn.tenantID` is `tenant_id`), and from `%(name)` for other expressions, which must be named.

4. **Commit the four files.** Consumers depend on the `.proto`; the next regeneration depends on the lock.

### What the generator refuses

The parser walks a line once, left to right, so it refuses fields it cannot cut that way. Each error names the field and the fix.

| Refused | Fix |
|---|---|
| A field that may contain the byte after it, followed by another such field | `url_enc` on the expression, or `+Q,+E` |
| `%[...]` with no name | `%(name)[...]` |
| Header captures (`%hr`, `%hs`, `%hrl`, `%hsl`) | One variable per header: `%[var(txn.user_agent),url_enc]`. See below |
| Quoted text whose quotes are not escaped | Add `+E` |

A field that may hold the byte after it is accepted when the field after that byte cannot hold it. This covers `%ci:%cp`, where an IPv6 address holds colons and the port does not: the parser cuts at the last colon before the next space.

### Logging headers

`%hr` and `%hs` print nothing at all when the frontend declares no capture, and `{item|item}` when it does. The format alone does not tell which, so the generator refuses them. Their items also have no names (their order is the order of the capture declarations), and each is cut silently at its capture `len`.

Save each header in a variable while the request is processed, and log the variable:

```
http-request set-var(txn.user_agent) req.hdr(user-agent)
log-format "...|%[var(txn.user_agent),url_enc]|..."
```

The field takes its name from the variable (`user_agent`), the value is not cut at a capture `len` (the line as a whole still is at the `len` of the `log` directive), and `url_enc` keeps separators inside it from shifting the fields after it. A missing header and an empty one both print `-`, which reads as absent. Logging `%[req.hdr(user-agent)]` directly is refused by HAProxy, because request headers are gone when the line is written.

A capture slot works too, `%(user_agent)[capture.req.hdr(0),url_enc]`, but the slot number depends on the order of the capture declarations in the frontend, and the value is cut at the capture's `len`.

## Changing the format

Edit the format, then regenerate with the same lock file:

* a new field takes the next free number;
* a removed field becomes `reserved`, so its number is never reused;
* a field that comes back with the same type gets its old number back;
* a field whose type changes is refused. Give it a new name instead.

So every version generated from one lock is wire compatible: a reader built from the newest `.proto` decodes records from every older version, with new fields unset. `examples/prodv6` was generated from the lock of `prodv5`; the fields they share kept their numbers and v6 added three.

Lines of several versions arrive together during a rollout. Start the format with a literal version (`v6|...`) and route each line on it to the parser generated for that version. Each version is its own Go package, and all of them fill wire compatible records.

## Parsing in Go

```go
import (
	"strings"

	"google.golang.org/protobuf/proto"

	accessv1 "example.com/logs/accessv1"
)

const batchSize = 10_000

type receiver struct {
	batch accessv1.RecordBatch
	n     int
	out   []byte
}

func newReceiver() *receiver {
	r := &receiver{}
	r.batch.Records = make([]*accessv1.Record, batchSize)
	for i := range r.batch.Records {
		r.batch.Records[i] = &accessv1.Record{}
	}
	return r
}

// handle takes one syslog message, after the syslog header is removed.
func (r *receiver) handle(line string) error {
	line = strings.TrimSuffix(line, "\n")
	if err := accessv1.ParseRecord(line, r.batch.Records[r.n]); err != nil {
		return err // count it and keep the line somewhere: it is data you lost
	}
	if r.n++; r.n == batchSize {
		r.flush()
	}
	return nil
}

func (r *receiver) flush() {
	b := accessv1.RecordBatch{Records: r.batch.Records[:r.n]}
	r.out, _ = proto.MarshalOptions{}.MarshalAppend(r.out[:0], &b)
	// send r.out
	r.n = 0
}
```

Things to know:

* **Strings share memory with the line.** `ParseRecord` does not copy. If the buffer holding the line is reused before the record is used up, copy the line first, or keep lines of a batch in one buffer that lives as long as the batch.
* **Records are reused.** `ParseRecord` overwrites every field and reuses the record's buffers, so parsing into the same records again allocates nothing (about 500 ns a line).
* **A line parses whole or not at all.** On error the record holds partial data; drop it. The parser accepts exactly the lines the format can print: every field is checked against the bytes HAProxy prints it with, and numbers against their range.
* **Truncated lines.** HAProxy cuts lines longer than the `len` of the `log` directive (1024 by default). End the format with a literal the last field cannot hold (`prodv6` ends with ` ;`), and a cut line fails to parse instead of yielding a short last field. `tune.http.logurilen` cuts the URI inside its field, which no format can reveal, so raise it with `len`.
* **Measuring loss.** With `%H`, `%pid` and `%lc` in the format, the lines lost for a host, process and frontend are the range of `%lc` values received minus the lines received. See the README for why this holds with several threads.
* **Lines without requests.** Connections closed before a request log `400` with `<BADREQ>` as the request, unless the frontend sets `option dontlognull`.

To write records straight into a store without protobuf, read the fields of the parsed record; the protobuf types are plain Go structs.

## Reading records in other languages

Other languages never see HAProxy syntax: they decode `RecordBatch` with code generated from `record.proto`.

Rust, with [prost](https://github.com/tokio-rs/prost) (`build.rs`):

```rust
fn main() -> std::io::Result<()> {
    prost_build::compile_protos(&["proto/record.proto"], &["proto/"])
}
```

```rust
let batch = accessv1::RecordBatch::decode(bytes)?;
for r in batch.records {
    let ms = r.accept_ts * 1000 + r.accept_ms as i64; // int64 and uint64
}
```

Python:

```sh
protoc --python_out=. record.proto
```

```python
from record_pb2 import RecordBatch
batch = RecordBatch.FromString(data)
```

Protobuf messages do not carry their length, so a stream (TCP, a file) needs a length before each batch. Datagrams and Kafka messages delimit batches themselves; keep one batch per message.

## What the fields hold

| Proto type | Holds | Absent (HAProxy printed `-`) |
|---|---|---|
| `sint64` | Integers. Timers are `-1` when the step did not happen (`%Tc` with no connection). | `optional` fields are unset; others cannot be absent |
| `uint64` | Unsigned counters (`%sc`, `%lc`, `%rt`) | as above |
| `bool` | `0` or `1` fetches | as above |
| `bool` named `<field>_plus` | HAProxy printed `+` before the value: an estimate under `option logasap`, or a redispatch for `%rc` | |
| `bytes` addresses | 4 bytes for IPv4, 16 for IPv6 | Empty, also for unix sockets |
| `string` | The value, unescaped: `#XX`, `%XX` (from `url_enc`) and backslash escapes are undone | Empty. Absent and empty cannot be told apart, and a `url_enc` value of exactly `-` reads as absent |
| `int64` from `%Ts`, `%T` | Seconds since the epoch | |
| `int64` from `%t`, `%tr`, `%trg` | Milliseconds of HAProxy's local wall clock, read as UTC | |

Notes:

* `%t`, `%tr` and `%trg` print local time without an offset. They are exact only when the HAProxy host runs in UTC. `%Ts.%ms` (two fields, seconds and milliseconds) is exact everywhere.
* `%Ts` is when the connection was accepted, not when the line was written. A line arrives up to the request duration (`%Ta`) after it.
* The request fields (`%HP`, `%HU`, `%r`) hold `<BADREQ>` for requests HAProxy could not parse.
* Each field's comment in `record.proto` names the alias or expression it comes from. Some comments are terse because they come from HAProxy's own descriptions (`%Tw: Tw`); `doc/configuration.txt` of your release has the full meaning.

## Without the generator

`logformat.NewMatcher` builds a regular expression matcher for any format that passes the lint, and returns typed values without generating code. It is about ten times slower than a generated parser (a few microseconds a line), which is fine for tools and tests. The generated parsers are tested against it: `FuzzAgreesWithMatcher` in each example requires both to accept the same lines and decode the same values.
