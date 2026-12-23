# Examples

## Generated packages

Each package is the output of `lfc gen` for one format, checked in so you can read what the generator writes. Regenerate one with `go generate` in its directory; `TestExampleUpToDate` in `gen` fails when a package is out of date.

| Package | Format | Notes |
|---|---|---|
| `httplog` | `option httplog` without its `%hr %hs` header captures | `%ci:%cp` with IPv6 clients, `%tr` dates, a quoted request line |
| `prodv5` | A pipe separated custom format with `url_enc` variables | |
| `prodv6` | `prodv5` plus `%H`, `%pid`, `%lc` and an end marker | Generated from the lock of `prodv5`, so the fields they share keep their numbers |

The formats live in `logformat/testdata/formats/<name>.txt`. Each package has the same tests: `FuzzAgreesWithMatcher` requires the generated parser to accept exactly the lines the regex matcher accepts, with the same values, `TestRoundTrip` marshals and unmarshals a batch, and `TestNoAllocs` checks that parsing into a reused record allocates nothing.

## s6-log rotations to Kafka

`prodv6/cmd/lfc-batch` shows a generated package working with ordinary tools: s6-log rotates HAProxy's log, and each rotated file goes to Kafka as protobuf through `kcat`. It is an example to adapt, not a hardened shipper.

It has two pieces:

* `lfc-batch` (Go) reads log lines on stdin, parses them with the `prodv6` package, and writes `RecordBatch` files of at most `-max-bytes` (900 KB by default) into the directory given with `-dir`, named `000000.bin`, `000001.bin` and so on. Lines that do not parse go to stdout.
* `ship` (shell) is the s6-log processor. s6-log runs it on every rotated file, with the file on stdin, and archives what it writes to stdout, so the archive keeps only the rejected lines. It makes a temporary directory, runs `lfc-batch` with it, hands the files to `kcat` (one file per Kafka message, `-z zstd`, a `format=prodv6` header), and exits with kcat's status. Its settings come from the environment: `KAFKA_BROKERS`, `KAFKA_TOPIC`, `LFC_BATCH` and `KCAT`.

HAProxy must log with `format raw`, and s6-log must not timestamp lines (no `t` or `T` directive) in front of the processor:

```
s6-log n20 s100000000 R10 !/etc/s6/haproxy-log/ship /var/log/haproxy
```

Batches go to kcat as file arguments because kcat splits its stdin into messages on a delimiter, and protobuf bytes may contain any delimiter. A file argument is sent whole, as one message.

### How batches are cut

The batch is built in memory in `RecordBatch` wire format, one record at a time. Before appending a record, `lfc-batch` checks whether the batch plus that record (its bytes, a tag byte and a length) would exceed `-max-bytes`. If it would, the batch is written as the next file and a new one starts with that record. At the end of stdin the remainder becomes the last file. So every file but the last is just under the limit; with prod-v6 records of about 155 bytes, a 900 KB file holds about 5,700 records.

900 KB stays under the 1,000,000 byte `message.max.bytes` default of Kafka producers and brokers.

### What it leaves out

* **Oversized records.** A single record larger than `-max-bytes` still gets a file of its own, over the limit, which Kafka refuses. With the default this cannot happen (lines longer than 64 KB are rejected), but it can with `-max-bytes` set below that.
* **Duplicates.** When kcat fails, `ship` exits nonzero and s6-log runs it again on the same file, so batches delivered before the failure arrive twice. `%H`, `%pid` and `%lc` identify a line, so consumers can drop them.
* **Latency.** Nothing is sent until a whole rotation is batched, so latency is the rotation interval. s6-log's `R` directive bounds it when traffic is low.
* **Disk.** The batch files of one rotation take about as much space as the rotated file, in `$TMPDIR` until kcat is done.

### Tests

`TestBatch` checks the batching: every file under the limit, every record equal to parsing its line directly, rejected lines on stdout. `TestShip` runs `ship` as s6-log would, with a stand in for kcat that records its arguments and files, and checks delivery, the archive, a failed delivery making `ship` fail, and the temporary directory being removed in every case. Neither needs Kafka.
