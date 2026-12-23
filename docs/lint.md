# Lint issues

`logformat.Lint` checks whether lines of a format can be split back into fields exactly as HAProxy built them. Every issue carries a code, and every code has a section below. Errors are fatal: `logformat.NewMatcher` refuses the format with a `*logformat.RejectedError`, and `lfc lint` exits with status 1. There is no flag to override an error. A format with an error must be changed.

```sh
go run ./cmd/lfc lint -catalog catalogs/v3.4.10.json haproxy.cfg
```

## injectable

**Error.** Two fields cannot be told apart, because a value of the first one may contain the delimiter that ends it. Whoever controls that value controls how the rest of the line is read.

Take this format, with variables set from request headers:

```
log-format "%ci|%[var(txn.host)]|%[var(txn.req_id)]|%ST"
```

A client sending `Host: a|b` produces

```
10.0.0.1|a|b|7f3e|200
```

and nothing in the line says whether the host is `a` and the request id is `b|7f3e`, or the host is `a|b` and the request id is `7f3e`. A parser that splits on `|` reads the wrong values, and the client chooses which. HAProxy accepts such a header: the live test sends `Host: evil|host"x` and gets a 200.

HAProxy does not escape the delimiter inside unquoted values, so this concerns every field whose content is not restricted:

* `%[...]` expressions whose type is `str`, `bin` or `any`. Variables (`var(...)`) are always `any`.
* cookies (`%CC`, `%CS`), the URL path and query (`%HP`, `%HPO`, `%HQ`, `%HU`, `%r`), `%ID`.

Numbers, addresses, dates, termination states, proxy and server names have a closed alphabet and are never the problem.

**Fix:** for `%[...]` expressions, end them with the `url_enc` converter:

```
log-format "%ci|%[var(txn.host),url_enc]|%[var(txn.req_id),url_enc]|%ST"
```

`url_enc` percent encodes every byte outside the RFC 3986 unreserved set `[A-Za-z0-9-._~]` (`sample_conf_url_enc_init` in `src/http_conv.c`), so its output cannot contain a delimiter, a quote or a space, and HAProxy guarantees it rather than the configuration. Typical values (host names, request ids, regions, numbers) print unchanged, `Host: a|b` prints `a%7Cb`, and the parser decodes it back to `a|b`. It must be the last converter: `%[var(txn.host),url_enc,lower]` is free text again.

It works for numbers too: `42`, `-3` and `1.5` print as they are, and nothing is lost. The field is a string in the schema though. If the value is an integer by construction (set with `int(...)` or from an integer fetch), `%[var(txn.n),add(0)]` makes it an integer field instead. Do not use `add(0)` to clean up untrusted text: HAProxy turns `abc` into `0`, `12abc` into `12` and `1.5` into `1` without complaint.

The other options, all accepted by the lint:

| Option | `a\|b"c` prints | Readable | Notes |
|---|---|---|---|
| `,url_enc` | `a%7Cb%22c` | yes | expressions only; recommended |
| `%{+Q,+E}[...]` | `"a\|b\"c"` | yes | also works for aliases (`%CC`, `%HP`...); 2 bytes per field |
| `,base64` | `YXxiImM=` | no | a third larger |
| `,hex` | `617C622263` | no | twice as large |
| `%{+json}o` | JSON | yes | the whole line; see [encoded-format](#encoded-format) |

Aliases cannot take converters, so free text aliases (`%CC`, `%CS`, `%HP`, `%HU`, `%r`, `%ID`) are quoted with `+Q,+E`. `+Q` alone is not enough (see [unescaped-quote](#unescaped-quote)).

An absent value prints `-` with every option except `+Q`, which prints `""`. With `url_enc`, a value that is exactly `-` therefore reads as absent.

A typecast such as `%(name:sint)[var(txn.n)]` does not help: it only applies to JSON and CBOR output, and text output prints the value as is.

Validating values elsewhere in the configuration (`http-request deny if { req.hdr(host) -m sub | }`) is good practice but does not satisfy the lint, which only sees the log format.

A single unquoted free text field is not an error: every other field has a fixed shape, so the line can be split from both ends and the free text field takes what remains. The error appears from the second one on.

If the format cannot be changed right away, the lines that were tampered with can at least be found. When the fields before and after the free text fields have fixed shapes, a line with more delimiters than the format has can be quarantined. It cannot be repaired.

## glued

**Error.** Two fields follow each other with no text in between, as in `%b%s`, so where one ends and the next starts is unknown. Put a delimiter between them.

## encoded-node

**Error.** A single node is JSON or CBOR encoded (`%{+json}ci`) inside a text line. Encode the whole format with `%{+json}o`, or none of it.

## shape

**Error.** The output of a node is not known, typically an alias added by a HAProxy release that `logformat/shape.go` does not describe yet. `TestShapeCoversCatalog` catches this when a catalog is added.

## unescaped-quote

**Warning.** The field is quoted with `+Q` but a `"` inside the value is printed as is, so the closing quote may come from the value. On its own this is recoverable, like a single unquoted free text field. Next to another such field it becomes [injectable](#injectable). Add `+E`, or for an expression, use `url_enc` instead of quotes.

## vanishing

**Warning.** The field prints nothing at all when it is empty, rather than `-` or `""`, so the separators around it merge and the fields after it move. The parser handles it when the field is distinguishable from its neighbours, but the format is fragile. Keep `+M` (the default) or add `+Q`.

## capture-list

**Warning.** `%hrl` and `%hsl` print one value per `capture` line in the configuration, separated by spaces. Their length is known only from the configuration, so two of them in one format, as in HAProxy's own `clf-http` format, are [injectable](#injectable). Prefer `%hr` and `%hs`, which enclose the captures in braces and escape `|`, `{` and `}`.

## binary

**Warning.** A `%[...]` expression of type `bin` is printed raw and may be cut at a NUL byte. Add a `hex` or `base64` converter.

## encoded-format

**Info, but `NewMatcher` refuses it.** The whole line is JSON or CBOR encoded (`%{+json}o` or `%{+cbor}o`). Decode it with a JSON or CBOR decoder instead of splitting it. That decoder is not part of this project yet.
