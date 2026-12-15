# HTTP request files

A `.http` or `.rest` file is a collection of editable requests. Start with
`examples/assets/requests.http` in a checkout or export a request you
already have.

```sh
rama send --http-file https://example.org/books > books.http
rama inspect books.http
```

Export does not send the HTTP request. Inspection leaves templates unresolved
and reads no external payloads. To make the file reusable, edit it to read

```http
@base = https://example.org

### Browse
GET {{base}}/books
  ?limit=10
Accept: application/json

### Add a book
# @name add
# @no-redirect
POST {{base}}/books
Content-Type: application/json
X-Request-ID: {{$uuid}}

{"title":"The Wind in the Willows"}
```

## Select and replay

Review the file and its destinations before replay. These commands show the
resolved request, send one request, then send all enabled requests in order.
The last two contact the example local service. The POST can change its data.

```sh
rama send --replay books.http --select-name add --http-file
rama send --replay books.http --select 1 --http-var base=http://localhost:3000
rama send --replay books.http --http-var base=http://localhost:3000 --har result.har
```

**By default, `--replay` sends every enabled request in order.** Add
`--http-file` or `--curl` to preview without sending. Use `--select 1,3-5`
for one-based indices and inclusive ranges in either HTTP files or HAR.
For HTTP files, repeat `--select-name` to match exact titles or `# @name`
annotations. For example, `--select 1 --select-name Browse --select-name "Add a book"`
includes every request matched by either option, once each in file order.
Commas in names are literal. A missing or ambiguous name is an error.
Explicit selection includes disabled requests.

Rama validates the selection before sending, then reuses the client just
like `--next`. A later network failure
cannot undo an earlier request. Transport flags such as `--http2` take precedence
over versions in the file. Targets must resolve to absolute HTTP(S) URLs without
userinfo. Use an explicit base variable for relative paths.

## HTTP environments

Use `--http-env dev` to select the `dev` object in `http-client.env.json` beside
the HTTP file. Keep secrets in an untracked `http-client.private.env.json`
with the same layout. Without `--http-env` Rama reads neither file.
HTTP variables never come from the shell environment. Only use these options with trusted collections and
directories. A file can interpolate a value into any request, including its URL.

```json
{
  "dev": { "base": "http://localhost:3000" },
  "staging": { "base": "https://staging.example.org" }
}
```

For the example above, preview the same request against two bases.

```sh
rama send --replay books.http --select-name Browse --http-env dev --http-file
rama send --replay books.http --select-name Browse --http-env staging --http-file
```

Use `--http-env-file PATH` with `--http-env NAME` to replace discovery.
Rama reads only the supplied files in argument order. Both absolute and
relative paths work. Relative paths start at the working directory. Each file must be readable and at most 1 MiB.
The named object must exist in at least one file. Later files override
earlier values. For example, to layer local settings over shared ones, run

```sh
rama send --replay books.http --http-env dev --http-env-file config/team.json \
  --http-env-file config/local.json --http-file
```

Repeated `--http-var KEY=VALUE` overrides take priority over environment
values. With automatic discovery, private values override public ones.
File defaults have the lowest priority. Rama uses
strings, numbers and booleans from the environment and ignores
structured settings such as SSLConfiguration. Other clients may give file
variables priority over the environment. Overrides are literal. File variables are
global, last assignment wins, and they may refer to other variables. Missing
references and excessive nesting fail resolution. Rama generates `$uuid`,
`$guid`, `$random.uuid`, `$timestamp` (Unix seconds), `$datetime`,
`$datetime iso8601`, `$isoTimestamp` and `$randomInt` (0 through 1000).
`{{$randomInt 1 10}}` draws from 1 through 9. Values are generated during
preflight. Process environment lookups and scripts are unavailable.

## Export captured traffic

In the HAR viewer press **C** to copy a request as an HTTP file. Lowercase
**c** keeps the cURL shortcut. The proxy dashboard offers copy and download
actions for individual HTTP exchanges. Select requests or whole connections
and choose **Export .http** for a collection. The dashboard stages the
selection privately and offers the download only if all requests can be
represented inline. Each request body must fit in 64 KiB.

Choose **Record** and then **Stop** to keep a recording independently of
the current selection. Each stopped recording offers **Download HAR** for
the archive and **Download .http** for its requests. You can download either
format repeatedly. All inspector tabs share up to eight stopped recordings.
**Discard** removes a recording for everyone. Closing the proxy removes
the private staging files. Download anything you want to keep first.

The dashboard reads a recording incrementally and stages the converted
file before download. It marks skipped entries with a `###` comment and
their archive number. If no request in a nonempty recording can be
converted, the download fails. For binary bodies or bodies larger than
64 KiB, download the HAR
and use sidecars. The first two commands below convert without sending.
The third sends the first request.

```sh
rama send --replay result.har --http-file --select 1,3-5
rama send --replay result.har --http-file --http-write-body-files -o replay.http
rama send --replay replay.http --select 1 --http-read-body-files
```

HAR to HTTP file conversion streams selected requests in archive order.
It skips responses and keeps only a bounded number of requests in flight.
Use a `.har` extension for reliable detection. For other extensions except
`.http` and `.rest`, Rama checks the first 4 KiB for a HAR signature.
Offline conversion adds no client defaults such as User-Agent. If selected
requests cannot be converted, Rama reports their entry numbers and exits
with an error. Stdout can still contain convertible requests. Use `-o` to
roll back the file and its sidecars on failure.

Live HAR replay preflights selected requests before connecting and accepts
up to 256 MiB and 100,000 entries. The sender rebuilds
transport headers and refuses incomplete bodies or WebSocket upgrades.
Review the destinations and stored credentials before replaying a capture.
`--preserve-sensitive` controls output to `--har` and `--http-file`.
It does not strip credentials from live replay.

Exported captures can contain secrets in
URLs, custom headers and bodies. Review before sharing. Sensitive headers such
as Authorization and Cookie are omitted by default. Use `--preserve-sensitive`
only with trusted output. Proxy credentials and HTTP body framing headers are
excluded. HAR request data has no standard encoding flag. Rama uses literal
text unless a smaller recorded body size matches its base64 decoding. Incomplete
payloads may prevent export. Use HAR for responses, timing and transport data.

## Exact payloads

A line beginning with three or more hashes separates requests. Blank lines
around a body are layout. To keep binary content, significant whitespace or
literal template syntax, use a separate payload file.

```http
POST https://example.org/covers
Content-Type: image/png

< ./cover.png
```

The collection chooses both the body file and its destination. Even a
relative path could send a nearby private file. Rama therefore requires
`--http-read-body-files` to read body references, including during preview. This is
a Rama safeguard. The library only returns the path. Explicitly supplied
`--http-env-file` paths do not require this flag.

With `--http-read-body-files`, Rama accepts relative paths to regular files beneath
the collection directory and streams their bytes without template expansion.
Keep that directory under your control during replay.

Use `--http-write-body-files -o requests.http` to stream each nonempty
body into a new neighboring file. The document references these files
with `< filename`. Move the files together. Writing body files never
grants permission to read body references from an input collection.
Combine the flags to read existing body files and write new copies.

HTTP file export refuses to overwrite existing files and attempts
to remove newly created files if export fails. Discard partial stdout on error.

## Library

The offline example in `examples/src/http_files.rs` resolves a named request,
supplies a token and exports the request without the credential. Run it
from a checkout.

```sh
cargo run -p rama-examples --features http-full --bin http_files
```

```rust,ignore
{{#include ../../../../examples/src/http_files.rs:6:}}
```

`rama::http::convert::http_file::HttpFile` borrows the original UTF-8 input.
Use `source()` to preserve the original document. Use `requests()` for
inspection and `resolve` with a caller-provided variable lookup for typed
requests. The caller chooses how to handle `Payload::External`. The library
performs no filesystem access. `Encoder` writes to any `std::io::Write` and
accepts a request or its parts. `Limits` bounds document size, requests,
headers, comments, variables and expansion work.

For a HAR on disk, `rama::http::layer::har::stream::read_requests` takes a
`std::io::Read` and calls your function with each one-based index and request.
Use `request_from_har` and `Encoder::write_request` in the callback. A callback
error immediately stops the read. The reader skips response bodies and
materializes one request at a time, including its body. For blocking file
I/O in an async application use a blocking worker.

For a parsed archive, `HttpFile::from_har(&archive.log)` creates the same
collection type as `HttpFile::parse`. It borrows methods, URLs, header names,
values and text bodies. It builds lists of definitions and header pairs.
Binary or incomplete bodies carry a diagnostic on their definition.
Other entries remain available. There is no original HTTP file text, so `source()` returns `None`.
Use `requests()` for inspection, `resolve` for a typed request, or
`write_to(&mut encoder)` to export the collection in capture order.
Captured strings stay literal, including template and file reference syntax.
The encoder rejects ambiguous inline bodies and omits sensitive headers by
default. For binary request data, use `request_from_har` on each request
and write the decoded bytes to a sidecar.

Use `HttpFile::parse_recovering` to inspect a file that mixes dialects.
Malformed regions keep their place and carry a diagnostic. Size limits
still apply. A selected request with a syntax error or a response handler
fails resolution. To discard a handler after inspecting it, clone the definition
and set its `response` to `None` before resolving. The CLI uses this mode
for inspection and explicit selection. Batch replay uses the strict parser.

## Compatibility

Rama implements a subset of the [living specification](https://http-files.org/).
It accepts LF and CRLF, a UTF-8 BOM, implicit GET, explicit methods, continued
URLs, repeated headers, inline text and external file bodies. Basic credentials
may be pre-encoded or supplied as `Basic user password`
or `Basic user:password`. Use HTTPS for credentials. Rama retains
unknown comment annotations for inspection. `@no-redirect` disables following
redirects even with `-L`. The client has no persistent cookie jar, so
`@no-cookie-jar` needs no override. `@no-log` conflicts with verbose output,
trace and HAR recording. It cannot suppress server logs. Batch replay skips
`@disabled`. Response handlers, confirmation prompts, scripting, response
chaining and other protocols are outside the replay profile.
