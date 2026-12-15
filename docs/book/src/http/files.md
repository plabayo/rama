# HTTP request files

A `.http` or `.rest` file is a collection of editable requests. Start with a
[small collection](https://github.com/plabayo/rama/blob/main/examples/assets/requests.http)
or export a request you already have.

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
rama send --from-http books.http --name add --http-file
rama send --from-http books.http --index 1 --var base=http://localhost:3000
rama send --from-http books.http --all --var base=http://localhost:3000 --har result.har
```

A single request needs no selector. Indices start at one. Use the title or
`# @name` with `--name`. Duplicate matches are errors. Rama validates the selection
before sending, then reuses the client just like `--next`. A later network failure
cannot undo an earlier request. Transport flags such as `--http2` take precedence
over versions in the file. Targets must resolve to absolute HTTP(S) URLs without
userinfo. Use an explicit base variable for relative paths.

Use `--env dev` to read the `dev` object from `http-client.env.json` in the
collection directory. Keep secrets in an untracked `http-client.private.env.json`
with the same layout. Only use these options with trusted collections and
directories. A file can interpolate a value into any request, including its URL.

```json
{
  "dev": { "base": "http://localhost:3000" },
  "staging": { "base": "https://staging.example.org" }
}
```

From highest to lowest priority, Rama uses repeated `--var KEY=VALUE` overrides,
private environment, public environment, then file defaults. Rama uses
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
actions for individual HTTP exchanges. For a collection use HAR entry numbers
in archive order. Overlapping ranges export each entry once.

```sh
rama inspect result.har --export http --select 1,3-5
rama inspect result.har --export http --sidecars -o replay.http
rama send --from-http replay.http --index 1 --allow-files
```

The inspector creates a new file. Exported captures can contain secrets in
URLs, custom headers and bodies. Review before sharing. Sensitive headers such
as Authorization and Cookie are omitted by default. Use `--include-sensitive`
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

`--allow-files` permits relative paths to regular files beneath the collection
directory. Rama streams these files without template expansion. Keep that
directory under your control during replay. With `--sidecars -o requests.http`,
send streams nonempty bodies into new neighboring files. HAR export uses
sidecars only when needed, including bodies above `--max-body`. Move the files
together. Both commands refuse to overwrite existing files and attempt to
remove newly created files if export fails. Discard partial stdout on error.

## Library

The [offline example](https://github.com/plabayo/rama/blob/main/examples/src/http_files.rs)
resolves a named request, supplies a token and exports the request without
the credential. Run it from a checkout.

```sh
cargo run -p rama-examples --features http-full --bin http_files
```

`rama::http::convert::http_file::HttpFile` borrows the original UTF-8 input.
Use `source()` to preserve the original document. Use `requests()` for
inspection and `resolve` with a caller-provided variable lookup for typed
requests. The caller chooses how to handle `Payload::External`. The library
performs no filesystem access. `Encoder` writes to any `std::io::Write` and
accepts a request or its parts. `Limits` bounds document size, requests,
headers, comments, variables and expansion work.

Use `HttpFile::parse_recovering` to inspect a file that mixes dialects.
Malformed regions keep their place and carry a diagnostic. Size limits
still apply. A selected request with a syntax error or a response handler
fails resolution. To discard a handler after inspecting it, clone the definition
and set its `response` to `None` before resolving. The CLI uses this mode for inspection and explicit
selection. Batch replay uses the strict parser.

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
