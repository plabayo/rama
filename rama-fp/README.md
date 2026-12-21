## rama-fp

The code for rama-fp lives in rama-cli:

[/rama-cli/src/cmd/serve/fp](../rama-cli/src/cmd/serve/fp)

### Native apps

[Collect and replay Android and iOS profiles](mobile/README.md) with the
same report, storage, proxy export and comparison tools as browsers.

### Profile export

`rama ua export` replaces the Python profile generator and shares the Rust
analyzer with proxy exports. Set `RAMA_FP_DATABASE_URL` and run:

```sh
rama ua export --authorized --replace --output profiles.json
```

The export includes the last 30 UTC day buckets, including today.
`rama ua view profiles.json` inspects the resulting archive.

### Developer instructions

#### Browserstack

We make use of [BrowserStack](https://www.browserstack.com/) to automatically do the fingerprint flow
for all domains above and that for the most recent browsers and operating systems.

> Note: [this script](./browserstack/main.py) does not seasonal updates,
> to take into account the latest mobile devices on the market, as this is a hardcoded list.

With `uv` installed, run
`just rama-fp/browserstack /path/to/new-evidence` with `BROWSERSTACK_USERNAME`,
`BROWSERSTACK_ACCESS_KEY` and `RAMA_FP_STORAGE_COOKIE` in the environment.
The nightly job uses this same command and uploads that one receipt directory.

All runners use [five-minute storage grants](./plaintext.py) for plain HTTP.
Each grant signs the expiry and origin host. The grant may be replayed within that window. HTTP listeners
reject the long-lived storage cookie and HTTPS site tokens. Browser sessions
install the grant as the storage cookie on HTTP and mark the long-lived
cookie Secure on HTTPS. Native apps carry the grant in the query to preserve
their default request headers. Keep the runner and both HTTP collectors
(`fp` and `fp-h1`) on the same grant format and keep their clocks in sync.

Each cell records requested and resolved browser identity, its origin, successful
per-flow protocols and session/quit outcomes. Every HTTPS cell also needs the
same-site and cross-site flows its report page sends to the `ss.ramaproxy.org` and
`xss.ramaproxy.com` hosts of its service (`site_protocols`): subresources, fetch,
XHR, WebSocket, a link and a form per site. A deployment without those hosts fails
the job. Generic errors remain failed cells;
"unsupported" needs a separately verified provider disposition. Receipts contain
no cookies, session IDs or exception messages. Session start means the driver
context yielded; quit success means WebDriver's quit call returned. Neither is an
independent provider check. BrowserStack's passed annotation precedes quit;
only the local receipt and job pass require successful quit. Collection is not
packet/replay acceptance.

However, we have [a cron job that runs this script daily at 18h](../.github/workflows/browser-fingerprinting.yml), so there is no need to ever run it yourself.
It can also be triggered manually. Via [the Github Actions pane](https://github.com/plabayo/rama/actions).

> Dashboard: <https://automate.browserstack.com/dashboard/v2>

Collection preparation holds a queue slot for at most five seconds while a handler
runs. Slow requests continue normally after their optional capture is discarded.

Each authorization partition is limited to 16,384 live runs. The default
1,048,576 bucket limit permits at most
285,212,672 counter and sample rows (16 counters and 256 samples per bucket);
canonical byte limits do not bound PostgreSQL row and index overhead.

Fingerprint collection terminates TLS and HTTP directly. An HTTP-terminating
proxy changes the observed client protocol and can add client-IP headers that
must not become browser profile fields.

QPACK samples retain instruction kinds and compression flags, but omit inserted
value lengths. Full-match static-table indices remain bounded protocol metadata,
including entries such as `:path: /` and `content-length: 0`; they are excluded
from request-owned header structures.

Reads and writes have server-side timeouts.
