# Graceful process replacement

Someone is halfway through a download when you deploy a new version.
Can they finish downloading while other people try the new version?

On Unix and Windows, Rama can run both versions for a little while.
The new process takes over the listening sockets. The old one finishes
the work it already accepted and exits. We call this a *handoff*.

## Try it locally

Save this as `hello.roto`.

```roto
fn endpoint(req: Request) -> Response {
    http.text("Hello!")
}

fn main() {
    http.listen("127.0.0.1:8080").serve(http.endpoint());
}
```

On Unix, start the [Rama CLI](./rama-cli.md) in the background. On
Windows, use the [PowerShell commands](#windows) below.

```sh
RUST_LOG=info rama serve --handoff --graceful 30 -f hello.roto &
worker=$!
```

Once the server is listening, try `curl http://127.0.0.1:8080`.
You should see `Hello!`.

Now change the greeting in the file, save it and ask Rama to start a
new worker.

```sh
kill -USR2 "$worker"
```

Look for **successor ready, draining** in the logs. Run the same curl
command again to see your new greeting on the same port.

If you made a typo, the old worker keeps serving. Fix the file and
send the signal again.

> After a successful handoff the **PID changes**. To stop the demo,
> run `kill -TERM` followed by the new PID from the success message.

### Windows

Start the worker in PowerShell. Keep this session open.

```powershell
$env:RUST_LOG = "info"
$worker = (Start-Process rama.exe -WindowStyle Hidden -PassThru `
    -ArgumentList 'serve --handoff --graceful 30 -f hello.roto' `
    -RedirectStandardError workers.log).Id
```

Edit the greeting, then signal the current PID from the same session.

```powershell
$event = [Threading.EventWaitHandle]::OpenExisting("Local\rama-handoff-$worker")
try { $event.Set() } finally { $event.Dispose() }
Get-Content workers.log -Wait
```

After **successor ready, draining**, use the new PID for the next
request. To stop a worker, use `Local\rama-stop-<PID>` in the same
two event commands. A stop during a drain cuts it short.

## What happens to the download?

With TCP, the old worker keeps the open connection. With HTTP/3, both
workers share a UDP socket. The new worker recognises the download's
QUIC connection ID and passes incoming packets to the old worker over
a Unix socket or an exclusive Windows loopback socket. The old worker
replies directly to the client. A QUIC relay instead restores the
routes to its backends. Those backends still own the connections.

Here, `--graceful 30` gives the old worker up to 30 seconds to finish.
A shorter service timeout still applies. If time runs out, the client
may need to reconnect.

## Where next?

- [Supervising a handoff](./handoff-supervisor.md) covers repeated deployments.
- For a Rust service, start with the [TCP example][tcp] or see how
  [the CLI adds HTTP/3][cli].

[tcp]: https://github.com/plabayo/rama/blob/main/examples/src/tcp_graceful_handoff.rs
[cli]: https://github.com/plabayo/rama/blob/main/rama-cli/src/cmd/serve/startup/handoff.rs
