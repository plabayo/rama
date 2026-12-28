# Supervising a handoff

The [local example](./handoff.md) starts one worker and replaces it.
In production, who looks after the second worker when the first one exits?

**Keep the supervisor running across upgrades.** If your container stops
when the first worker exits, it takes the new worker down too. Give the
workers their own process group on Unix.

## Set up Windows supervision

For a Windows service, register only the long-running supervisor with the
Service Control Manager. The supervisor puts the first worker in a Job
Object before allowing upgrades. Keep successors in that job. With
kill-on-close, only the supervisor should hold the job handle across upgrades.

- Use the same account and session for the supervisor and workers.
  Restricted service tokens can prevent access to the pipe or events.
  Test upgrades and stops under the production identity before deployment.
- Launch the worker executable directly. An extra launcher changes the PID
  and fails the identity check. In Rust, start handoffs on a thread that
  isn't impersonating a client.
- Check for event name collisions if startup fails. For HTTP/3, allow
  local TCP and UDP loopback traffic.

## Deploy a change

1. Check that the current worker is healthy. Update the configuration
   or atomically replace the binary at its resolved path. On Windows,
   stage the new file beside the running executable, rename the running
   file and install the new one at the original path before signalling.
   Keep the old file until its process exits.
2. Send `SIGUSR2` or set the [Windows handoff event](./handoff.md#windows).
   Wait for the result before starting another upgrade.
3. Watch the info logs for **successor ready, draining**. Verify the new
   PID belongs to your service and check its health. Track that PID for
   the next upgrade. The old worker can now exit normally.

## What if something goes wrong?

**The new worker failed to start.** The current worker keeps serving.
Fix the problem and retry with the same PID.

**The new worker started but the release is faulty.** Restore the previous
files and hand off again if the versions are compatible. Otherwise restart
the service group. If the active worker crashes, restart the group with
backoff and expect clients to reconnect.

## Stop the service

If an upgrade is in progress, wait for the current worker to report the
result. Once the successor signals readiness, it can finish taking over
before acting on a stop request. Both workers would then drain, leaving
no worker to accept new connections.

On Windows, set the stop event for each worker and wait for exit.
Closing the last kill-on-close job handle forces any remaining workers
to exit.

On Unix, send `SIGTERM` to the whole worker group. To cut short a single drain,
send it only to that old worker. Its remaining connections will close.
