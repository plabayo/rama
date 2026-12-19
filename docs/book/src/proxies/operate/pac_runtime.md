# Choosing a PAC runtime

Reuse a resolver across connections so it can keep the [PAC script](./pac.md)
loaded. Each lookup still runs the script and can return a different route.

Winch is the default on most platforms and starts quickly. For a long-running
proxy that evaluates many requests, Cranelift can make lookups faster at the
cost of a longer startup.

On iOS, Rama uses the Pulley interpreter. You can also choose Pulley on
hardened macOS hosts that prohibit executable memory. It runs the same PAC
scripts more slowly.

The optional disk cache reduces startup time across launches. It stores
compiled engine code and leaves routing decisions to the script.
