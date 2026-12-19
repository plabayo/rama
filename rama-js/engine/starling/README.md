# StarlingMonkey engine component

This directory builds the private JavaScript engine component used by
`rama-js`. Normal Cargo builds consume the checked-in
`rama-js-engine.wasm`; they do not require Node.js or rebuild the component.

### Building the patched SpiderMonkey component

The checked-in component uses [targeted source changes](spidermonkey.patch)
to the [pinned Firefox revision](NOTICE.md). `String.prototype.substring` handles numeric
prefix bounds after coercing the receiver. The portable interpreter consumes
the common live-key test in a `for…in` loop without changing how keys are
enumerated. The ordinary paths handle coercions, tracing, debugger frames
and iteration completion. No application source is rewritten.

The portable interpreter also recognizes ordinary two-argument calls to
the same realm's self-hosted substring builtin. It checks the private
self-hosted name after resolving the callee. Scripts can still replace
the method. A public name, proxy or wrapper cannot select this path.

Invariants to check when updating SpiderMonkey include the following.

* The function trampoline receives `CallArgs::array()`. Its receiver
  lives at `argv[-1]`, including on a zero-argument call. Push it
  separately after the actuals to avoid unsigned index wraparound.
* The `Math.imul` inline cache uses Mozilla's wrapping multiply, as in
  the regular builtin. Its low 32 bits are defined even on overflow.
* The portable interpreter reads the immutable UTF-16 length directly only
  for a primitive string and the exact `length` property. It leaves one
  integer on the stack and advances the same inline cache entry. The
  component's maximum string length fits an int32.
* For strict equality and inequality, the fast cases mirror the first three
  tests in `js::EqualStrings`. Identity, different lengths and distinct
  atoms need no GC or character access. After those exclusions,
  two linear strings meet the preconditions of `js::EqualChars`. Ropes
  that still require comparison take the original rooted path.
* Numeric addition of a primitive boolean converts it to zero or one.
  The interpreter adds in double precision before boxing the result.
  Other operand types retain their existing conversion and error paths.
* A primitive receiver, int32 zero and an int32 end bound allow a direct
  prefix result. Only a strictly interior prefix of a linear string
  allocates. The VM exit frame keeps the operand stack traced while
  `NewDependentString` runs. The result replaces the callee, receiver
  and two arguments, consuming one call cache entry. Debugger frames,
  nontrivial ropes and user conversion use normal dispatch.
* The receiver is coerced first. Both bounds are then known numbers on the
  prefix path. Only a positive value below the string length reaches the
  integer truncation. In this revision `JS::MaxStringLength` is below
  2³⁰, so the resulting length fits the signed kernel argument. Other
  inputs preserve normal coercion and exception order.
* On a live key, the portable interpreter checks the exact two following
  opcodes emitted by `ForInEmitter`. The branch would consume the temporary
  boolean and advance one inline cache entry. The fast path does both
  without changing the iterator or key. The loop head still performs its
  interrupt check. A sentinel, a debugger frame or any other opcode sequence
  follows the original dispatch.

To reproduce the patched build on Apple Silicon, start from this directory
with the Firefox standalone JS build prerequisites installed. The build was
tested with Python 3.13, Rust 1.88, GNU make, LLVM 20 and WASI SDK 30.
Use a fresh checkout of the exact revision in NOTICE.md for FIREFOX.
Use a trusted local build directory. The checks on the object directory
verify the revision, patch, configuration and layout. They cannot authenticate object code.

```sh
set -e
npm ci --ignore-scripts
node build.mjs --prepare
export ENGINE="$PWD"
export SDK="$ENGINE/.build/toolchains/wasi-sdk/wasi-sdk-30.0-arm64-macos"
export RAMA_SM_BUILD="$ENGINE/.build/firefox-obj"
(
    cd "$FIREFOX" || exit 1
    git apply "$ENGINE/spidermonkey.patch" || exit 1
    export MACH_BUILD_PYTHON_NATIVE_PACKAGE_SOURCE=none
    export MOZCONFIG="$ENGINE/spidermonkey.mozconfig"
    export CC="$SDK/bin/clang" CXX="$SDK/bin/clang++" AR="$SDK/bin/llvm-ar"
    export HOST_CC=/usr/bin/clang HOST_CXX=/usr/bin/clang++
    export RUSTUP_TOOLCHAIN=1.88.0
    python3.13 mach --no-interactive build -j 6
)
RAMA_JS_SM_OBJECTS="$RAMA_SM_BUILD/js/src" npm run build
npm run verify
node --test test-bindings.mjs
```

The build replaces the two modified ThinLTO objects in a copy of the
verified release archive. The unified translation unit includes SelfHosting.cpp
and the generated self-hosted library. Rebuild both objects after patch changes.
For a control build using the original SpiderMonkey archive, omit
`RAMA_JS_SM_OBJECTS`. The control goes to `.build/stock.wasm` so it cannot
replace the reviewed component during a comparison.

The build is pinned by `package-lock.json` and exact ComponentizeJS and
StarlingMonkey revisions in `build.mjs`. The build script downloads those
sources and their toolchain dependencies into the ignored `.build` directory,
verifying the release archives against GitHub's published digest metadata
(or Binaryen's release checksum sidecars), then injects `script-evaluator.cpp`
as a custom StarlingMonkey builtin. It uses
ComponentizeJS 0.22.0 without Weval AOT and disables every ambient WASI
feature. The guest can only call interfaces explicitly linked by its Rust
host. Standard JavaScript clock and randomness APIs consequently expose the
component snapshot's deterministic values rather than the host's current time
or entropy; applications can register their own explicit host APIs when they
need those capabilities.

The local `weval-disabled` package replaces ComponentizeJS's unused Weval
dependency. Weval AOT is disabled above, and its published downloader still
depends on an archive extractor with unresolved traversal vulnerabilities.
The stub keeps vulnerable build-only code out of the install and fails clearly
if this build ever tries to enable AOT.

The build passes only `ENABLE_PBL=1` to StarlingMonkey via the snapshot
environment. This enables SpiderMonkey's portable baseline interpreter and
its inline caches for eligible JavaScript functions. It runs inside the same
Wasm component under Winch, Cranelift and Pulley. It requires no additional
executable memory. When the runtime has a loop limit, Wasmtime meters fuel. With
no loop limit, a separate lazy compilation omits those checks. Both modes
enforce the same epoch deadlines, memory limits and stack limits.

The native builtin compiles each dynamically supplied source as a classic
SpiderMonkey Script in the runtime's persistent content realm. `runtime.js`
captures its private entry points during component initialization and removes
their temporary global properties before application code can run. This gives
separate loads the same global lexical environment and declaration semantics
as browser scripts without exposing the privileged evaluator to loaded code.

The evaluator borrows a stable UTF-16 view of decoded source for compilation.
The JavaScript fallback uses `string-snapshot.h` for individual string
results and one or two string arguments that fit the snapshot budget.

ComponentizeJS snapshots the initialized engine with Wizer. Consecutive builds
are not byte-identical, so verify a rebuilt artifact through its WIT interface,
metadata, size, and the Rust integration tests rather than its checksum.
The checked-in `.sha256` file serves a narrower purpose: `npm run verify`
detects accidental or unexplained changes to the exact Wasm bytes reviewed in
source control. It does not claim that those bytes are reproducible from the
sources. A patched build also writes `rama-js-engine.inputs.sha256`. CI
compares that manifest with the current source, build scripts and lockfile
so editing a guest file without rebuilding fails verification. This checks
for stale files. It cannot establish the provenance of a build.

### Synchronous component bindings

The WIT operations all complete synchronously. ComponentizeJS normally creates
an async task for every export and every host callback. During the build,
`sync-bindings.mjs` uses the pinned splicer and parses its generated initializer
before Wizer runs. It also adapts a build-local copy of the C++ embedding.
Both the generated and native paths finish copying the result before
StarlingMonkey drains microtasks, including calls returning an error outcome.
The only direct return, `has-global-function`, stages its i32 in four bytes
before the generated stub loads it. ComponentizeJS 0.22 supplies a zero
size for direct returns, so the build sets this size explicitly.

### Native entry and snapshots

`entry.h` handles exec, evaluate, call and has-global-function inside the
existing Wasm sandbox. Build checks pin the export order, core signatures
and generated sources. The other exports still use the generated bindings.
Configuration captures the evaluator, result handler and host metadata map
in GC-traced roots for this instance. Evaluation retains the original strict
mode and parse-error handling. A call resolves the current own data property
without running a getter, then invokes it with the realm global as receiver.
For names up to 64 UTF-8 bytes the last property key stays in a traced root.
The comparison includes length and embedded NULs. Every call resolves the
property again, so deletion and replacement take effect immediately.
Up to two arguments occupy a fixed rooted array. Larger calls use the
rooted vector. Both live until the JS call finishes. The decoder still
checks the count, every value and exact end of input before invocation.

Wasmtime lowers the inputs into fresh byte-aligned allocations immediately
before the splicer allocates its flat parameter block. The embedding retains
the two most recent byte allocation identities and clears them at export entry.
`entry-storage.h` lends up to two 256-byte slots and one four-aligned
64-byte slot for the splicer or an input record. Every slot has a distinct
address, even for an empty list. Heap allocations handle overflow. Neither
the result encoder nor a callback uses an input slot. The embedding excludes
these slots from heap reclamation and rejects resizing them. They become
available again only at post-return, after Wasmtime has lifted the result.
The allocator registers every fresh heap input once for post-return, including
nested lists in setup exports and the splicer's flat argument block. It rejects
resizing a registered input. The native adapter requires both address and byte
count to match before reading a list. The rooted JS values own copies of the data.
A per-instance aligned outcome stays live through lifting and post-return.
A lookup uses its first four bytes for the direct i32. Calls cannot overlap.

`snapshot.h` writes primitives, dense arrays and plain objects into bounded
storage. Only own data properties qualify. It counts all keys against the
budget, including symbols and skipped functions. Proxies, accessors, holes,
native host objects and cycles go through the general JS traversal. The
eight-level native recursion bound also stops cycles. A declined traversal
has executed no getters or traps. When conversion falls back after a call,
only its result is processed again. The call itself is never retried.

`snapshot-reader.h` reads Rust's validated encoding, checking the byte range
before each load. It copies UTF-8 into GC-owned strings, roots the contents
of new arrays and defines own properties, including `__proto__`. The general
decoder handles deeper and wider values. These thresholds select a codec.
The configured snapshot limits and the Rust validator apply to both paths.

### Synchronous host callbacks

`host-call.h` registers SpiderMonkey native functions inside Wasm. They share
the single WIT `invoke` import with the generated binding. Their reserved
slots hold the callback ID and a GC-traced pair of private JS functions for
fallback and decoding. As a result, `Function.prototype.toString` reports
native code for these functions. The original constructor and subclass
behavior is preserved by forwarding construction with the actual new target.

A direct call can encode up to 12 arguments in 512 stack bytes.
Registration checks the snapshot budgets first. The native entry uses the
original arity even when a script changes `length`. Unsupported argument shapes
fall back before any user code runs. Methods validate their receiver in JS.
These paths use the same native import after snapshotting, copying only
the bytes of the unshared view during a GC-free region. Rust still validates
arguments, receivers and results.

The private WIT 0.2.0 import returns a 24-byte wasm32 `reply` variant
aligned to eight bytes. `host-result.h` checks the tag at offset zero
before the adapter reads its payload at offset eight. Undefined, null,
booleans and numbers require no allocation during lowering. The adapter
checks booleans and canonicalizes NaNs before creating JS values. Rust
can reuse the argument buffer to encode other successful results. The
native snapshot reader handles those bytes or falls back to the JS decoder.

A snapshot or failure requires exactly one fresh byte-aligned allocation
from Wasmtime 51.0.2, including for an empty list. The pointer and length
start at offset eight for snapshots and twelve for failure messages.
The canonical allocator routes to the active result only during synchronous
lowering. Up to 16 bytes live inline. Larger lists use malloc and free.
The adapter matches the address and length against its live allocation,
uses the original pointer, clears the active slot before any JS call and
releases storage after copying. Traps and Rust callback unwinds poison the
instance so an interrupted call cannot resume.

Ordinary failures construct a fresh intrinsic Error or TypeError from copied
UTF-8. Nonempty ASCII messages up to 64 bytes use the engine's unpinned
atom table. Only immutable string data can be shared. The error object's
captured stack starts at the caller and supplies the pending
exception stack. Limit errors still need the private JS marker for RangeError.
Frequent throws put pressure on SpiderMonkey's store buffer. The initial
1,536-entry setting shortens pauses for pure JS. The first failing host
call raises it to 4,096 for the rest of that instance to amortize the cost
of minor collections in workloads with frequent host failures.
Recheck both throughput and tail latency with `RAMA_JS_BENCH_ERRORS=1`
when upgrading SpiderMonkey.

Recheck Wasmtime's `lower_string` and `lower_list` in
`runtime/component/func/typed.rs`, the WIT reply layout, and the splicer's
import reuse on upgrade. The allocator relies on a single-threaded instance
and a non-reentrant host import. Use `RAMA_JS_BENCH_CALLBACKS=1` with the
boundary benchmark for matched zero- and 256-call batches.

### Export buffers

The build checks both source digests and core signatures before use. On a
successful call the splicer allocates a fresh flat parameter block. The
embedding registers heap-allocated blocks and result records for
post-return. Inline blocks remain owned by the instance.
The private initializer copies outbound byte lists using the intrinsic
typed-array length and set operations. Its fresh allocations use disjoint
ranges of a per-instance 4 KiB buffer or, on overflow, fresh JS_malloc
allocations registered for JS_free. Only post-return, after Wasmtime lifts
the result, can release these allocations and rewind the buffer. A trap
discards the runtime. Never register arbitrary Wasm addresses or allocations
from other callers of the canonical allocator in this list.

A transfer of at least 1 MiB through this buffer triggers a collection
at post-return. This trades time on large values for headroom under the
Wasm memory ceiling. Smaller transfers retain normal GC scheduling.
Run `node --test test-bindings.mjs` after rebuilding to check the pinned
splicer and rejection of changed layouts and sources.

Review the pinned ComponentizeJS `embedding/embedding.cpp` and
`crates/spidermonkey-embedding-splicer/src/{bindgen,splice}.rs` alongside
StarlingMonkey's `runtime/event_loop.cpp` when updating these assumptions.
On a toolchain or WIT update review the generated call sites, including task
lifetimes and resource ownership, before changing the digest. Remove the
specialization if the world acquires asynchronous calls, reentrant imports
or component-model resources. Run `cargo bench -p rama-js --bench boundary
--features cranelift` to compare worker dispatch, calls, host callbacks and
snapshots on both native compilers.

For end-to-end PAC measurements, run `cargo bench -p rama-pac --bench pac
--features js-cranelift` with `RAMA_PAC_BENCH_BACKEND=default` or
`RAMA_PAC_BENCH_BACKEND=cranelift`. Set `RAMA_PAC_BENCH_SERIAL=1` for
uninterrupted calls under normal limits, `RAMA_PAC_BENCH_DIRECT=1` for
same-thread execution with each predicate policy, `RAMA_PAC_BENCH_DISPATCH=1` for
the worker timings or `RAMA_PAC_BENCH_SCAN=1` for synthetic scans.
The scan cases use relaxed limits and a larger memory budget.

The resulting component exports persistent evaluation and registration operations. A
single generic host import carries encoded values between JavaScript and Rust;
the WIT interface does not need to change when a new function, value,
namespace, or host-object member is registered.

## Release checks

* Run `npm run verify` on a clean checkout. It needs only Node and npm.
  The independent test host loads the core module inside the shipped
  component, drives all nine exports and checks literal wire bytes, record
  layout, callback ownership, error tags, allocation and post-return.
  A Wasmtime lockfile change requires another review of canonical lowering.
* After a patched build, run `npm run test:bindings` against the pinned
  splicer. Check the generated signatures and ownership rules before
  accepting any digest change. Keep the Rust and JS golden data independent.
* From the workspace root, run `cargo test --release -p rama-js -p rama-pac
  --features rama-pac/js-cranelift,rama-pac/js-interpreter --lib --tests`.
  This exercises Wasmtime's actual lifting and lowering in both native
  compilers. The opt-in interpreter suites are separate.
* For adapter or SpiderMonkey changes, run the [native sanitizer
  harness](tests/native/README.md). It exercises the same C++ headers
  with forced GC. The direct Wasm tests cover the wasm32-specific code.

## Runtime contract

The Rust integration tests verify persistent evaluation, values, host
functions, namespaces, mutable host objects, getters, setters, methods, and
receiver validation. They also verify three containment properties:

- Wasmtime fuel interrupts a non-terminating script;
- the Wasmtime store memory limit rejects excessive guest memory growth;
- parsing 100,000-level parenthesis, binary, unary, and member chains cannot
  overflow the host process's native stack.

The component imports only the generic Rama host-call interface declared in
`engine.wit`. Rust applies fuel, epoch deadlines, a Wasm stack limit, and a
store memory limit around the component; no engine type crosses the private
`rama-js::engine` boundary.

Outside iOS, Wasmtime defaults to Winch in Rama. Enable `rama-js/cranelift`
and select `JsBackend::Cranelift` for optimizing compilation. To avoid
executable memory, enable `rama-js/interpreter` and select
`JsBackend::Interpreter` for Pulley. iOS always uses Pulley. Enabling
features alone leaves the default unchanged. All three backends preserve
the same API and resource limits. The optional disk cache can also store
compiled Pulley bytecode across process starts.

The interpreter unit tests reject executable-memory publication for the real
component and its serialized form, with a native-code negative control. On
macOS, `rama-pac/tests/hardened_macos.rs` signs a temporary test executable with
the hardened runtime and no entitlements, checks the running kernel flags, and
evaluates PAC and interrupts an infinite loop. With `js-disk-cache`, it repeats
in a fresh process against the same cache. Without `js-interpreter`, it checks
that the existing entitlement error is returned. With the feature enabled,
the default still returns that error; explicitly selected interpreter execution succeeds.
