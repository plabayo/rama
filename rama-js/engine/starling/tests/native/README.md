# Native adapter checks

Use a separate checkout of the pinned Firefox revision in
[NOTICE.md](../../NOTICE.md) with the standalone SpiderMonkey build
prerequisites. Start in `rama-js/engine/starling` with `FIREFOX` pointing
at that clean checkout. The shell patch exposes test functions only in
this standalone shell. Never apply it to a release build.

```sh
set -e
export ENGINE="$PWD"
export RAMA_SM_ASAN_BUILD="$ENGINE/.build/native-asan"
export MOZCONFIG="$ENGINE/tests/native/asan.mozconfig"
export MACH_BUILD_PYTHON_NATIVE_PACKAGE_SOURCE=none
export RUSTUP_TOOLCHAIN=1.88.0
git -C "$FIREFOX" apply "$ENGINE/spidermonkey.patch"
sed "s@RAMA_NATIVE@$ENGINE/tests/native@g" tests/native/shell.patch |
    git -C "$FIREFOX" apply -
(cd "$FIREFOX" && python3.13 mach --no-interactive build -j 6)
"$RAMA_SM_ASAN_BUILD/dist/bin/js" --portable-baseline --portable-baseline-eager \
    -f tests/native/contracts.js -f tests/native/strings.js \
    -f ../../tests/suites/substring-and-iteration.js
```

Use a compatible ASan runtime for the native target. To add undefined
behavior checks, compile both `vm/PortableBaselineInterpret.cpp` and the
shell translation unit containing `js.cpp` with
`-fsanitize=undefined -fsanitize-trap=undefined` in addition to ASan.
Relink the shell with both objects before the static engine archive and
repeat the same tests. This scopes UBSan to the portable interpreter,
adapter and shell, while ASan covers the standalone engine.

The mock import copies into the same result owner as the Wasm import.
The native pointers remain intact. Only the identity in the wire record
uses the low 32 bits. The entry fixture uses bounded local storage.
The shell exercises forced collections, repeated entry, invalid lengths,
inline and heap results, exceptions and deterministic nested values. For
the actual component allocator, splicer and post-return path, also run
`npm run verify` and the Rust integration tests.

For the host on Apple Silicon, from the workspace root run

```sh
RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --target aarch64-apple-darwin \
    -p rama-js --features cranelift --lib --test runtime --test cranelift
```
