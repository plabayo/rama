const hosts = new WeakMap();
configureCodec(
  hosts,
  (threw, value, script) => {
    gc();
    if (threw) return [1, new Uint8Array([99]), new Uint8Array([3])];
    return [-1, new Uint8Array([3])];
  },
  64,
  100000,
  65536,
  16384,
  8388608,
  (s) => s,
);
assertEq(gcparam("storeBufferEntries"), 1536);
function fixture(o) {
  assertEq(o.a, "a");
  gc();
  return { ok: true, list: [11, "😀", undefined, null], n: -0 };
}
assertEq(testEntry(8), true);
assertEq(testEntry(6), "fixture");
assertEq(testEntry(5), true);
for (let i = 0; i < 50; i++) {
  const o = testEntry(7);
  assertEq(o.ok, true);
  assertEq(o.list[1], "😀");
  assertEq(o.n, -0);
}
fixture = () => {
  throw 4;
};
assertEq(testEntry(7), 1);
fixture = () => ({
  get foo() {
    throw 42;
  },
});
assertEq(testEntry(7), true);
for (const n of [0, 1, 15, 16, 17, 2042, 2043, 2044, 10000]) {
  fixture = () => "x".repeat(n);
  assertEq(testEntry(7), n <= 2043 ? "x".repeat(n) : true);
}
// Run in a shell with the native adapter and mock import installed.
function make(id, count) {
  function fallback(...args) {
    return "fallback";
  }
  return bindHost(id, count, [
    fallback,
    (kind, bytes) => {
      gc();
      assertEq(kind, -1);
      return bytes;
    },
  ]);
}
const variadic = make(2, undefined);
assertEq(variadic(...Array(12).fill(42)).length, 12);
assertEq(variadic(...Array(13).fill(42)), "fallback");
assertEq(make(2, 12)(...Array(13).fill(42)).length, 12);
const yes = make(0, 0),
  echo = make(1, 1),
  pair = make(2, 2),
  fail = make(3, 1);
assertEq(yes(Symbol(), 1n), true);
for (let i = 0; i < 1000; ++i) {
  for (const n of [
    true,
    false,
    undefined,
    null,
    0,
    -0,
    NaN,
    Number.MIN_VALUE,
    Infinity,
    -Infinity,
    i,
  ]) {
    assertEq(echo(n), n);
  }
  if (!(i % 31)) gc();
}
for (const n of [0, 1, 6, 10, 11, 12, 15, 16, 17, 100, 166, 167, 168, 2000]) {
  const x = "語".repeat(n);
  const bytes = echo(x);
  assertEq(bytes, n <= 167 ? x : "fallback");
  const p = pair("x", x);
  if (n <= 165) assertEq(p.length, 2);
  else assertEq(p, "fallback");
}
assertEq(pair("語".repeat(165), "x").length, 2);
assertEq(pair("語".repeat(166), "x"), "fallback");
assertEq(echo({ z: 2 }).z, 2);
const secret = {};
hosts.set(secret, {});
assertEq(echo({ secret }), "fallback");
const cycle = {};
cycle.self = cycle;
assertEq(echo(cycle), "fallback");
let reads = 0;
assertEq(
  echo({
    get z() {
      reads++;
    },
  }),
  "fallback",
);
assertEq(
  echo(
    new Proxy(
      {},
      {
        ownKeys() {
          reads++;
        },
      },
    ),
  ),
  "fallback",
);
assertEq(reads, 0);
assertEq(echo([, 2]), "fallback");
assertEq(echo(Symbol()), "fallback");
// A JS throw and successful native invocations leave the initial
// schedule intact. Failed imports change only this instance's tuning.
assertEq(gcparam("storeBufferEntries"), 1536);
for (let i = 0; i < 20; i++) {
  let thrown = false;
  try {
    fail("abc".repeat(i));
  } catch (e) {
    thrown = e instanceof TypeError && e.message === "bad\0é";
  }
  assertEq(thrown, true);
  assertEq(gcparam("storeBufferEntries"), 4096);
  assertEq(yes(), true);
}
const asciiFailure = make(5, 0);
let lastError;
for (let i = 0; i < 50; ++i) {
  let current;
  try { asciiFailure(); } catch (e) { current = e; }
  if (i % 5 === 0) gc();
  assertEq(current instanceof Error, true);
  assertEq(current !== lastError, true);
  assertEq(current.message, "a\0b");
  current.message = "changed";
  lastError = current;
}
assertEq(echo("x".repeat(502)), "x".repeat(502));
assertEq(echo("x".repeat(503)), "fallback");
assertEq(pair("x".repeat(496), "y").length, 2);
assertEq(pair("x".repeat(497), "y"), "fallback");
assertEq(pair("x".repeat(488), 1.5).length, 2);
assertEq(pair("x".repeat(493), 1.5).length, 2);
assertEq(pair("x".repeat(494), 1.5), "fallback");
assertEq(echo("\uFEFF\0😀\ud800"), "\uFEFF\0😀\uFFFD");
for (let n of [5, 15, 16, 17, 100, 10000, 1048576]) {
  const view = new Uint8Array(n + 3).subarray(1, 1 + n);
  view[0] = 6;
  view[1] = 255;
  view[2] = 255;
  view[n - 1] = 77;
  const copy = invokeEncoded(4, 42, view, (kind, bytes) => {
    gc();
    assertEq(kind, -1);
    assertEq(yes(), true);
    return bytes;
  });
  view[0] = 0;
  gc();
  assertEq(copy.length, n);
  assertEq(copy[0], 6);
  assertEq(copy[n - 1], 77);
}
print("native host adapter ASan OK");

// Deterministic corpus. The outer array distinguishes the test double's
// fallback sentinel from any real result. No production hooks are added.
{
  let seed = 0xafe124;
  function rand(n) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return (seed >>> 7) % n;
  }
  const atoms = [
    null,
    true,
    false,
    undefined,
    -0,
    Number.MIN_VALUE,
    Number.MAX_VALUE,
    -Infinity,
    Infinity,
    NaN,
    1.25,
    0,
    "\uFEFFa",
    "🌿\0語",
    "",
    "x".repeat(90),
  ];
  const names = ["__proto__", "constructor", "", "\0", "é", "😀", "a", "then"];
  function makeValue(depth) {
    const kind = rand(5);
    if (!depth || kind < 3) return atoms[rand(atoms.length)];
    const count = rand(5);
    if (kind === 3) return Array.from({ length: count }, () => makeValue(depth - 1));
    const obj = Object.create(null);
    for (let i = 0; i < count; i++) obj[names[rand(names.length)]] = makeValue(depth - 1);
    return obj;
  }
  function same(a, b) {
    if (a === null || typeof a !== "object") {
      assertEq(a, b);
      return;
    }
    assertEq(Array.isArray(a), Array.isArray(b));
    const keys = Reflect.ownKeys(a),
      keysB = Reflect.ownKeys(b);
    assertEq(keys.length, keysB.length);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      assertEq(k, keysB[i]);
      same(a[k], b[k]);
    }
  }
  let calls = 0,
    exports = 0;
  let input;
  fixture = () => input;
  for (let i = 0; i < 5000; i++) {
    input = [makeValue(6), makeValue(6), makeValue(6)];
    let a = echo(input),
      b = testEntry(7);
    if (i % 37 === 0) gc();
    if (a !== "fallback") {
      same(a, input);
      ++calls;
    }
    if (b !== true) {
      same(b, input);
      ++exports;
    }
  }
  assertEq(calls, 4815);
  assertEq(exports, 5000);
  print("mixed snapshots OK, callbacks=" + calls + " exports=" + exports);
}
for (const invoke of [
  () => configureCodec(),
  () => testEntry(4),
  () => testEntry(9),
  () => bindHost(-1, 0, []),
  () => bindHost(0, 13, []),
  () => invokeEncoded(0, undefined, new Uint8Array(4), () => {}),
  () => invokeEncoded(0, undefined, new Uint16Array(8), () => {}),
]) {
  let rejected = false;
  try {
    invoke();
  } catch {
    rejected = true;
  }
  assertEq(rejected, true);
}
testEntry();
