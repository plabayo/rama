// Run in a SpiderMonkey shell exposing the actual Rama JSNative as snapshot.
function verify(array, ...args) {
  const bytes = snapshot(array, ...args);
  let pos = 0;
  function header(tag, length) {
    assertEq(bytes[pos++], tag);
    for (let i = 0; i < 4; ++i) assertEq(bytes[pos++], (length >>> (8 * i)) & 255);
  }
  if (array) header(6, args.length);
  for (const s of args) {
    const expected = unescape(encodeURIComponent(s.toWellFormed()));
    header(5, expected.length);
    for (let i = 0; i < expected.length; ++i) assertEq(bytes[pos++], expected.charCodeAt(i));
  }
  assertEq(bytes.length, pos);
}
const cases = [
  "",
  "a",
  "\0",
  "é",
  "Σ",
  "😀",
  "\ud800",
  "\udc00",
  "x\ud800b",
  "語".repeat(1024),
  "a".repeat(4086),
];
for (let i = 0; i < 8; ++i) {
  for (let x of cases) {
    verify(false, x);
    verify(true, x);
    for (let y of cases) verify(true, x, y);
  }
  gc();
}
verify(false, "abc😀".repeat(200000));
for (const invalid of [
  [],
  [true],
  [0, "x"],
  [true, 1],
  [false, "", ""],
  [true, "x", 0],
  [true, "", "", ""],
]) {
  let rejected = false;
  try {
    snapshot(...invalid);
  } catch {
    rejected = true;
  }
  assertEq(rejected, true);
}
print("snapshot ASan OK");
