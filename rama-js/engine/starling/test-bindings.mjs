// Run after npm run build to exercise the exact pinned splicer and engine.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { splicer } from "./node_modules/@bytecodealliance/componentize-js/lib/spidermonkey-embedding-splicer.js";
import { specialize, synchronousEmbedding } from "./sync-bindings.mjs";

const source = (path) => readFileSync(new URL(path, import.meta.url));
const embedding = source(".build/componentize-js/embedding/embedding.cpp").toString();
const core = source(".build/componentize-js/lib/starlingmonkey_embedding.wasm");
const { exports, jsBindings, imports, wasm } = splicer.spliceBindings(
  core,
  [],
  undefined,
  fileURLToPath(new URL("engine.wit", import.meta.url)),
  "engine",
  false,
);
const fresh = () => ({ exports: structuredClone(exports), jsBindings, imports });

test("native adapter and splicer share one canonical import", () => {
  for (const binary of [core, wasm]) {
    const host = WebAssembly.Module.imports(new WebAssembly.Module(binary)).filter((i) =>
      i.module.startsWith("rama:"),
    );
    assert.deepEqual(host, [
      { module: "rama:js-engine/host@0.2.0", name: "invoke", kind: "function" },
    ]);
  }
  for (const invalid of [[], [...imports, ...imports], [[imports[0][0], "invoke", 5]]]) {
    assert.throws(
      () => specialize({ ...fresh(), imports: invalid }),
      /Unreviewed native host import/,
    );
  }
});

test("matching synchronous C++ and JS bindings", () => {
  const result = fresh();
  assert.deepEqual(
    result.exports.map(([name]) => name),
    [
      "configure",
      "defineGlobal",
      "defineHostFunction",
      "defineNamespace",
      "defineHostObject",
      "exec",
      "evaluate",
      "call",
      "hasGlobalFunction",
    ].map((name) => "export_runtime_0_2_0$" + name),
  );
  specialize(result);
  assert.deepEqual(
    result.exports.map(([, s]) => s.retsize),
    [32, 32, 32, 32, 32, 32, 32, 32, 4],
  );
  assert.doesNotMatch(result.jsBindings, /async function export_runtime_/);
  assert.equal(synchronousEmbedding(embedding), source(".build/sync-embedding.cpp").toString());
});

test("reject source drift on either side", () => {
  assert.throws(() => synchronousEmbedding(embedding + " "), /Unreviewed/);
  assert.throws(() => specialize({ exports, imports, jsBindings: jsBindings + " " }), /Unreviewed/);
});

test("reject incompatible core argument and return layouts", () => {
  for (const change of [
    (e) => e.pop(),
    (e) => (e[7][0] = "unknown"),
    (e) => e[0][1].params.pop(),
    (e) => (e[0][1].paramptr = true),
    (e) => (e[2][1].params[0] = "i64"),
    (e) => (e[3][1].retsize = 31),
    (e) => (e[4][1].retptr = false),
    (e) => (e[8][1].ret = "f64"),
    (e) => (e[8][1].retptr = true),
  ]) {
    const result = fresh();
    change(result.exports);
    assert.throws(() => specialize(result), /Unreviewed/);
  }
});
