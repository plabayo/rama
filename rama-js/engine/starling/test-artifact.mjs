// Independent host for the shipped wasm32 module. Keep these fixtures
// independent of bindgen and the Rust codec so matching mistakes cannot pass.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

const world = "rama:js-engine/runtime@0.2.0#";
const host = "rama:js-engine/host@0.2.0";
const binary = readFileSync(new URL("rama-js-engine.wasm", import.meta.url));

// Only walk the top-level component sections. The JS engine validates all
// embedded core modules. There must be exactly one with the host import.
function engine(bytes) {
  assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 13, 0, 1, 0]);
  let cursor = 8;
  const found = [];
  while (cursor < bytes.length) {
    const id = bytes[cursor++];
    let size = 0;
    for (let shift = 0; ; shift += 7) {
      assert.ok(shift <= 28 && cursor < bytes.length);
      const byte = bytes[cursor++];
      size += (byte & 127) * 2 ** shift;
      if (!(byte & 128)) break;
    }
    assert.ok(size <= bytes.length - cursor);
    if (id === 1) {
      const module = new WebAssembly.Module(bytes.subarray(cursor, cursor + size));
      const imports = WebAssembly.Module.imports(module);
      if (imports.some((i) => i.module === host)) {
        assert.deepEqual(imports, [{ module: host, name: "invoke", kind: "function" }]);
        found.push(module);
      }
    }
    cursor += size;
  }
  assert.equal(found.length, 1);
  return found[0];
}

// The local mock checks the guest side. Cargo integration tests exercise the
// actual host. Stop on dependency upgrades even if their smoke tests pass.
const lock = new URL("../../../Cargo.lock", import.meta.url);
test("reviewed canonical lowering in the workspace", { skip: !existsSync(lock) }, () => {
  const versions = [
    ...readFileSync(lock, "utf8").matchAll(/^name = "wasmtime"\r?\nversion = "([^"]+)"/gm),
  ];
  assert.deepEqual(
    versions.map((match) => match[1]),
    ["51.0.2"],
    "Recheck lower_string and lower_list against host-result.h before changing Wasmtime",
  );
});

const core = engine(binary);
const empty = Buffer.alloc(0);
const args = Buffer.from([6, 0, 0, 0, 0]);
const yes = Buffer.from([3]);

function instance(invoke) {
  const { exports: e } = new WebAssembly.Instance(core, {
    [host]: {
      invoke(...params) {
        assert.equal(params.length, 6);
        return invoke(api, ...params);
      },
    },
  });
  const put = (data) => {
    const bytes = Buffer.from(data);
    const ptr = e.cabi_realloc(0, 0, 1, bytes.length);
    new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
    return [ptr, bytes.length];
  };
  // Refresh views after every allocation, including a callback that grows
  // memory. Copy all return values while the borrow is live.
  const read = (ptr, length) => Buffer.from(new Uint8Array(e.memory.buffer, ptr, length));
  const call = (name, ...params) => {
    const result = e[world + name](...params);
    try {
      if (name === "has-global-function") return result;
      assert.equal(result % 4, 0);
      const record = read(result, 32);
      for (const i of [0, 1, 20]) assert.ok(record[i] <= 1);
      const list = (i) => read(record.readUInt32LE(i), record.readUInt32LE(i + 4));
      return {
        ok: record[0],
        kind: record[1] ? record[2] : null,
        message: list(4).toString(),
        payload: list(12),
        thrown: record[20] ? list(24) : null,
      };
    } finally {
      e["cabi_post_" + world + name](result);
    }
  };
  const record = (...words) => {
    const data = Buffer.alloc(4 * words.length);
    words.forEach((value, i) => data.writeUInt32LE(value, 4 * i));
    const ptr = e.cabi_realloc(0, 0, 4, data.length);
    assert.equal(ptr % 4, 0);
    new Uint8Array(e.memory.buffer, ptr, data.length).set(data);
    return ptr;
  };
  const api = { e, put, record, read, call, eval: (s) => call("evaluate", ...put(s)) };
  assert.deepEqual(call("configure", 0, 64, 100000, 65536, 16384, 8388608), success(empty));
  return api;
}

function success(payload) {
  return { ok: 1, kind: null, message: "", payload, thrown: null };
}

function reply({ e, put }, out, message, payload, kind = null) {
  const snapshot = kind === null;
  const [ptr, length] = put(snapshot ? payload : message);
  assert.equal(out % 8, 0);
  const view = Buffer.from(e.memory.buffer, out, 24);
  view.fill(0xa5);
  view[0] = snapshot ? 4 : 5;
  if (!snapshot) view[8] = kind;
  view.writeUInt32LE(ptr, snapshot ? 8 : 12);
  view.writeUInt32LE(length, snapshot ? 12 : 16);
  return view;
}

function scalar({ e }, out, tag, value) {
  assert.equal(out % 8, 0);
  const view = Buffer.from(e.memory.buffer, out, 24);
  view.fill(0xa5);
  view[0] = tag;
  if (tag === 2) view[8] = value;
  if (tag === 3) view.writeDoubleLE(value, 8);
}

test("inline callback variants use no allocations and ignore inactive bytes", () => {
  let tag, value;
  const h = instance((api, id, has, receiver, ptr, len, out) => scalar(api, out, tag, value));
  assert.deepEqual(h.call("define-host-function", ...h.put("probe"), 17, 1, 0, 0), success(empty));
  for (const [t, v, expected] of [
    [0, 0, "undefined"],
    [1, 0, "null"],
    [2, 0, "false"],
    [2, 1, "true"],
    [3, -0, "-0"],
    [3, Infinity, "Infinity"],
    [3, -Infinity, "-Infinity"],
    [3, Number.MIN_VALUE, "Number.MIN_VALUE"],
    [3, NaN, "NaN"],
  ]) {
    tag = t;
    value = v;
    assert.deepEqual(h.eval("Object.is(probe()," + expected + ")"), success(yes));
  }
});

test("inline numbers canonicalize both signs and noncanonical NaN payloads", () => {
  let bits;
  const h = instance((api, id, has, receiver, ptr, len, out) => {
    scalar(api, out, 3, 0);
    // Write the raw f64 bits without going through a JS number conversion.
    Buffer.from(api.e.memory.buffer, out + 8, 8).writeBigUInt64LE(bits);
  });
  assert.deepEqual(h.call("define-host-function", ...h.put("probe"), 17, 1, 0, 0), success(empty));
  for (bits of [0x7ff0000000000001n, 0x7fffffffffffffffn, 0xfff0000000000001n, 0xffffffffffffffffn]) {
    assert.deepEqual(h.eval("Number.isNaN(probe())"), success(yes));
  }
});

test("failure messages preserve byte lengths across the inline allocation boundary", () => {
  let message;
  const h = instance((api, id, has, receiver, ptr, len, out) => reply(api, out, message, empty, 1));
  assert.deepEqual(h.call("define-host-function", ...h.put("probe"), 17, 1, 0, 0), success(empty));
  for (const size of [0, 1, 15, 16, 17, 4096, 16, 0]) {
    message = "a".repeat(size);
    assert.deepEqual(
      h.eval("try { probe() } catch(e) { e instanceof Error && e.message === " +
        JSON.stringify(message) + " }"),
      success(yes),
    );
  }
});

test("single import, flat WIT calls and paired post-return exports", () => {
  const { e } = instance();
  const names = [
    "configure",
    "define-global",
    "define-host-function",
    "define-namespace",
    "define-host-object",
    "exec",
    "evaluate",
    "call",
    "has-global-function",
  ];
  assert.equal(e.cabi_realloc.length, 4);
  assert.deepEqual(
    Object.keys(e).filter((k) => k.startsWith(world)),
    names.map((k) => world + k),
  );
  for (const [i, name] of names.entries()) {
    assert.equal(e[world + name].length, [6, 4, 6, 6, 6, 2, 2, 4, 2][i]);
    assert.equal(e["cabi_post_" + world + name].length, 1);
  }
});

test("golden wire tags, little-endian lengths, negative zero and thrown values", () => {
  const h = instance();
  const data = Buffer.from([
    6, 7, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 128, 5, 6, 0, 0, 0, 0xc3, 0xa9, 0xf0, 0x9f,
    0x98, 0x80, 7, 1, 0, 0, 0, 1, 0, 0, 0, 120, 3,
  ]);
  assert.deepEqual(h.eval('[undefined,null,false,true,-0,"é😀",{x:true}]'), success(data));
  assert.deepEqual(h.call("define-global", ...h.put("fixture"), ...h.put(data)), success(empty));
  assert.deepEqual(h.eval("fixture"), success(data));
  assert.equal(h.eval("let = ;").kind, 0);
  const thrown = h.eval("throw fixture");
  assert.equal(thrown.kind, 1);
  assert.deepEqual(thrown.thrown, data);
  assert.equal(h.eval("1n").kind, 3);
  assert.equal(h.call("call", ...h.put("missing"), ...h.put(args)).kind, 4);
  assert.equal(h.call("has-global-function", ...h.put("missing")), 0);
  assert.deepEqual(h.call("exec", ...h.put("function id(x){return x}")), success(empty));
  assert.equal(h.call("has-global-function", ...h.put("id")), 1);
  const input = Buffer.concat([Buffer.from([6, 1, 0, 0, 0]), data]);
  assert.deepEqual(h.call("call", ...h.put("id"), ...h.put(input)), success(data));
});

test("native import arity, arguments, result ownership, marked and caught errors", () => {
  let payload = yes,
    kind = null,
    calls = 0;
  const message = "\uFEFFbad\0😀";
  const h = instance((api, id, has, receiver, ptr, len, out) => {
    assert.deepEqual([id, has, receiver], [17, 0, 0]);
    assert.deepEqual(api.read(ptr, len), Buffer.from([6, 1, 0, 0, 0, 5, 1, 0, 0, 0, 97]));
    ++calls;
    reply(api, out, kind === null ? "" : message, payload, kind);
  });
  assert.deepEqual(h.call("define-host-function", ...h.put("probe"), 17, 1, 1, 0), success(empty));
  assert.deepEqual(h.eval('probe("a",Symbol())'), success(yes));
  for (const n of [0, 1, 10, 11, 12, 2043, 2044, 4096, 1048576, 0]) {
    payload = Buffer.alloc(5 + n, 97);
    payload[0] = 5;
    payload.writeUInt32LE(n, 1);
    assert.deepEqual(h.eval('probe("a")'), success(payload));
  }
  payload = empty;
  for (const k of [0, 1, 2, 3, 4, 5]) {
    kind = k;
    const type = k === 2 ? "RangeError" : k === 3 ? "TypeError" : "Error";
    assert.deepEqual(
      h.eval(
        'try { probe("a") } catch(e) { e.constructor === ' +
          type +
          " && e.message === " +
          JSON.stringify(message) +
          " }",
      ),
      success(yes),
    );
  }
  kind = 2;
  assert.equal(h.eval('probe("a")').kind, 2);
  assert.equal(calls, 18);
});

test("namespace records and host members use canonical offsets and real receivers", () => {
  let calls = 0;
  const h = instance((api, id, has, receiver, ptr, len, out) => {
    assert.deepEqual([id, has, receiver], [123, 1, 42]);
    assert.deepEqual(api.read(ptr, len), args);
    ++calls;
    reply(api, out, "", yes);
  });
  const { record } = h;
  const entry = record(...h.put("flag"), ...h.put(yes));
  assert.deepEqual(h.call("define-namespace", ...h.put("ns"), entry, 1, 4, 0), success(empty));
  assert.deepEqual(h.eval("ns.flag"), success(yes));
  // One method with callback 123, kind 0 and arity Some(0).
  const method = record(...h.put("read"), 123, 0, 1, 0);
  assert.deepEqual(h.call("define-host-object", ...h.put("obj"), 42, 7, method, 1), success(empty));
  assert.deepEqual(h.eval("obj.read()"), success(yes));
  assert.deepEqual(
    h.eval("try { obj.read.call({}) } catch(e) { e instanceof TypeError }"),
    success(yes),
  );
  assert.equal(calls, 1);
});

test("guest globals, outstanding borrows and import traps are instance-local", () => {
  const a = instance();
  const b = instance(() => {
    throw new WebAssembly.RuntimeError("host stopped");
  });
  assert.deepEqual(a.eval("var privateName = true; privateName"), success(yes));
  assert.deepEqual(b.eval("typeof privateName === 'undefined'"), success(yes));
  assert.deepEqual(b.call("define-host-function", ...b.put("stop"), 17, 1, 0, 0), success(empty));
  const result = a.e[world + "evaluate"](...a.put("privateName"));
  try {
    assert.throws(() => b.eval("stop()"), /host stopped/);
    const record = a.read(result, 32);
    assert.equal(record[0], 1);
    assert.deepEqual(a.read(record.readUInt32LE(12), record.readUInt32LE(16)), yes);
  } finally {
    a.e["cabi_post_" + world + "evaluate"](result);
  }
  assert.deepEqual(a.eval("privateName"), success(yes));
});

test("entry lists are disjoint through lifting and reusable after post-return", () => {
  const h = instance();
  assert.deepEqual(h.call("exec", ...h.put("function id(x){return x}")), success(empty));
  let slots;
  for (const n of [246, 245, 247, 0, 246, 8192, 1]) {
    const input = Buffer.alloc(n + 10, 97);
    input.set([6, 1, 0, 0, 0, 5]);
    input.writeUInt32LE(n, 6);
    const name = h.put("id");
    const values = h.put(input);
    assert.ok(name[0] + name[1] <= values[0] || values[0] + values[1] <= name[0]);
    if (!slots) slots = [name[0], values[0]];
    assert.equal(name[0], slots[0]);
    if (input.length <= 256) assert.equal(values[0], slots[1]);
    else assert.notEqual(values[0], slots[1]);
    const result = h.e[world + "call"](...name, ...values);
    try {
      const record = h.read(result, 32);
      assert.equal(record[0], 1);
      assert.deepEqual(h.read(...name), Buffer.from("id"));
      assert.deepEqual(h.read(...values), input);
      assert.deepEqual(h.read(record.readUInt32LE(12), record.readUInt32LE(16)), input.subarray(5));
    } finally {
      h.e["cabi_post_" + world + "call"](result);
    }
  }
});

test("inline staging storage cannot be resized as a heap allocation", () => {
  for (const alignment of [1, 4]) {
    const h = instance();
    const ptr = h.e.cabi_realloc(0, 0, alignment, 16);
    assert.equal(ptr % alignment, 0);
    assert.throws(() => h.e.cabi_realloc(ptr, 16, alignment, 32), WebAssembly.RuntimeError);
  }
});

test("large entry buffers are reclaimed after post-return", () => {
  const h = instance();
  assert.deepEqual(h.call("exec", ...h.put("function size(s){return s.length}")), success(empty));
  const size = 65536;
  const input = Buffer.alloc(10 + size, 97);
  input.set([6, 1, 0, 0, 0, 5]);
  input.writeUInt32LE(size, 6);
  const number = Buffer.alloc(9);
  number[0] = 4;
  number.writeDoubleLE(size, 1);
  function run(n) {
    for (let i = 0; i < n; ++i) {
      const result = h.call("call", ...h.put("size"), ...h.put(input));
      assert.deepEqual(result, success(number));
    }
    return h.e.memory.buffer.byteLength;
  }
  // Allow GC arena and allocator growth but catch retaining each input.
  const warm = run(128);
  assert.ok(run(512) - warm < 16 * 1024 * 1024);
});

test("setup exports release heap inputs including nested namespace lists", () => {
  for (const nested of [false, true]) {
    const h = instance();
    const size = 65536;
    const input = Buffer.alloc(5 + size, 97);
    input[0] = 5;
    input.writeUInt32LE(size, 1);
    // Check reuse by the pinned allocator directly. Total Wasm memory also
    // includes unrelated growth of the GC heap while decoding the strings.
    const addresses = new Set();
    for (let i = 0; i < 128; ++i) {
      const name = h.put("fixture");
      const data = h.put(input);
      addresses.add(data[0]);
      const result = nested
        ? h.call("define-namespace", ...name, h.record(...h.put("text"), ...data), 1, 4, 0)
        : h.call("define-global", ...name, ...data);
      assert.deepEqual(result, success(empty));
    }
    assert.ok(addresses.size < 128, "no heap input was ever reclaimed");
    // Overwrite a new input before reading the previously installed value.
    const source = nested ? "fixture.text" : "fixture";
    assert.deepEqual(h.eval(" ".repeat(size) + source + " === 'a'.repeat(65536)"), success(yes));
  }
});

test("registered heap inputs cannot be resized before post-return", () => {
  for (const alignment of [1, 4]) {
    const h = instance();
    const ptr = h.e.cabi_realloc(0, 0, alignment, 1024);
    assert.throws(() => h.e.cabi_realloc(ptr, 1024, alignment, 2048), WebAssembly.RuntimeError);
  }
});

test("a missing or mismatched post-return traps", () => {
  for (const missing of [true, false]) {
    const { e, put } = instance();
    const ptr = e[world + "evaluate"](...put("42"));
    assert.throws(
      () => (missing ? e[world + "exec"](...put("1")) : e["cabi_post_" + world + "exec"](ptr)),
      WebAssembly.RuntimeError,
    );
  }
});

test("incompatible canonical allocator and result shapes fail closed", () => {
  for (const corrupt of [
    (h) => h.e.cabi_realloc(0, 0, 4, 16),
    (h) => h.e.cabi_realloc(0, 1, 1, 16),
    (h) => {
      h.put("");
      h.put("");
    },
    (h, out) => reply(h, out, "", yes).writeUInt32LE(0, 8),
    (h, out) => reply(h, out, "", yes).writeUInt32LE(2, 12),
    (h, out) => {
      reply(h, out, "", yes)[0] = 0;
    },
    (h, out) => scalar(h, out, 4),
    (h, out) => scalar(h, out, 5),
    (h, out) => reply(h, out, "bad", empty, 1).writeUInt32LE(0, 12),
    (h, out) => scalar(h, out, 6),
    (h, out) => scalar(h, out, 2, 2),
    (h, out) => reply(h, out, "bad", empty, 6),
    (h, out) => reply(h, out, "bad", empty, 2).writeUInt32LE(4, 16),
  ]) {
    const h = instance((api, id, has, receiver, ptr, len, out) => corrupt(api, out));
    assert.deepEqual(
      h.call("define-host-function", ...h.put("probe"), 17, 1, 0, 0),
      success(empty),
    );
    assert.throws(() => h.eval("probe()"), WebAssembly.RuntimeError);
  }
});

test("fallback snapshots keep private state independent of guest prototypes", () => {
  const h = instance();
  const source = `
    function unexpected() { throw new Error("private codec used an inherited accessor"); }
    for (const key of ["nodes", "stringBytes", "active", "view", "bytes", "offset"])
      Object.defineProperty(Object.prototype, key, {get: unexpected, set: unexpected});
    for (const key of ["buffer", "byteLength", "byteOffset", "length"])
      Object.defineProperty(Uint8Array.prototype, key, {get: unexpected});
    function echo(input) { return input; }
    function result() { return {get text(){return "xyz"}, value: 42}; }
  `;
  assert.deepEqual(h.call("exec", ...h.put(source)), success(empty));
  const object = h.eval("result()");
  assert.equal(object.ok, 1);
  assert.deepEqual(object, h.eval("({text:'xyz',value:42})"));
  // Force the general decoder with more arguments than the native reader admits.
  const input = Buffer.concat([Buffer.from([6, 65, 0, 0, 0]), object.payload, Buffer.alloc(64)]);
  assert.deepEqual(h.call("call", ...h.put("echo"), ...h.put(input)), object);
});

test("throwing a revoked proxy preserves the exception and usable instance", () => {
  const h = instance();
  const error = h.eval("let p = Proxy.revocable({}, {}); p.revoke(); throw p.proxy;");
  assert.equal(error.kind, 1);
  assert.deepEqual(h.eval("true"), success(yes));
});
