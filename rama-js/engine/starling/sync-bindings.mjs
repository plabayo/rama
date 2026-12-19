// ComponentizeJS emits async component-model task tracking even for our
// synchronous WIT world. There are no suspended imports, borrowed resources
// or reentrant component calls. Keep the generated ABI conversions and the
// microtask checkpoint in the paired synchronous embedding.
import oxc from "oxc-parser";
import { createHash } from "node:crypto";
import { componentize as build } from "@bytecodealliance/componentize-js";
import { splicer } from "./node_modules/@bytecodealliance/componentize-js/lib/spidermonkey-embedding-splicer.js";

function synchronousBindings(source) {
  // Review the generated bindings again on any toolchain or WIT change.
  const hash = createHash("sha256").update(source).digest("hex");
  if (hash !== "340ab1168cf6f9a73d8b088bcd5aaff63fea6b45644211819ccd774e5710c3c6") {
    throw new Error("Unreviewed ComponentizeJS bindings: " + hash);
  }

  const { program, errors } = oxc.parseSync("initializer.js", source);
  if (errors.length) throw new Error(errors[0].message);
  const text = node => source.slice(node.start, node.end);
  const edits = [];
  for (const fn of program.body) {
    if (fn.type !== "FunctionDeclaration" ||
        !(fn.id.name.startsWith("export_runtime_") ||
          fn.id.name.startsWith("import_rama_js_engine_host_"))) continue;

    // The pinned generator emits argument lifting, a task around a single
    // synchronous call, result lowering, then task completion. Extract just
    // the call expression from the task's fn arrow, leaving both codecs intact.
    const statements = fn.body.body;
    const enter = statements.find(s => text(s).startsWith("_debugLog("));
    const dispatch = statements.find(s => s.type === "TryStatement");
    const assignment = dispatch.block.body[0].expression.right;
    const wrapper = fn.async ? assignment.argument : assignment;
    const callback = wrapper.arguments[0].properties.find(p => p.key.name === "fn").value;
    const leave = statements.find(s => text(s).startsWith("task.resolve("));
    const exit = statements.find(s => text(s) === "task.exit();");
    if (callback.body.type !== "CallExpression" ||
        !(enter.start < dispatch.start && dispatch.end < leave.start && leave.end < exit.start)) {
      throw new Error("Unexpected synchronous binding " + fn.id.name);
    }
    // The matching C++ embedding consumes the immediate return value.
    if (fn.async) edits.push([fn.start, fn.start + "async ".length, ""]);
    let body = "const ret = " + text(callback.body) + ";";
    // The embedding allocates the fixed outcome record before dispatch.
    // GetMemBuffer wraps the current Wasm prefix with user-owned contents.
    // Growth can extend it, but never detaches the existing prefix. Only
    // use this view for the record. Payloads still get fresh views after
    // realloc. has-global-function returns an i32 directly.
    if (!fn.id.name.endsWith("$hasGlobalFunction")) {
      body += "const outcomeView = dataView($memory);";
    }
    edits.push([enter.start, dispatch.end, body]);
    const log = statements[statements.indexOf(leave) - 1];
    if (!text(log).startsWith("_debugLog(")) throw new Error("Missing return log");
    edits.push([log.start, exit.end, ""]);
  }
  // Nine runtime exports and one host import.
  if (edits.length !== 29) throw new Error("Incomplete synchronous binding transformation");
  let result = source;
  for (const [start, end, replacement] of edits.reverse()) {
    result = result.slice(0, start) + replacement + result.slice(end);
  }
  // All reads at ret + offset belong to the single host import. Keep
  // copying lists so that no view of Wasm memory escapes to guest code.
  // Non-scalar lists are private Uint8Arrays from runtime.js. Use
  // typed-array intrinsics in the initializer realm so shadowing buffer,
  // byteOffset or byteLength cannot affect the ABI. set() copies exactly
  // this view, including subarrays, without exposing Wasm to user code.
  let lists = 0;
  result = result.replace(
    /var len(\d+) = Array\.isArray\(val\1\)[^]*?out\1\.set\(valData\1\);\s*\}/g,
    (_, n) => {
      lists++;
      return `var len${n} = ramaByteLength.call(val${n});
        var ptr${n} = $realloc(0, 0, 1, len${n});
        new Uint8Array($memory.buffer, ptr${n}, len${n}).set(val${n});`;
    },
  );
  if (lists !== 17) throw new Error("Unexpected byte list bindings");
  result += `
const ramaByteLength = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype), "byteLength"
).get;
`;
  return result
    .replaceAll("dataView($memory).setInt8(arg", "outcomeView.setInt8(arg")
    .replaceAll("dataView($memory).setUint32(arg", "outcomeView.setUint32(arg")
    .replaceAll("dataView($memory).getFloat64(ret +", "outcomeView.getFloat64(ret +")
    .replaceAll("dataView($memory).getUint8(ret +", "outcomeView.getUint8(ret +")
    .replaceAll("dataView($memory).getUint32(ret +", "outcomeView.getUint32(ret +")
    .replace("var result5 = TEXT_DECODER_UTF8.decode", 'var result5 = len5 === 0 ? "" : TEXT_DECODER_UTF8.decode');
}

// Keep the checked shape adjacent to the C++ assumptions. An extra
// argument or missing export also requires a fresh ownership review.
const arities = [6, 4, 6, 6, 6, 2, 2, 4, 2];

export function specialize(result) {
  // The native adapter reuses this canonical import. Its last i32 is
  // a caller-provided outcome pointer. The binding digest below also pins
  // the generated field offsets, discriminants and byte-list encodings.
  if (result.imports.length !== 1 ||
      JSON.stringify(result.imports[0]) !== '["rama:js-engine/host@0.2.0","invoke",6]') {
    throw new Error("Unreviewed native host import");
  }
  if (result.exports.length !== arities.length) throw new Error("Unreviewed export count");
  if (result.exports[5][0] !== "export_runtime_0_2_0$exec" ||
      result.exports[6][0] !== "export_runtime_0_2_0$evaluate" ||
      result.exports[7][0] !== "export_runtime_0_2_0$call" ||
      result.exports[8][0] !== "export_runtime_0_2_0$hasGlobalFunction") {
    throw new Error("Unreviewed native export order");
  }
  result.jsBindings = synchronousBindings(result.jsBindings);
  // ComponentizeJS 0.22 reports zero retsize for direct returns, but
  // embedding.cpp stages even a direct i32 in memory for the splicer's
  // i32.load. Give it four bytes before Wizer freezes the metadata.
  for (const [index, [name, signature]] of result.exports.entries()) {
    const direct = name.endsWith("$hasGlobalFunction");
    if (direct !== (index === arities.length - 1) ||
        signature.paramptr || signature.params.length !== arities[index] || signature.params.some(t => t !== "i32") ||
        signature.ret !== "i32" || signature.retptr === direct ||
        signature.retsize !== (direct ? 0 : 32)) {
      throw new Error("Unreviewed core signature " + name);
    }
    if (direct) signature.retsize = 4;
  }
}

// The pinned splicer returns the initializer just before Wizer snapshots
// it. Scope the override to this build, without modifying installed files.
export async function componentize(options) {
  const splice = splicer.spliceBindings;
  splicer.spliceBindings = (...args) => {
    const result = splice(...args);
    specialize(result);
    return result;
  };
  try {
    return await build(options);
  } finally {
    splicer.spliceBindings = splice;
  }
}

// This embedding and the JS exports above must change together. Keep the
// upstream allocation, ABI lowering and post-return ownership protocol.
export function synchronousEmbedding(source) {
  const hash = createHash("sha256").update(source).digest("hex");
  if (hash !== "0c083624ba85778cafe9aadbf81a3b9db63d6b632bb1760088098dd3a0b82cbb") {
    throw new Error("Unreviewed ComponentizeJS embedding " + hash);
  }
  const adapted = source
    .replace('#include "embedding.h"', '#include "embedding.h"\n#include "wire-buffer.h"\n#include "host-result.h"\n#include "entry.h"')
    .replace("  void *ret = JS_realloc(Runtime.cx,", `  if (auto *result = rama::host_call::Result::active)
    return result->allocate(ptr, orig_size, org_align, new_size);
  // The checked host and splicer only request fresh arguments. A resize
  // would invalidate the address retained for post-return reclamation.
  if (ptr || orig_size)
    std::abort();
  void *ret = nullptr;
  if (Runtime.cur_fn_idx == -1)
    ret = rama::entry::storage.take(org_align, new_size);
  if (!ret)
    ret = JS_realloc(Runtime.cx,`)
    .replace("  return ret;\n}", `  // Register each input exactly once at its allocation site, including
  // nested setup lists and the splicer's flat parameter block. Never free
  // a pointer reconstructed from a guest offset. During the call, result
  // buffers have their own owners and the upstream result list.
  if (Runtime.cur_fn_idx == -1) {
    if (!rama::entry::storage.owns(ret))
      Runtime.free_list.push_back(ret);
    if (org_align == 1)
      rama::entry::pending.allocated(ret, new_size);
  }
  return ret;
}`)
    .replace("  JS::RootedVector<JS::Value> args(Runtime.cx);", `  if (rama::entry::dispatch(fn_idx, argptr)) {
    if (!Runtime.engine->run_event_loop())
      Runtime.engine->abort("(call) event loop error");
    return (uint32_t)&rama::entry::outcome;
  }

  JS::RootedVector<JS::Value> args(Runtime.cx);`)
    .replace(/static bool ReallocFn[^]*?\n\}/, "")
    .replace("JS_NewFunction(Runtime.cx, ReallocFn,", "JS_NewFunction(Runtime.cx, allocate_wire_bytes,")
    .replace("Runtime.free_list.clear();", `Runtime.free_list.clear();
  // Post-return follows result lifting. All byte lists have been copied.
  rama::entry::storage.reset();
  componentize::embedding::wire.reset(Runtime.cx);`)
    .replace(/namespace \{\n\nusing componentize::embedding::Runtime;[^]*?\} \/\/ namespace/, "")
    .replace("  Runtime.engine->incr_event_loop_interest();", "")
    .replace(/  \/\/ all calls are async[^]*?  \/\/ Handle singular returns/, `
  // StarlingMonkey runs queued jobs before checking event-loop interest.
  // Keep the result rooted across this checkpoint, which may allocate or GC.
  if (!Runtime.engine->run_event_loop()) {
    Runtime.engine->abort("(call) event loop error");
  }
  RootedValue ret(Runtime.cx, r);
  // Only has-global-function has a direct result in this WIT world.
  if (!fn->retptr && fn->ret.has_value() &&
      (fn->ret.value() != CoreVal::I32 || fn->retsize != sizeof(uint32_t) ||
       !ret.isInt32())) {
    Runtime.engine->abort("(call) unexpected direct result");
  }
  // Handle singular returns`);
  if (!adapted.includes("result->allocate(ptr, orig_size, org_align, new_size)") ||
      !adapted.includes("pending.allocated(ret, new_size)") ||
      !adapted.includes("entry::dispatch(fn_idx, argptr)") ||
      adapted.includes("ReallocFn") || !adapted.includes("wire.reset(Runtime.cx)") ||
      !adapted.includes("entry::storage.take(org_align, new_size)") ||
      !adapted.includes("entry::storage.reset()") ||
      !adapted.includes("Runtime.free_list.push_back(ret);") || adapted.includes("call_then_handler") ||
      adapted.includes("incr_event_loop_interest") ||
      !adapted.includes("unexpected direct result")) {
    throw new Error("Incomplete synchronous embedding transformation");
  }
  return adapted;
}
