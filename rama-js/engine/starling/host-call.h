#pragma once

#include "host-result.h"
#include "snapshot-reader.h"
#include <js/CallAndConstruct.h>
#include <js/CharacterEncoding.h>
#include <js/Conversions.h>
#include <js/Exception.h>
#include <js/String.h>
#include <js/experimental/TypedData.h>
#include <jsapi.h>
#include <jsfriendapi.h>

namespace rama::host_call {

// The splicer reuses this core import for the ordinary JS binding.
// Wasmtime checks its signature against engine.wit when linking.
extern "C" {
#ifdef __wasm32__
static_assert(sizeof(uintptr_t) == 4);
__attribute__((import_module("rama:js-engine/host@0.2.0"), import_name("invoke")))
#endif
void rama_host_invoke(uint32_t callback, uint32_t has_receiver,
                                uint32_t receiver, const uint8_t *arguments,
                                uint32_t size, uint8_t *outcome);
}

// Match the fixed arities in rama-js/src/func.rs. runtime.js checks the
// node budget for this many arguments before binding a variadic function.
constexpr unsigned max_arity = 12;

// The private pair [original function, result decoder] is traced in the
// native function's reserved slot. Never look up metadata on a JS prototype.
inline bool handler(JSContext *cx, const JS::CallArgs &args, unsigned index,
                    JS::MutableHandleValue out) {
  JS::RootedObject pair(
      cx, &js::GetFunctionNativeReserved(&args.callee(), 1).toObject());
  return JS_GetElement(cx, pair, index, out);
}

inline bool fallback(JSContext *cx, const JS::CallArgs &args) {
  JS::RootedValue original(cx);
  if (!handler(cx, args, 0, &original))
    return false;
  JS::RootedValue result(cx);
  if (args.isConstructing()) {
    JS::RootedObject target(cx, &args.newTarget().toObject());
    JS::RootedObject instance(cx);
    if (!JS::Construct(cx, original, target, args, &instance))
      return false;
    result.setObject(*instance);
  } else if (!JS::Call(cx, args.thisv(), original, args, &result)) {
    return false;
  }
  args.rval().set(result);
  return true;
}

inline void dispatch(Result &result, uint32_t id, bool has_receiver,
                     uint32_t receiver, const uint8_t *input, uint32_t size) {
  if (Result::active)
    std::abort();
  // Only Wasmtime's canonical result lowering can call the allocator here.
  // It cannot reenter this component. Clear the borrow before any JS call
  // (including the decoder). A trap or Rust panic poisons the store.
  Result::active = &result;
  rama_host_invoke(id, has_receiver, receiver, input, size, result.record);
  Result::active = nullptr;
}

// Construct a fresh intrinsic error in the caller's realm, without a JS
// helper frame. No script runs between construction and raising the error.
// The constructor just captured this call site, so the pending exception
// can share its traced SavedFrame stack. Never reuse an earlier error.
inline bool raise(JSContext *cx, JSProtoKey kind, JS::HandleValue message) {
  JS::RootedObject ctor(cx), error(cx);
  if (!JS_GetClassObject(cx, kind, &ctor))
    return false;
  JS::RootedValue fn(cx, JS::ObjectValue(*ctor));
  if (!JS::Construct(cx, fn, JS::HandleValueArray(message), &error))
    return false;
  JS::RootedValue value(cx, JS::ObjectValue(*error));
  JS::RootedObject stack(cx, JS::ExceptionStackOrNull(error));
  JS::SetPendingExceptionStack(cx, JS::ExceptionStack(cx, value, stack));
  return false;
}

template <bool Encoded>
bool finish(JSContext *cx, const JS::CallArgs &args, const Result &result) {
  // The discriminant selects the only initialized payload at offset 8.
  const auto tag = result.tag();
  switch (tag) {
  case 0:
    args.rval().setUndefined();
    return true;
  case 1:
    args.rval().setNull();
    return true;
  case 2:
    if (result.record[8] > 1)
      std::abort();
    args.rval().setBoolean(result.record[8] != 0);
    return true;
  case 3: {
    double n;
    std::memcpy(&n, result.record + 8, sizeof(n));
    args.rval().setNumber(JS::CanonicalizeNaN(n));
    return true;
  }
  }
  const bool ok = tag == 4;
  if (!ok && result.record[8] > 5)
    std::abort();
  uint32_t size;
  const auto *data = result.bytes(size);
  if (ok) {
    snapshot::Reader reader(cx, data, size);
    JS::RootedValue decoded(cx);
    switch (reader.read(&decoded)) {
    case snapshot::Status::Done:
      if (!reader.done())
        std::abort();
      args.rval().set(decoded);
      return true;
    case snapshot::Status::Error:
      return false;
    case snapshot::Status::Fallback:
      break;
    }
  }
  JS::RootedValueArray<2> argv(cx);
  argv[0].setInt32(ok ? -1 : result.record[8]);
  if (!ok) {
    // Repeated host exceptions fill the store buffer with edges
    // from tenured objects into the nursery. Allow more entries from
    // the first failure onward to amortize collections across calls.
    if (!snapshot::config.host_errors) {
      JS_SetGCParameter(cx, JSGC_STORE_BUFFER_ENTRIES, 4096);
      snapshot::config.host_errors = true;
    }
    // The WIT message is a valid Rust string. Copy exactly the selected
    // allocation, including embedded NUL or BOM, before calling JS.
    // Short, repeated ASCII failures can share immutable, GC-managed
    // atoms without pinning them or retaining any host buffer. The Latin-1
    // API takes an explicit byte count, so embedded zeros are preserved.
    JSString *message =
        size && snapshot::short_ascii(data, size)
            ? JS_AtomizeStringN(cx, reinterpret_cast<const char *>(data), size)
            : snapshot::copy_utf8(cx, data, size);
    if (!message)
      return false;
    argv[1].setString(message);
    // Limit errors need the private WeakMap marker in runtime.js.
    if (result.record[8] != 2)
      return raise(cx,
                   result.record[8] == 3 ? JSProto_TypeError : JSProto_Error,
                   argv[1]);
  } else {
    // Never expose canonical allocations or a Wasm memory view to script.
    JS::RootedObject copy(cx, JS_NewUint8Array(cx, size));
    if (!copy)
      return false;
    if (size) {
      JS::AutoCheckCannotGC nogc;
      bool shared = false;
      auto *dst = JS_GetUint8ArrayData(copy, &shared, nogc);
      MOZ_RELEASE_ASSERT(dst && !shared);
      std::memcpy(dst, data, size);
    }
    argv[1].setObject(*copy);
  }
  JS::RootedValue decoder(cx);
  if constexpr (Encoded) {
    decoder.set(args[3]);
  } else if (!handler(cx, args, 1, &decoder)) {
    return false;
  }
  return JS::Call(cx, JS::UndefinedHandleValue, decoder, argv, args.rval());
}

template <bool Variadic>
bool invoke(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (args.isConstructing())
    return fallback(cx, args);
  unsigned count = argc;
  if constexpr (Variadic) {
    if (count > max_arity)
      return fallback(cx, args);
  } else if (count) {
    // Native nargs is immutable even if a script redefines fn.length.
    const unsigned arity =
        JS_GetFunctionArity(JS_GetObjectFunction(&args.callee()));
    if (count > arity)
      count = arity;
  }
  const int32_t id = js::GetFunctionNativeReserved(&args.callee(), 0).toInt32();
  Result result;
  if (!count) {
    static constexpr uint8_t empty[] = {6, 0, 0, 0, 0};
    dispatch(result, id, false, 0, empty, sizeof(empty));
    return finish<false>(cx, args, result);
  }
  uint8_t bytes[512];
  snapshot::Writer input(cx, bytes);
  input.arguments(count);
  for (unsigned i = 0; i < count; ++i) {
    switch (input.append(args[i])) {
    case snapshot::Status::Fallback:
      return fallback(cx, args);
    case snapshot::Status::Error:
      return false;
    case snapshot::Status::Done:
      break;
    }
  }
  dispatch(result, id, false, 0, bytes, input.used);
  return finish<false>(cx, args, result);
}

// Large variadics, methods and unsupported values retain runtime.js's snapshot
// traversal, including receiver checks, getters, limits and lenient logging.
inline bool invoke_encoded(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (argc != 4 || !args[0].isNumber() ||
      !(args[1].isUndefined() || args[1].isNumber()) || !args[2].isObject() ||
      !JS_IsUint8Array(&args[2].toObject())) {
    JS_ReportErrorASCII(cx, "Invalid encoded host call");
    return false;
  }
  JS::RootedObject array(cx, &args[2].toObject());
  const size_t size = JS_GetTypedArrayByteLength(array);
  if (size < 5 || size > UINT32_MAX) {
    JS_ReportErrorASCII(cx, "Invalid encoded arguments");
    return false;
  }
  auto *input = static_cast<uint8_t *>(std::malloc(size));
  if (!input) {
    JS_ReportOutOfMemory(cx);
    return false;
  }
  {
    // The codec created a fresh unshared Uint8Array. Read exactly its view,
    // with no intervening GC or script access. Only the copy crosses Wasm.
    JS::AutoCheckCannotGC nogc;
    bool shared = false;
    const auto *src = JS_GetUint8ArrayData(array, &shared, nogc);
    MOZ_RELEASE_ASSERT(src && !shared);
    std::memcpy(input, src, size);
  }
  Result result;
  const bool receiver = args[1].isNumber();
  // A normal return consumes the input synchronously. A trap discards the
  // whole Wasm memory, including this private allocation.
  dispatch(result, JS::ToUint32(args[0].toNumber()), receiver,
           receiver ? JS::ToUint32(args[1].toNumber()) : 0, input, size);
  std::free(input);
  return finish<true>(cx, args, result);
}

inline bool bind(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (argc != 3 || !args[0].isInt32() || args[0].toInt32() < 0 ||
      (!args[1].isUndefined() &&
       (!args[1].isInt32() || unsigned(args[1].toInt32()) > max_arity)) ||
      !args[2].isObject()) {
    JS_ReportErrorASCII(cx, "Invalid native host binding");
    return false;
  }
  const bool variadic = args[1].isUndefined();
  const unsigned arity = variadic ? 0 : args[1].toInt32();
  JSNative call = variadic ? invoke<true> : invoke<false>;
  JSFunction *fn =
      js::NewFunctionWithReserved(cx, call, arity, JSFUN_CONSTRUCTOR, "fn");
  if (!fn)
    return false;
  JS::RootedObject obj(cx, JS_GetFunctionObject(fn));
  js::SetFunctionNativeReserved(obj, 0, args[0]);
  js::SetFunctionNativeReserved(obj, 1, args[2]);
  args.rval().setObject(*obj);
  return true;
}

} // namespace rama::host_call
