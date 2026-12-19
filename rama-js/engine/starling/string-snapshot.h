#pragma once

#include <cstring>
#include <js/CharacterEncoding.h>
#include <js/experimental/TypedData.h>
#include <jsapi.h>

namespace rama::js_engine::script_evaluator {

// The JS codec has already checked the node and byte budgets. Write a string
// or a short argument array directly into its final wire buffer. No raw
// pointers into SpiderMonkey storage survive an allocation or a GC.
inline bool string_snapshot(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (argc < 2 || argc > 3 || !args[0].isBoolean() || !args[1].isString() ||
      (argc == 3 && (!args[0].toBoolean() || !args[2].isString()))) {
    JS_ReportErrorASCII(cx, "Invalid string snapshot");
    return false;
  }
  const bool array = args[0].toBoolean();
  JS::Rooted<JSLinearString *> first(
      cx, JS_EnsureLinearString(cx, args[1].toString()));
  if (!first)
    return false;
  JS::Rooted<JSLinearString *> second(cx);
  if (argc == 3) {
    second = JS_EnsureLinearString(cx, args[2].toString());
    if (!second)
      return false;
  }
  const size_t a = JS::GetDeflatedUTF8StringLength(first);
  const size_t b = second ? JS::GetDeflatedUTF8StringLength(second) : 0;
  const uint64_t size =
      (array ? 5 : 0) + 5 + uint64_t(a) + (second ? 5 + uint64_t(b) : 0);
  // Both lengths are wasm32 size_t. The widened sum includes one five-byte
  // header per string and exactly one array header when requested. A
  // representable total also bounds each individual wire length.
  if (size > UINT32_MAX) {
    JS_ReportOutOfMemory(cx);
    return false;
  }
  JS::RootedObject result(cx, JS_NewUint8Array(cx, size));
  if (!result)
    return false;
  {
    // JS_NewUint8Array created an unshared, nonempty array in this realm.
    // The rooted array owns all size bytes. No JS calls, GC or allocation
    // may intervene between obtaining its possibly inline data and the
    // last write (js/experimental/TypedData.h). The rooted strings cannot
    // alias this fresh buffer. GetDeflatedUTF8StringLength is exact even
    // for lone surrogates (js/CharacterEncoding.h).
    JS::AutoCheckCannotGC nogc;
    bool shared = false;
    auto *out = JS_GetUint8ArrayData(result, &shared, nogc);
    MOZ_RELEASE_ASSERT(out && !shared);
    auto header = [&](uint8_t tag, uint32_t length) {
      *out++ = tag;
      // Wasm memory is little-endian. Lengths can be unaligned.
      std::memcpy(out, &length, sizeof(length));
      out += sizeof(length);
    };
    auto write = [&](JSLinearString *str, size_t length) {
      header(5, length);
      // Skip empty strings, including a final empty argument where out
      // already points one past the allocation.
      if (length) {
        JS::DeflateStringToUTF8Buffer(str,
                                      {reinterpret_cast<char *>(out), length});
        out += length;
      }
    };
    if (array)
      header(6, argc - 1);
    write(first, a);
    if (second)
      write(second, b);
  }
  args.rval().setObject(*result);
  return true;
}

} // namespace rama::js_engine::script_evaluator
