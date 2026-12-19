#pragma once

#include <cstring>
#include <js/Array.h>
#include <js/CallAndConstruct.h>
#include <js/CharacterEncoding.h>
#include <js/Conversions.h>
#include <js/GCAPI.h>
#include <js/Object.h>
#include <js/PropertyAndElement.h>
#include <js/PropertyDescriptor.h>
#include <js/String.h>
#include <js/WeakMap.h>
#include <js/experimental/TypedData.h>
#include <jsapi.h>
#include <jsfriendapi.h>

namespace rama::snapshot {

// One configured realm per Wasm instance. All references are traced, even
// across host calls and job checkpoints. The instance owns the roots until
// its memory is discarded. No JS property lookup can replace either hook.
struct Config {
  JS::PersistentRootedObject hosts;
  JS::PersistentRootedValue finish, evaluate;
  uint32_t depth, nodes, array, properties, strings;
  bool host_errors = false;
};
inline Config config;

inline bool configure(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (argc != 8 || config.hosts.initialized() || !args[0].isObject() ||
      !JS::IsWeakMapObject(&args[0].toObject()) || !args[1].isObject() ||
      !JS::IsCallable(&args[1].toObject()) || !args[7].isObject() ||
      !JS::IsCallable(&args[7].toObject())) {
    JS_ReportErrorASCII(cx, "Invalid snapshot configuration");
    return false;
  }
  for (unsigned i = 2; i < 7; ++i) {
    if (!args[i].isNumber() ||
        args[i].toNumber() != JS::ToUint32(args[i].toNumber())) {
      JS_ReportErrorASCII(cx, "Invalid snapshot limit");
      return false;
    }
  }
  // Shorter minor collections bound pause times in pure JS loops.
  // Host failures have a different allocation profile (host-call.h).
  JS_SetGCParameter(cx, JSGC_STORE_BUFFER_ENTRIES, 1536);
  config.hosts.init(cx, &args[0].toObject());
  config.finish.init(cx, args[1]);
  config.evaluate.init(cx, args[7]);
  config.depth = JS::ToUint32(args[2].toNumber());
  config.nodes = JS::ToUint32(args[3].toNumber());
  config.array = JS::ToUint32(args[4].toNumber());
  config.properties = JS::ToUint32(args[5].toNumber());
  config.strings = JS::ToUint32(args[6].toNumber());
  args.rval().setUndefined();
  return true;
}

// Only plain own data is eligible. A refusal must be side-effect free:
// runtime.js will perform the complete traversal, including getter order,
// inherited array elements, cycles, precise errors and lenient arguments.
enum class Status { Done, Fallback, Error };
constexpr unsigned max_depth = 8;

// Short ASCII strings are already UTF-8. Full words are loaded by
// memcpy, including from unaligned input. Never read beyond the slice.
inline bool short_ascii(const uint8_t *p, size_t n) {
  if (n > 64)
    return false;
  while (n >= 8) {
    uint64_t word;
    std::memcpy(&word, p, 8);
    if (word & 0x8080808080808080ULL)
      return false;
    n -= 8;
    p += 8;
  }
  for (size_t i = 0; i < n; ++i) {
    if (p[i] & 0x80)
      return false;
  }
  return true;
}

inline JSString *copy_utf8(JSContext *cx, const uint8_t *p, size_t size) {
  if (!size)
    return JS_GetEmptyString(cx);
  const char *chars = reinterpret_cast<const char *>(p);
  return short_ascii(p, size)
             ? JS_NewStringCopyN(cx, chars, size)
             : JS_NewStringCopyUTF8N(cx, JS::UTF8Chars(chars, size));
}

class Writer {
  JSContext *cx;
  uint8_t *data;
  uint32_t capacity;
  uint32_t nodes = config.nodes;
  uint32_t strings = config.strings;

  Status string(JSString *value) {
    if (capacity - used < 4)
      return Status::Fallback;
    const uint32_t space = capacity - used - 4;
    const uint32_t available = strings < space ? strings : space;
    const size_t units = JS::GetStringLength(value);
    if (units > available)
      return Status::Fallback;
    if (units && units <= 64 && JS_StringIsLinear(value) &&
        JS::StringHasLatin1Chars(value)) {
      // The input is rooted by the caller. The borrowed view ends
      // before any allocation or fallback. The destination is separate
      // stack storage, with room for both the length and the bytes.
      JS::AutoCheckCannotGC nogc;
      auto *chars = JS::GetLatin1LinearStringChars(
          nogc, JS_ASSERT_STRING_IS_LINEAR(value));
      if (short_ascii(chars, units)) {
        const auto size = static_cast<uint32_t>(units);
        std::memcpy(data + used, &size, 4);
        std::memcpy(data + used + 4, chars, size);
        used += 4 + size;
        strings -= size;
        return Status::Done;
      }
    }
    JS::Rooted<JSLinearString *> s(cx, JS_EnsureLinearString(cx, value));
    if (!s)
      return Status::Error;
    // UTF-8 needs at most three bytes per UTF-16 code unit. Deflation
    // silently truncates when short, so check the exact length near a limit.
    if (units > available / 3 && JS::GetDeflatedUTF8StringLength(s) > available)
      return Status::Fallback;
    uint32_t size =
        units ? JS::DeflateStringToUTF8Buffer(
                    s, {reinterpret_cast<char *>(data + used + 4), available})
              : 0;
    std::memcpy(data + used, &size, 4);
    used += 4 + size;
    strings -= size;
    return Status::Done;
  }

  MOZ_NEVER_INLINE Status object(JS::HandleValue value, unsigned depth) {
    if (capacity - used < 5 || depth >= max_depth)
      return Status::Fallback;
    JS::RootedObject obj(cx, &value.toObject());
    const JSClass *clasp = JS::GetClass(obj);
    const bool array = clasp == js::ProtoKeyToClass(JSProto_Array);
    if (!array && clasp != js::ObjectClassPtr)
      return Status::Fallback;
    JS::RootedValue entry(cx);
    if (!JS::GetWeakMapEntry(cx, config.hosts, value, &entry))
      return Status::Error;
    if (!entry.isUndefined())
      return Status::Fallback;

    JS::RootedVector<JS::PropertyKey> keys(cx);
    uint32_t count;
    if (array) {
      if (!JS::GetArrayLength(cx, obj, &count))
        return Status::Error;
      if (count > config.array || count > capacity - used - 5)
        return Status::Fallback;
    } else {
      constexpr unsigned flags =
          JSITER_OWNONLY | JSITER_HIDDEN | JSITER_SYMBOLS;
      if (!js::GetPropertyKeys(cx, obj, flags, &keys))
        return Status::Error;
      if (keys.length() > config.properties)
        return Status::Fallback;
      count = keys.length();
    }
    // Reserve all edges before skipping functions and symbol keys.
    if (count > nodes)
      return Status::Fallback;
    nodes -= count;
    uint32_t written = 0;
    const uint32_t start = used;
    used += 5;
    data[start] = array ? 6 : 7;
    JS::RootedId id(cx);
    JS::Rooted<mozilla::Maybe<JS::PropertyDescriptor>> desc(cx);
    for (uint32_t i = 0; i < count; ++i) {
      if (array) {
        id = JS::PropertyKey::Int(i);
      } else {
        id = keys[i];
        if (id.isSymbol())
          continue;
        if (!id.isString())
          return Status::Fallback;
      }
      if (!JS_GetOwnPropertyDescriptorById(cx, obj, id, &desc))
        return Status::Error;
      if (desc.isNothing() || !desc->hasValue())
        return Status::Fallback;
      entry.set(desc->value());
      if (!array) {
        if (entry.isObject() && JS::IsCallable(&entry.toObject()))
          continue;
        auto status = string(id.toString());
        if (status != Status::Done)
          return status;
      }
      auto status = append(entry, depth + 1);
      if (status != Status::Done)
        return status;
      ++written;
    }
    std::memcpy(data + start + 1, &written, 4);
    return Status::Done;
  }

public:
  uint32_t used = 0;

  // The caller owns a fixed array for the entire traversal. No view is
  // published until Done. Only subtract used after maintaining used <= N.
  template <size_t N>
  Writer(JSContext *cx, uint8_t (&storage)[N])
      : cx(cx), data(storage), capacity(N) {
    static_assert(N >= 5 && N <= INT32_MAX);
  }

  void arguments(uint32_t count) {
    data[0] = 6;
    std::memcpy(data + 1, &count, 4);
    used = 5;
  }

  MOZ_ALWAYS_INLINE Status append(JS::HandleValue v, unsigned depth = 0) {
    if (!depth) {
      if (!nodes)
        return Status::Fallback;
      --nodes;
    }
    if (depth > config.depth || used == capacity)
      return Status::Fallback;
    if (v.isUndefined() || v.isNull() || v.isBoolean()) {
      data[used++] = v.isUndefined() ? 0
                     : v.isNull()    ? 1
                     : v.toBoolean() ? 3
                                     : 2;
    } else if (v.isNumber()) {
      if (capacity - used < 9)
        return Status::Fallback;
      data[used++] = 4;
      double n = v.toNumber();
      std::memcpy(data + used, &n, sizeof(n));
      used += sizeof(n);
    } else if (v.isString()) {
      data[used++] = 5;
      return string(v.toString());
    } else if (v.isObject()) {
      return object(v, depth);
    } else {
      return Status::Fallback;
    }
    return Status::Done;
  }
};

} // namespace rama::snapshot
