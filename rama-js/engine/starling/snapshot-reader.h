#pragma once

#include "snapshot.h"

namespace rama::snapshot {

// Only Rust's validated Encoder output is eligible. The caller retains
// ownership of the complete non-GC allocation for the synchronous decode.
// Bound every read independently, including lengths and unaligned doubles.
// Objects are fresh and data properties are defined without invoking setters.
class Reader {
  JSContext *cx;
  const uint8_t *next;
  uint32_t remaining;

  template <typename T> bool take(T &value) {
    if (remaining < sizeof(T))
      return false;
    std::memcpy(&value, next, sizeof(T));
    next += sizeof(T);
    remaining -= sizeof(T);
    return true;
  }

  Status string(JS::MutableHandleString out) {
    uint32_t size;
    if (!take(size) || size > remaining)
      return Status::Fallback;
    if (!size) {
      out.set(JS_GetEmptyString(cx));
      return Status::Done;
    }
    out.set(copy_utf8(cx, next, size));
    if (!out)
      return Status::Error;
    next += size;
    remaining -= size;
    return Status::Done;
  }

  MOZ_NEVER_INLINE Status container(bool array, unsigned depth,
                                    JS::MutableHandleValue out) {
    uint32_t count;
    if (depth >= max_depth || !take(count) || count > remaining || count > 512)
      return Status::Fallback;
    if (array) {
      // Root all items across recursive allocation, then create the dense
      // array in one operation. No inherited setters are consulted.
      JS::RootedValueVector items(cx);
      auto status = sequence(items, count, depth + 1);
      if (status != Status::Done)
        return status;
      JSObject *list = JS::NewArrayObject(cx, items);
      if (!list)
        return Status::Error;
      out.setObject(*list);
      return Status::Done;
    }
    JS::RootedObject obj(cx, JS_NewPlainObject(cx));
    if (!obj)
      return Status::Error;
    JS::RootedString key(cx);
    JS::RootedId id(cx);
    JS::RootedValue item(cx);
    for (uint32_t i = 0; i < count; ++i) {
      auto status = string(&key);
      if (status != Status::Done)
        return status;
      if (!JS_StringToId(cx, key, &id))
        return Status::Error;
      status = read(&item, depth + 1);
      if (status != Status::Done)
        return status;
      if (!JS_DefinePropertyById(cx, obj, id, item, JSPROP_ENUMERATE))
        return Status::Error;
    }
    out.setObject(*obj);
    return Status::Done;
  }

  Status sequence(JS::RootedValueVector &args, uint32_t count, unsigned depth) {
    if (!args.resize(count))
      return Status::Error;
    for (uint32_t i = 0; i < count; ++i) {
      auto status = read(args[i], depth);
      if (status != Status::Done)
        return status;
    }
    return Status::Done;
  }

public:
  Reader(JSContext *cx, const uint8_t *data, uint32_t length)
      : cx(cx), next(data), remaining(length) {}

  bool done() const { return remaining == 0; }

  MOZ_ALWAYS_INLINE Status read(JS::MutableHandleValue out,
                                unsigned depth = 0) {
    uint8_t tag;
    if (!take(tag))
      return Status::Fallback;
    switch (tag) {
    case 0:
      out.setUndefined();
      break;
    case 1:
      out.setNull();
      break;
    case 2:
    case 3:
      out.setBoolean(tag == 3);
      break;
    case 4: {
      double n;
      if (!take(n))
        return Status::Fallback;
      out.setNumber(JS::CanonicalizeNaN(n));
      break;
    }
    case 5: {
      JS::RootedString s(cx);
      auto status = string(&s);
      if (status != Status::Done)
        return status;
      out.setString(s);
      break;
    }
    case 6:
    case 7:
      return container(tag == 6, depth, out);
    default:
      return Status::Fallback;
    }
    return Status::Done;
  }

  Status arguments(JS::RootedValueArray<2> &small,
                   JS::RootedValueVector &large, uint32_t &count) {
    uint8_t tag;
    if (!take(tag) || tag != 6 || !take(count) || count > remaining ||
        count > 64)
      return Status::Fallback;
    if (count <= small.length()) {
      for (uint32_t i = 0; i < count; ++i) {
        auto status = read(small[i]);
        if (status != Status::Done)
          return status;
      }
    } else {
      auto status = sequence(large, count, 0);
      if (status != Status::Done)
        return status;
    }
    return done() ? Status::Done : Status::Fallback;
  }
};
} // namespace rama::snapshot
