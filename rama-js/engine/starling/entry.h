#pragma once

#include "entry-storage.h"
#include "snapshot-reader.h"
#include <js/Exception.h>

namespace rama::entry {
using snapshot::Status;

// These four exports have only flat (address, byte length) pairs. Retain
// identities from the canonical allocator itself. Never reconstruct a
// pointer from an offset, or release one supplied by JavaScript.
struct Input {
  uint8_t *data = nullptr;
  uint32_t size = 0;

  bool matches(const uint32_t *pair) const {
    return data && reinterpret_cast<uintptr_t>(data) == pair[0] &&
           size == pair[1];
  }
};
struct Inputs {
  Input older, latest;
  void allocated(void *ptr, size_t size) {
    older = latest;
    latest = {static_cast<uint8_t *>(ptr), static_cast<uint32_t>(size)};
  }
};
inline Inputs pending;

// One synchronous export per store. The splicer consumes the direct return
// or Wasmtime lifts the record and byte lists before post_call resets wire.
// Every field is initialized, including the absent kind and thrown options.
// engine.wit uses little-endian wasm32 and four-byte record alignment.
struct alignas(4) Outcome {
  uint8_t bytes[32];

  void list(unsigned offset, const uint8_t *data, uint32_t length) {
    const auto address =
        static_cast<uint32_t>(reinterpret_cast<uintptr_t>(data));
    std::memcpy(bytes + offset, &address, 4);
    std::memcpy(bytes + offset + 4, &length, 4);
  }

  template <typename Buffer>
  bool copy(JSContext *cx, Buffer &wire, unsigned offset,
            JS::HandleValue value) {
    if (!value.isObject() || !JS_IsUint8Array(&value.toObject()))
      return false;
    JS::RootedObject array(cx, &value.toObject());
    const size_t size = JS_GetTypedArrayByteLength(array);
    if (!size)
      return true;
    auto *dst = static_cast<uint8_t *>(wire.allocate(cx, size));
    if (!dst)
      return false;
    // The private JS codec produced an unshared view. Allocation happens
    // before acquiring a raw pointer. No GC or JS runs during the copy.
    JS::AutoCheckCannotGC nogc;
    bool shared = false;
    auto *src = JS_GetUint8ArrayData(array, &shared, nogc);
    MOZ_RELEASE_ASSERT(src && !shared);
    std::memcpy(dst, src, size);
    list(offset, dst, size);
    return true;
  }

  template <typename Buffer>
  bool finish(JSContext *cx, Buffer &wire, bool threw, JS::HandleValue value,
              bool script) {
    if (!threw) {
      uint8_t storage[2048];
      snapshot::Writer writer(cx, storage);
      switch (writer.append(value)) {
      case Status::Done: {
        auto *dst = static_cast<uint8_t *>(wire.allocate(cx, writer.used));
        if (!dst)
          return false;
        std::memcpy(dst, storage, writer.used);
        bytes[0] = 1;
        list(12, dst, writer.used);
        return true;
      }
      case Status::Error:
        return false;
      case Status::Fallback:
        break;
      }
    }

    // Only the result can fall back here. Never invoke a function twice.
    JS::RootedValueArray<3> args(cx);
    args[0].setBoolean(threw);
    args[1].set(value);
    args[2].setBoolean(script);
    JS::RootedValue result(cx), field(cx);
    if (!JS::Call(cx, JS::UndefinedHandleValue, snapshot::config.finish, args,
                  &result) ||
        !result.isObject())
      return false;
    JS::RootedObject fields(cx, &result.toObject());
    if (!JS_GetElement(cx, fields, 0, &field) || !field.isInt32())
      return false;
    int32_t kind = field.toInt32();
    if (!JS_GetElement(cx, fields, 1, &field))
      return false;
    if (kind == -1) {
      bytes[0] = 1;
      return copy(cx, wire, 12, field);
    }
    if (kind < 0 || kind > 5 || !copy(cx, wire, 4, field))
      return false;
    bytes[1] = 1;
    bytes[2] = kind;
    if (!JS_GetElement(cx, fields, 2, &field))
      return false;
    if (!field.isUndefined()) {
      bytes[20] = 1;
      return copy(cx, wire, 24, field);
    }
    return true;
  }
};
inline Outcome outcome;

// These indices and their flat signatures are checked by sync-bindings.mjs.
enum class Operation : unsigned { Exec = 5, Evaluate, Call, Lookup };

// Only the property key is reusable. The function itself can change
// between any two calls. Keep one bounded copy of its UTF-8 spelling,
// including embedded NULs, and trace the id across moving collections.
struct Name {
  JS::PersistentRootedId key;
  uint8_t bytes[64];
  uint32_t length = 0;

  bool resolve(JSContext *cx, Input input, JS::MutableHandleId out) {
    if (key.initialized() && length == input.size &&
        (!length || !std::memcmp(bytes, input.data, length))) {
      out.set(key.get());
      return true;
    }
    JS::RootedString name(cx, snapshot::copy_utf8(cx, input.data, input.size));
    if (!name || !JS_StringToId(cx, name, out))
      return false;
    if (input.size <= sizeof(bytes)) {
      if (!key.initialized())
        key.init(cx);
      key.set(out.get());
      length = input.size;
      if (length)
        std::memcpy(bytes, input.data, length);
    }
    return true;
  }
};
inline Name last_name;

// The embedding has entered the script realm. Look up the current own data
// property on every call, without executing an accessor or trusting globals.
template <typename Buffer>
Status invoke(JSContext *cx, JS::HandleObject global, Operation op, Input name,
              const Input *input, Buffer &wire, Outcome &out) {
  out = {};
  JS::RootedValue fn(cx);
  // Root both argument stores until JS::Call returns. The short form
  // avoids a vector allocation while decoding the usual URL and host.
  JS::RootedValueArray<2> small(cx);
  JS::RootedValueVector large(cx);
  uint32_t count = 1;
  const bool script = op == Operation::Exec || op == Operation::Evaluate;
  if (script) {
    JS::RootedString key(cx, snapshot::copy_utf8(cx, name.data, name.size));
    if (!key)
      return Status::Error;
    fn.set(snapshot::config.evaluate);
    small[0].setString(key);
  } else {
    JS::RootedId id(cx);
    JS::Rooted<mozilla::Maybe<JS::PropertyDescriptor>> desc(cx);
    if (!last_name.resolve(cx, name, &id) ||
        !JS_GetOwnPropertyDescriptorById(cx, global, id, &desc))
      return Status::Error;
    const bool found = desc.isSome() && desc->hasValue() &&
                       desc->value().isObject() &&
                       JS::IsCallable(&desc->value().toObject());
    if (op == Operation::Lookup) {
      out.bytes[0] = found;
      return Status::Done;
    }
    if (!found)
      return Status::Fallback;
    fn.set(desc->value());
    snapshot::Reader reader(cx, input->data, input->size);
    auto status = reader.arguments(small, large, count);
    if (status != Status::Done)
      return status;
  }
  JS::RootedValue result(cx);
  const auto argv = count <= small.length()
                        ? JS::HandleValueArray::subarray(small, 0, count)
                        : JS::HandleValueArray(large);
  const bool threw = !JS::Call(cx, global, fn, argv, &result);
  if (threw) {
    if (!JS_GetPendingException(cx, &result))
      return Status::Error;
    JS_ClearPendingException(cx);
  }
  if (!threw && op == Operation::Exec) {
    out.bytes[0] = 1;
    return Status::Done;
  }
  return out.finish(cx, wire, threw, result, script) ? Status::Done
                                                     : Status::Error;
}

#ifdef __wasm32__
// The checked splicer passes 4 i32s for call and 2 for the other three.
// Their input lists were allocated by Wasmtime immediately before this
// export, followed by the separate four-aligned splicer parameter block.
inline bool dispatch(unsigned index, const void *params) {
  using namespace componentize::embedding;
  const Inputs inputs = pending;
  pending = {};
  if ((index < 5 || index > 8) || !snapshot::config.hosts.initialized())
    return false;
  const auto op = static_cast<Operation>(index);
  const bool call = op == Operation::Call;
  uint32_t pairs[4];
  std::memcpy(pairs, params, call ? 16 : 8);
  const Input name = call ? inputs.older : inputs.latest;
  if (!name.matches(pairs) || (call && !inputs.latest.matches(pairs + 2)))
    return false;
  JS::RootedObject global(Runtime.cx, Runtime.engine->global());
  switch (invoke(Runtime.cx, global, op, name, call ? &inputs.latest : nullptr,
                 wire, outcome)) {
  case Status::Done:
    return true;
  case Status::Fallback:
    return false;
  case Status::Error:
    Runtime.engine->abort("(call) native export failed");
  }
  std::abort();
}
#endif
} // namespace rama::entry
