#pragma once

#include <cstddef>
#include <cstdint>

namespace rama::entry {

// Owned by one synchronous Wasm instance. Wasmtime lowers byte lists and
// the splicer then stages the flat parameters, all before call(). Every
// slot, including a zero-length list, is lent at most once until post_call.
// Host replies, guest outputs and nested JS calls have separate storage.
class Storage {
  uint8_t bytes[2][256];
  // The splicer writes flat i32s, read by the initializer as uint32_t.
  alignas(4) uint32_t params[16];
  unsigned count = 0;
  bool staged = false;

public:
  void *take(size_t alignment, size_t length) {
    if (alignment == 1 && count < 2 && length <= sizeof(bytes[0]))
      return bytes[count++];
    if (alignment == 4 && !staged && length <= sizeof(params)) {
      staged = true;
      return params;
    }
    return nullptr;
  }

  // Only original allocation bases can reach the ownership checks.
  // Never send an inline allocation to the SpiderMonkey allocator.
  bool owns(const void *p) const {
    return p == bytes[0] || p == bytes[1] || p == params;
  }

  void reset() {
    count = 0;
    staged = false;
  }
};
inline Storage storage;

} // namespace rama::entry
