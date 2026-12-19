#pragma once

#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace rama::host_call {

// The private WIT reply variant is 24 bytes, aligned for the f64 case.
// Wasmtime writes only the selected variant. Scalar replies need no lists.
// A snapshot or failure has one fresh byte-aligned allocation, even when
// empty. Only that live allocation can supply bytes to the decoder.
class Result {
  uint8_t small[16];
  uint8_t *data = nullptr;
  size_t size = 0;

public:
  alignas(8) uint8_t record[24] = {};
  Result() = default;
  Result(const Result &) = delete;
  Result &operator=(const Result &) = delete;
  ~Result() {
    if (data && data != small)
      std::free(data);
  }

  // Set only around the synchronous, non-reentrant core import. A trap
  // discards the store, so its suspended stack is never reused.
  static inline Result *active = nullptr;

  void *allocate(void *ptr, size_t old, size_t alignment, size_t length) {
    if (ptr || old || alignment != 1 || data)
      std::abort();
    size = length;
    data = size <= sizeof(small) ? small
                                 : static_cast<uint8_t *>(std::malloc(size));
    if (!data)
      std::abort();
    return data;
  }

  uint8_t tag() const {
    const auto tag = record[0];
    if (tag > 5 || (tag >= 4) != (data != nullptr))
      std::abort();
    return tag;
  }

  const uint8_t *bytes(uint32_t &length) const {
    // At 8 for snapshot, at 12 after an error kind for failure. Read
    // wasm32 fields via memcpy. Never form a pointer from a wire offset.
    const auto kind = tag();
    if (kind < 4)
      std::abort();
    const unsigned offset = kind == 4 ? 8 : 12;
    uint32_t address;
    std::memcpy(&address, record + offset, 4);
    std::memcpy(&length, record + offset + 4, 4);
    if (length != size ||
        address != static_cast<uint32_t>(reinterpret_cast<uintptr_t>(data)))
      std::abort();
    return data;
  }
};

} // namespace rama::host_call
