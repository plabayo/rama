#pragma once
#include "../../host-call.h"

// Native shell test double for the wasm32 canonical ABI. Only the wire
// address field is truncated. The adapter resolves it against the actual
// live allocation and does not dereference a truncated pointer.
namespace rama::host_call {
extern "C" void rama_host_invoke(uint32_t id, uint32_t has_receiver,
                                 uint32_t receiver, const uint8_t *input,
                                 uint32_t size, uint8_t *record) {
  MOZ_RELEASE_ASSERT(Result::active && record == Result::active->record);
  MOZ_RELEASE_ASSERT(size >= 5);
  MOZ_RELEASE_ASSERT((has_receiver && receiver == 42 && id == 4) ||
                     (!has_receiver && !receiver && id != 4));
  MOZ_RELEASE_ASSERT(input[0] == 6);
  auto put = [&](unsigned offset, const uint8_t *src, uint32_t length) {
    auto *data = Result::active->allocate(nullptr, 0, 1, length);
    if (length)
      std::memcpy(data, src, length);
    uint32_t address = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(data));
    std::memcpy(record + offset, &address, 4);
    std::memcpy(record + offset + 4, &length, 4);
  };
  MOZ_RELEASE_ASSERT(reinterpret_cast<uintptr_t>(record) % 8 == 0);
  std::memset(record, 0xa5, 24);
  if (id == 3) {
    record[0] = 5;
    record[8] = 3;
    const uint8_t message[] = {'b', 'a', 'd', 0, 0xc3, 0xa9};
    put(12, message, sizeof(message));
  } else if (id == 5) {
    record[0] = 5;
    record[8] = 1;
    const uint8_t message[] = {'a', 0, 'b'};
    put(12, message, sizeof(message));
  } else if (id == 0) {
    record[0] = 2;
    record[8] = 1;
  } else if (id == 1 && size == 6 && input[5] <= 3) {
    record[0] = input[5] < 2 ? input[5] : 2;
    record[8] = input[5] == 3;
  } else if (id == 1 && size == 14 && input[5] == 4) {
    record[0] = 3;
    std::memcpy(record + 8, input + 6, 8);
  } else {
    record[0] = 4;
    if (id == 1)
      put(8, input + 5, size - 5);
    else
      put(8, input, size);
  }
}
} // namespace rama::host_call
