#pragma once

// Compiled only into the standalone test shell. The production component
// never exposes these entry points to user scripts.
#include "../../entry.h"
#include "../../string-snapshot.h"
#include "mock-host.h"

struct EntryBuffer {
  uint8_t bytes[8192];
  size_t used = 0;
  void *allocate(JSContext *, size_t size) {
    MOZ_RELEASE_ASSERT(size <= sizeof(bytes) - used);
    auto *dst = bytes + used;
    used += size;
    return dst;
  }
};

static bool testEntry(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  using namespace rama::entry;
  if (!argc) {
    last_name.key.reset();
    rama::snapshot::config.hosts.reset();
    rama::snapshot::config.finish.reset();
    rama::snapshot::config.evaluate.reset();
    args.rval().setUndefined();
    return true;
  }
  if (argc != 1 || !args[0].isInt32() || args[0].toInt32() < 5 ||
      args[0].toInt32() > 8 || !rama::snapshot::config.hosts.initialized()) {
    JS_ReportErrorASCII(cx, "Invalid test entry");
    return false;
  }
  JS::RootedObject global(cx, JS::CurrentGlobalOrNull(cx));
  Storage scratch;
  auto *first = scratch.take(1, 0);
  auto *second = scratch.take(1, 256);
  auto *flat = scratch.take(4, 64);
  MOZ_RELEASE_ASSERT(first && second && flat && first != second);
  MOZ_RELEASE_ASSERT(scratch.owns(first) && scratch.owns(second) &&
                     scratch.owns(flat) && !scratch.owns(&args));
  MOZ_RELEASE_ASSERT(reinterpret_cast<uintptr_t>(flat) % 4 == 0);
  MOZ_RELEASE_ASSERT(!scratch.take(1, 1) && !scratch.take(4, 4));
  std::memset(second, 0xaa, 256);
  std::memset(flat, 0xaa, 64);
  scratch.reset();
  MOZ_RELEASE_ASSERT(!scratch.take(1, 257) && !scratch.take(4, 65) &&
                     !scratch.take(8, 8) && scratch.take(1, 1) == first);

  uint8_t name[] = "fixture";
  uint8_t values[] = {6, 1, 0, 0,  0, 7, 1, 0, 0, 0, 1,
                      0, 0, 0, 97, 5, 1, 0, 0, 0, 97};
  Outcome out;
  EntryBuffer buf;
  Input label{name, 7};
  for (uint32_t n = 0; n < sizeof(values); n++) {
    Input invalid{values, n};
    MOZ_RELEASE_ASSERT(invoke(cx, global, Operation::Call, label, &invalid, buf,
                              out) == Status::Fallback);
  }
  Input input{values, sizeof(values)};
  auto op = static_cast<Operation>(args[0].toInt32());
  if (invoke(cx, global, op, label, &input, buf, out) != Status::Done) {
    JS_ReportErrorASCII(cx, "Invocation failed");
    return false;
  }
  if (op == Operation::Lookup || op == Operation::Exec) {
    args.rval().setBoolean(out.bytes[0]);
    return true;
  }
  if (!out.bytes[0]) {
    MOZ_RELEASE_ASSERT(out.bytes[1] && out.bytes[20] && buf.used == 2);
    args.rval().setInt32(out.bytes[2]);
    return true;
  }
  uint32_t length;
  std::memcpy(&length, out.bytes + 16, 4);
  MOZ_RELEASE_ASSERT(buf.used == length);
  rama::snapshot::Reader reader(cx, buf.bytes, length);
  JS::RootedValue result(cx);
  MOZ_RELEASE_ASSERT(reader.read(&result) == Status::Done && reader.done());
  args.rval().set(result);
  return true;
}
