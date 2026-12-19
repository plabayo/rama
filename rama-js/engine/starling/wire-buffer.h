#pragma once

#include <js/GCAPI.h>

// Included by the generated embedding after embedding.h. Native export
// results and the private initializer's byte-list and UTF-8 lowerings
// request fresh, byte-aligned storage. The native host
// import uses separate result storage (host-result.h). WASI and SpiderMonkey
// allocations also have independent lifetimes.
namespace componentize::embedding {

struct WireBuffer {
  // One instance per Wasm memory. Calls cannot overlap, including while
  // draining jobs. A trap poisons the store so it cannot reuse a live range.
  uint8_t bytes[4096];
  size_t used = 0;
  bool large_transfer = false;

  void reset(JSContext *cx) {
    used = 0;
    // A multi-megabyte payload may have several temporary JS copies.
    // Wasm has a separate memory ceiling that the JS heap does not see.
    // Collect only after all borrowed results have been lifted.
    if (large_transfer) {
      large_transfer = false;
      JS_GC(cx);
    }
  }

  void *allocate(JSContext *cx, size_t size) {
    // used starts at zero and grows by at most the remaining capacity.
    // Allocate one byte even for empty lists so no two live ranges alias.
    if (!size)
      size = 1;
    if (size <= sizeof(bytes) - used) {
      auto *ptr = bytes + used;
      used += size;
      return ptr;
    }
    // Only fresh allocations go on the embedding's post-return list.
    // JS_free pairs with JS_malloc. The list retains the allocation, not
    // a pointer to a movable JS object. No resizing or ownership transfer.
    if (size >= 1024 * 1024)
      large_transfer = true;
    void *ptr = JS_malloc(cx, size);
    if (ptr)
      Runtime.free_list.push_back(ptr);
    return ptr;
  }
};

static WireBuffer wire;

static bool allocate_wire_bytes(JSContext *cx, unsigned argc, JS::Value *vp) {
  JS::CallArgs args = JS::CallArgsFromVp(argc, vp);
  if (argc != 4 || !args[0].isInt32() || args[0].toInt32() != 0 ||
      !args[1].isInt32() || args[1].toInt32() != 0 || !args[2].isInt32() ||
      args[2].toInt32() != 1 || !args[3].isInt32() || args[3].toInt32() < 0) {
    JS_ReportErrorASCII(cx, "Invalid wire allocation");
    return false;
  }
  void *ptr = wire.allocate(cx, static_cast<size_t>(args[3].toInt32()));
  if (!ptr)
    return false;
  static_assert(sizeof(uintptr_t) == sizeof(uint32_t));
  args.rval().setInt32(static_cast<int32_t>(reinterpret_cast<uintptr_t>(ptr)));
  return true;
}

} // namespace componentize::embedding
