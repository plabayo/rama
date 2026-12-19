// The native adapter shares the splicer's single WIT host import.
import "rama:js-engine/host@0.2.0";

const realmGlobal = globalThis;
const configureCodec = realmGlobal.__rama_configure_codec__;
const invokeEncoded = realmGlobal.__rama_invoke_encoded__;
const bindHost = realmGlobal.__rama_bind_host__;
const stringSnapshot = realmGlobal.__rama_string_snapshot__;
const evaluateScript = realmGlobal.__rama_evaluate_script__;
const takeParseFailure = realmGlobal.__rama_take_parse_failure__;
const IntrinsicError = Error;
const IntrinsicTypeError = TypeError;
const IntrinsicRangeError = RangeError;
const IntrinsicInternalError = realmGlobal.InternalError;
const IntrinsicArray = Array;
const IntrinsicSet = Set;
const IntrinsicWeakMap = WeakMap;
const IntrinsicUint8Array = Uint8Array;
const IntrinsicDataView = DataView;
const stringConvert = String;
const stringSlice = String.prototype.slice;
const numberIsInteger = Number.isInteger;
const numberIsSafeInteger = Number.isSafeInteger;
const mathCeil = Math.ceil;
const mathMax = Math.max;
const mathMin = Math.min;
const objectCreate = Object.create;
const objectDefineProperty = Object.defineProperty;
const objectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const objectHasOwn = Object.hasOwn;
const functionHasInstance = Function.prototype[Symbol.hasInstance];
const stringCharCodeAt = String.prototype.charCodeAt;
const reflectApply = Reflect.apply;
const reflectDeleteProperty = Reflect.deleteProperty;
const reflectGet = Reflect.get;
const reflectOwnKeys = Reflect.ownKeys;
const arrayIsArray = Array.isArray;
const setAdd = Set.prototype.add;
const setDelete = Set.prototype.delete;
const setHas = Set.prototype.has;
const weakMapGet = WeakMap.prototype.get;
const weakMapHas = WeakMap.prototype.has;
const weakMapSet = WeakMap.prototype.set;
// The fallback reader and writer handle private Uint8Array views. Capture
// the intrinsic getters before user code can shadow their metadata.
const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const viewGetter = name => Function.prototype.call.bind(
  objectGetOwnPropertyDescriptor(typedArrayPrototype, name).get,
);
const bufferOf = viewGetter("buffer");
const offsetOf = viewGetter("byteOffset");
const lengthOf = viewGetter("byteLength");
const typedArraySet = Uint8Array.prototype.set;
const dataViewGetFloat64 = DataView.prototype.getFloat64;
const dataViewSetFloat64 = DataView.prototype.setFloat64;
const setNumber = Function.prototype.call.bind(dataViewSetFloat64);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const textEncoderEncode = TextEncoder.prototype.encode;
const textDecoderDecode = TextDecoder.prototype.decode;

if (
  typeof configureCodec !== "function" ||
  typeof invokeEncoded !== "function" ||
  typeof bindHost !== "function" ||
  typeof stringSnapshot !== "function" ||
  typeof evaluateScript !== "function" ||
  typeof takeParseFailure !== "function"
) {
  throw new IntrinsicError("Rama's native Script evaluator is unavailable");
}
if (
  !reflectApply(reflectDeleteProperty, Reflect, [realmGlobal, "__rama_configure_codec__"])
  || !reflectApply(reflectDeleteProperty, Reflect, [realmGlobal, "__rama_invoke_encoded__"])
  || !reflectApply(reflectDeleteProperty, Reflect, [realmGlobal, "__rama_bind_host__"])
  || !reflectApply(reflectDeleteProperty, Reflect, [realmGlobal, "__rama_string_snapshot__"])
  || !reflectApply(reflectDeleteProperty, Reflect, [realmGlobal, "__rama_evaluate_script__"])
  || !reflectApply(reflectDeleteProperty, Reflect, [realmGlobal, "__rama_take_parse_failure__"])
) {
  throw new IntrinsicError("Rama's native Script evaluator could not be sealed");
}

const hostObjectMetadata = new IntrinsicWeakMap();
const markedErrorKinds = new IntrinsicWeakMap();

let options;

class BoundaryError extends IntrinsicError {
  constructor(kind, message) {
    super(message);
    reflectApply(weakMapSet, markedErrorKinds, [this, kind]);
  }
}

function encodeText(value) {
  return reflectApply(textEncoderEncode, textEncoder, [value]);
}

function decodeText(value) {
  return reflectApply(textDecoderDecode, textDecoder, [value]);
}

function success(value = undefined, encodeValue = true) {
  return {
    ok: true,
    kind: undefined,
    message: "",
    payload: encodeValue ? encode(value) : new IntrinsicUint8Array(),
    thrown: undefined,
  };
}

function boundedText(value, maxBytes = 4096) {
  let text;
  try {
    text = stringConvert(value);
  } catch {
    return "script threw a value that could not be rendered";
  }
  if (lengthOf(encodeText(text)) <= maxBytes) {
    return text;
  }

  let low = 0;
  let high = text.length;
  while (low < high) {
    const middle = mathCeil((low + high) / 2);
    if (lengthOf(encodeText(reflectApply(stringSlice, text, [0, middle]))) <= maxBytes) {
      low = middle;
    } else {
      high = middle - 1;
    }
  }
  if (low > 0) {
    const code = reflectApply(stringCharCodeAt, text, [low - 1]);
    if (code >= 0xd800 && code <= 0xdbff) {
      low -= 1;
    }
  }
  return `${reflectApply(stringSlice, text, [0, low])}… (truncated)`;
}

function isInstance(value, constructor) {
  // Prototype inspection can itself throw, for example on a revoked proxy.
  // Never replace the original exception while trying to classify it.
  try {
    return reflectApply(functionHasInstance, constructor, [value]);
  } catch {
    return false;
  }
}

function errorMessage(error) {
  try {
    if (isInstance(error, BoundaryError)) {
      return boundedText(error.message);
    }
    if (isInstance(error, IntrinsicError)) {
      return boundedText(`${error.name}: ${error.message}`);
    }
    return boundedText(`script threw: ${stringConvert(error)}`);
  } catch {
    return "script threw a value that could not be rendered";
  }
}

function failure(error, fallbackKind = "throw") {
  const markedKind =
    typeof error === "object" && error !== null
      ? reflectApply(weakMapGet, markedErrorKinds, [error])
      : undefined;
  const engineLimitKind =
    typeof IntrinsicInternalError === "function" && isInstance(error, IntrinsicInternalError)
      ? "limit-exceeded"
      : undefined;
  const kind = markedKind ?? engineLimitKind ?? fallbackKind;
  let thrown;
  if (kind === "throw") {
    try {
      thrown = encode(error);
    } catch {
      thrown = undefined;
    }
  }
  return {
    ok: false,
    kind,
    message: errorMessage(error),
    payload: new IntrinsicUint8Array(),
    thrown,
  };
}

function run(operation, fallbackKind = "throw", encodeValue = true) {
  try {
    return success(operation(), encodeValue);
  } catch (error) {
    return failure(error, fallbackKind);
  }
}

function defineDataProperty(object, name, value) {
  objectDefineProperty(object, name, {
    __proto__: null,
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function hostFunction(callbackId, arity, lenientArgs, receiver) {
  const fn = function (...args) {
    const objectId = receiver === undefined ? undefined : receiver(this);
    const count = arity === undefined || args.length < arity ? args.length : arity;
    return invokeEncoded(callbackId, objectId, encodeArguments(args, count, lenientArgs), finishHostCall);
  };
  if (arity !== undefined) {
    objectDefineProperty(fn, "length", { __proto__: null, value: arity, configurable: true });
  }
  // Match host-call.h. A variadic invocation with more than 12 arguments
  // falls back before calling Rust. Methods always validate their receiver.
  const maxArity = 12;
  if (receiver !== undefined || arity > maxArity ||
      callbackId > 0x7fffffff || options.snapshotLimits.maxNodes < (arity ?? maxArity) ||
      options.snapshotLimits.maxStringBytes < 512) {
    return fn;
  }
  const native = bindHost(callbackId, arity, [fn, finishHostCall]);
  // Preserve ordinary JS construction, including subclassing and new.target.
  objectDefineProperty(native, "prototype", { __proto__: null, value: fn.prototype, writable: true });
  fn.prototype.constructor = native;
  return native;
}

// Host failures carry a copied UTF-8 message. Keep the error constructors
// and private WeakMap marker in this realm. Only a large result needs decode.
function finishHostCall(kind, value) {
  if (kind === -1) return decode(value);
  // Only limit failures need a private marker. The adapter raises
  // other errors directly at the script's call site.
  const error = new IntrinsicRangeError(value);
  reflectApply(weakMapSet, markedErrorKinds, [error, "limit-exceeded"]);
  throw error;
}

function hostReceiver(classId) {
  return (receiver) => {
    const metadata = reflectApply(weakMapGet, hostObjectMetadata, [receiver]);
    if (metadata === undefined) {
      throw new IntrinsicTypeError("invalid host object receiver");
    }
    if (metadata.classId !== classId) {
      throw new IntrinsicTypeError("incompatible host object receiver");
    }
    return metadata.objectId;
  };
}

function defineHostObject(name, objectId, classId, members) {
  const prototype = {};
  const object = objectCreate(prototype);
  reflectApply(weakMapSet, hostObjectMetadata, [object, { objectId, classId }]);
  const receiver = hostReceiver(classId);

  for (let index = 0; index < members.length; index += 1) {
    const member = members[index];
    const descriptor = {
      __proto__: null,
      enumerable: true,
      configurable: true,
      ...objectGetOwnPropertyDescriptor(prototype, member.name),
    };
    switch (member.kind) {
      case "method":
        descriptor.value = hostFunction(member.callbackId, member.arity, false, receiver);
        descriptor.writable = true;
        break;
      case "getter":
        descriptor.get = hostFunction(member.callbackId, 0, false, receiver);
        break;
      case "setter":
        descriptor.set = hostFunction(member.callbackId, 1, false, receiver);
        break;
      default:
        throw new IntrinsicTypeError(`unknown host member kind: ${member.kind}`);
    }
    objectDefineProperty(prototype, member.name, descriptor);
  }

  defineDataProperty(realmGlobal, name, object);
}

// Own fields bypass inherited setters even after a script changes Object.prototype.
class SnapshotState {
  nodes = 0;
  stringBytes = 0;
  active;

  reserveNodes(count) {
    const next = this.nodes + count;
    if (!numberIsSafeInteger(next) || next > options.snapshotLimits.maxNodes) {
      throw new BoundaryError(
        "limit-exceeded",
        `js value snapshot exceeds the maximum of ${options.snapshotLimits.maxNodes} nodes and edges`,
      );
    }
    this.nodes = next;
  }

  reserveString(bytes) {
    const next = this.stringBytes + bytes;
    if (!numberIsSafeInteger(next) || next > options.snapshotLimits.maxStringBytes) {
      throw new BoundaryError(
        "limit-exceeded",
        `js value snapshot exceeds the maximum of ${options.snapshotLimits.maxStringBytes} string bytes`,
      );
    }
    this.stringBytes = next;
  }
}

class Writer {
  bytes = new IntrinsicUint8Array(64);
  view;
  offset = 0;

  ensure(length) {
    const required = this.offset + length;
    if (!numberIsSafeInteger(required) || required > 0xffff_ffff) {
      throw new BoundaryError("limit-exceeded", "js value is too large to encode");
    }
    if (required <= lengthOf(this.bytes)) {
      return;
    }
    let capacity = lengthOf(this.bytes);
    while (capacity < required) {
      capacity = mathMin(0xffff_ffff, mathMax(required, capacity * 2));
    }
    const grown = new IntrinsicUint8Array(capacity);
    reflectApply(typedArraySet, grown, [this.bytes, 0]);
    this.bytes = grown;
    this.view = undefined;
  }

  byte(value) {
    this.ensure(1);
    this.bytes[this.offset] = value;
    this.offset += 1;
  }

  u32(value) {
    if (!numberIsSafeInteger(value) || value < 0 || value > 0xffff_ffff) {
      throw new BoundaryError("limit-exceeded", "js value is too large to encode");
    }
    this.ensure(4);
    this.bytes[this.offset] = value & 0xff;
    this.bytes[this.offset + 1] = (value >>> 8) & 0xff;
    this.bytes[this.offset + 2] = (value >>> 16) & 0xff;
    this.bytes[this.offset + 3] = (value >>> 24) & 0xff;
    this.offset += 4;
  }

  number(value) {
    this.ensure(9);
    this.bytes[this.offset++] = 4;
    this.view ??= new IntrinsicDataView(bufferOf(this.bytes));
    reflectApply(dataViewSetFloat64, this.view, [this.offset, value, true]);
    this.offset += 8;
  }

  raw(bytes) {
    this.ensure(lengthOf(bytes));
    reflectApply(typedArraySet, this.bytes, [bytes, this.offset]);
    this.offset += lengthOf(bytes);
  }

  string(value, state) {
    const bytes = encodeText(value);
    state.reserveString(lengthOf(bytes));
    this.u32(lengthOf(bytes));
    this.raw(bytes);
  }

  finish() {
    return new IntrinsicUint8Array(bufferOf(this.bytes), offsetOf(this.bytes), this.offset);
  }
}

class Reader {
  bytes;
  view;
  offset = 0;

  constructor(bytes) {
    this.bytes = bytes;
  }

  take(length) {
    if (!numberIsSafeInteger(length) || length < 0 || length > lengthOf(this.bytes) - this.offset) {
      throw new BoundaryError("conversion", "truncated JavaScript value");
    }
    const bytes = new IntrinsicUint8Array(
      bufferOf(this.bytes),
      offsetOf(this.bytes) + this.offset,
      length,
    );
    this.offset += length;
    return bytes;
  }

  byte() {
    if (this.offset >= lengthOf(this.bytes)) {
      throw new BoundaryError("conversion", "truncated JavaScript value");
    }
    return this.bytes[this.offset++];
  }

  u32() {
    const i = this.offset;
    const bytes = this.bytes;
    if (lengthOf(bytes) - i < 4) {
      throw new BoundaryError("conversion", "truncated JavaScript value");
    }
    this.offset += 4;
    return bytes[i] + bytes[i + 1] * 256 + bytes[i + 2] * 65536 + bytes[i + 3] * 16777216;
  }

  f64() {
    if (lengthOf(this.bytes) - this.offset < 8) {
      throw new BoundaryError("conversion", "truncated JavaScript value");
    }
    this.view ??= new IntrinsicDataView(bufferOf(this.bytes), offsetOf(this.bytes), lengthOf(this.bytes));
    this.offset += 8;
    return reflectApply(dataViewGetFloat64, this.view, [this.offset - 8, true]);
  }

  string() {
    return decodeText(this.take(this.u32()));
  }
}

function writeObject(writer, value, state, depth) {
  if (reflectApply(weakMapHas, hostObjectMetadata, [value])) {
    throw new BoundaryError(
      "conversion",
      "native host objects cannot cross the js value boundary",
    );
  }
  state.active ??= new IntrinsicSet();
  if (reflectApply(setHas, state.active, [value])) {
    throw new BoundaryError("conversion", "cyclic object graph cannot cross the js boundary");
  }
  reflectApply(setAdd, state.active, [value]);
  try {
    if (arrayIsArray(value)) {
      const length = reflectGet(value, "length");
      if (
        typeof length === "number"
        && numberIsInteger(length)
        && length >= 0
        && length <= 0xffff_ffff
      ) {
        if (length > options.snapshotLimits.maxArrayLength) {
          throw new BoundaryError(
            "limit-exceeded",
            `js array length ${length} exceeds the snapshot maximum of ${options.snapshotLimits.maxArrayLength}`,
          );
        }
        state.reserveNodes(length);
        writer.byte(6);
        writer.u32(length);
        // Reserve bounded space for a dense numeric prefix. Each indexed
        // read can invoke a getter, so never probe or replay an element.
        let index = 0;
        if (length >= 8 && length <= 1024 && depth < options.snapshotLimits.maxDepth) {
          writer.ensure(length * 9);
          const bytes = writer.bytes;
          const view = writer.view ??= new IntrinsicDataView(bufferOf(bytes));
          let offset = writer.offset;
          while (index < length) {
            const entry = value[index++];
            if (typeof entry !== "number") {
              writer.offset = offset;
              writeValue(writer, entry, state, depth + 1, true);
              offset = writer.offset;
              break;
            }
            bytes[offset] = 4;
            setNumber(view, offset + 1, entry, true);
            offset += 9;
          }
          writer.offset = offset;
        }
        for (; index < length; index += 1) {
          const entry = reflectGet(value, index);
          if (typeof entry === "number" && depth < options.snapshotLimits.maxDepth) {
            writer.number(entry);
          } else {
            writeValue(writer, entry, state, depth + 1, true);
          }
        }
        return;
      }
    }

    const keys = reflectOwnKeys(value);
    if (keys.length > options.snapshotLimits.maxObjectProperties) {
      throw new BoundaryError(
        "limit-exceeded",
        `js object property count ${keys.length} exceeds the snapshot maximum of ${options.snapshotLimits.maxObjectProperties}`,
      );
    }
    state.reserveNodes(keys.length);
    const entries = new IntrinsicArray();
    for (let index = 0; index < keys.length; index += 1) {
      const key = keys[index];
      if (typeof key !== "string") {
        continue;
      }
      const entry = reflectGet(value, key);
      if (typeof entry !== "function") {
        defineDataProperty(entries, entries.length, [key, entry]);
      }
    }
    writer.byte(7);
    writer.u32(entries.length);
    for (let index = 0; index < entries.length; index += 1) {
      const key = entries[index][0];
      const entry = entries[index][1];
      writer.string(key, state);
      writeValue(writer, entry, state, depth + 1, true);
    }
  } finally {
    reflectApply(setDelete, state.active, [value]);
  }
}

function writeValue(writer, value, state, depth = 0, nodeReserved = false) {
  if (depth > options.snapshotLimits.maxDepth) {
    throw new BoundaryError(
      "limit-exceeded",
      `js value snapshot exceeds the maximum depth of ${options.snapshotLimits.maxDepth}`,
    );
  }
  if (!nodeReserved) {
    state.reserveNodes(1);
  }

  if (value === undefined) {
    writer.byte(0);
  } else if (value === null) {
    writer.byte(1);
  } else if (value === false) {
    writer.byte(2);
  } else if (value === true) {
    writer.byte(3);
  } else if (typeof value === "number") {
    writer.number(value);
  } else if (typeof value === "string") {
    writer.byte(5);
    writer.string(value, state);
  } else if (typeof value === "object") {
    writeObject(writer, value, state, depth);
  } else if (typeof value === "bigint") {
    throw new BoundaryError(
      "conversion",
      `bigint values cannot cross the js boundary (got ${boundedText(value, 512)})`,
    );
  } else if (typeof value === "symbol") {
    throw new BoundaryError(
      "conversion",
      `symbol values cannot cross the js boundary (got ${boundedText(value, 512)})`,
    );
  } else if (typeof value === "function") {
    throw new BoundaryError("conversion", "function values cannot cross the js boundary");
  } else {
    throw new BoundaryError(
      "conversion",
      `${typeof value} values cannot cross the js boundary`,
    );
  }
}

function readValue(reader) {
  switch (reader.byte()) {
    case 0: return undefined;
    case 1: return null;
    case 2: return false;
    case 3: return true;
    case 4: return reader.f64();
    case 5: return reader.string();
    case 6: {
      const length = reader.u32();
      const values = new IntrinsicArray(length);
      for (let index = 0; index < length; index += 1) {
        defineDataProperty(values, index, readValue(reader));
      }
      return values;
    }
    case 7: {
      const length = reader.u32();
      const object = {};
      for (let index = 0; index < length; index += 1) {
        defineDataProperty(object, reader.string(), readValue(reader));
      }
      return object;
    }
    default:
      throw new BoundaryError("conversion", "unknown JavaScript value tag");
  }
}

function encode(value) {
  // Flat results need only one node. Keep the general writer for containers
  // and for reporting the exact error when a limit is exceeded.
  if (options.snapshotLimits.maxNodes >= 1) {
    if (value === undefined || value === null || typeof value === "boolean") {
      const bytes = new IntrinsicUint8Array(1);
      bytes[0] = value === undefined ? 0 : value === null ? 1 : value ? 3 : 2;
      return bytes;
    }
    if (typeof value === "number") {
      const bytes = new IntrinsicUint8Array(9);
      reflectApply(dataViewSetFloat64, new IntrinsicDataView(bufferOf(bytes)), [1, value, true]);
      bytes[0] = 4;
      return bytes;
    }
    if (typeof value === "string" && value.length * 3 <= options.snapshotLimits.maxStringBytes) {
      return stringSnapshot(false, value);
    }
  }
  const writer = new Writer();
  writeValue(writer, value, new SnapshotState());
  return writer.finish();
}

const noArguments = new IntrinsicUint8Array([6, 0, 0, 0, 0]);

function encodeArguments(args, count, lenient) {
  if (count === 0) return noArguments;
  const limits = options.snapshotLimits;
  // Three UTF-8 bytes per UTF-16 code unit is a conservative upper bound.
  // Near a custom limit the general path checks actual bytes and leniency.
  if (count <= 2 && count <= limits.maxNodes && typeof args[0] === "string" &&
      (count === 1 || typeof args[1] === "string") &&
      (args[0].length + (count === 2 ? args[1].length : 0)) * 3 <= limits.maxStringBytes) {
    return count === 1 ? stringSnapshot(true, args[0]) : stringSnapshot(true, args[0], args[1]);
  }
  const writer = new Writer();
  const state = new SnapshotState();
  writer.byte(6);
  writer.u32(count);
  for (let index = 0; index < count; index += 1) {
    const offset = writer.offset;
    const nodes = state.nodes;
    const stringBytes = state.stringBytes;
    try {
      writeValue(writer, args[index], state);
    } catch (error) {
      if (!lenient) {
        throw error;
      }
      writer.offset = offset;
      state.nodes = nodes;
      state.stringBytes = stringBytes;
      writeValue(writer, `<${errorMessage(error)}>`, state);
    }
  }
  return writer.finish();
}

function decode(bytes) {
  if (lengthOf(bytes) === 5 && bytes[0] === 6 && !(bytes[1] | bytes[2] | bytes[3] | bytes[4])) {
    return [];
  }
  if (lengthOf(bytes) === 1) {
    switch (bytes[0]) {
      case 0: return undefined;
      case 1: return null;
      case 2: return false;
      case 3: return true;
    }
  }
  if (lengthOf(bytes) === 9 && bytes[0] === 4) {
    const view = new IntrinsicDataView(bufferOf(bytes), offsetOf(bytes), 9);
    return reflectApply(dataViewGetFloat64, view, [1, true]);
  }
  const reader = new Reader(bytes);
  const value = readValue(reader);
  if (reader.offset !== lengthOf(bytes)) {
    throw new BoundaryError("conversion", "trailing bytes after JavaScript value");
  }
  return value;
}

function sourceText(source) {
  return options.strict ? `"use strict";\n${source}` : source;
}

function evaluate(source, encodeValue) {
  const text = sourceText(source);
  try {
    const value = evaluateScript(text);
    return success(value, encodeValue);
  } catch (error) {
    return failure(error, takeParseFailure() ? "parse" : "throw");
  }
}

// An already invoked export cannot be retried. Preserve JS exceptions and
// getter semantics on the general path and pass only private byte arrays.
function finishExport(threw, value, script) {
  const parse = threw && script && takeParseFailure();
  if (!threw) {
    try {
      return [-1, encode(value)];
    } catch (error) {
      value = error;
    }
  }
  const outcome = failure(value, parse ? "parse" : "throw");
  let kind;
  switch (outcome.kind) {
    case "parse": kind = 0; break;
    case "throw": kind = 1; break;
    case "limit-exceeded": kind = 2; break;
    case "conversion": kind = 3; break;
    case "not-found": kind = 4; break;
    default: kind = 5;
  }
  return [kind, encodeText(outcome.message), outcome.thrown];
}

export const runtime = {
  configure(nextOptions) {
    return run(() => {
      if (options !== undefined) {
        throw new IntrinsicError("runtime is already configured");
      }
      options = nextOptions;
      const limits = options.snapshotLimits;
      configureCodec(hostObjectMetadata, finishExport, limits.maxDepth, limits.maxNodes,
                     limits.maxArrayLength, limits.maxObjectProperties, limits.maxStringBytes,
                     source => evaluateScript(sourceText(source)));
      objectDefineProperty(realmGlobal, "__rama_js_call__", {
        value() {
          throw new IntrinsicError("no pending host call");
        },
        writable: false,
        enumerable: false,
        configurable: false,
      });
    }, "setup", false);
  },

  defineGlobal(name, value) {
    return run(() => defineDataProperty(realmGlobal, name, decode(value)), "setup", false);
  },

  defineHostFunction(specification) {
    return run(() => {
      defineDataProperty(
        realmGlobal,
        specification.name,
        hostFunction(
          specification.callbackId,
          specification.arity,
          specification.lenientArgs,
        ),
      );
    }, "setup", false);
  },

  defineNamespace(name, values, functions) {
    return run(() => {
      const namespace = {};
      for (let index = 0; index < values.length; index += 1) {
        const entry = values[index];
        defineDataProperty(namespace, entry.name, decode(entry.value));
      }
      for (let index = 0; index < functions.length; index += 1) {
        const entry = functions[index];
        defineDataProperty(
          namespace,
          entry.name,
          hostFunction(entry.callbackId, entry.arity, entry.lenientArgs),
        );
      }
      defineDataProperty(realmGlobal, name, namespace);
    }, "setup", false);
  },

  defineHostObject(name, objectId, classId, members) {
    return run(() => defineHostObject(name, objectId, classId, members), "setup", false);
  },

  exec(source) {
    return evaluate(source, false);
  },

  evaluate(source) {
    return evaluate(source, true);
  },

  call(name, args) {
    const descriptor = objectGetOwnPropertyDescriptor(realmGlobal, name);
    if (
      descriptor === undefined
      || !objectHasOwn(descriptor, "value")
      || typeof descriptor.value !== "function"
    ) {
      return failure(
        new IntrinsicError(`global function \`${name}\` not found`),
        "not-found",
      );
    }
    try {
      return success(reflectApply(descriptor.value, realmGlobal, decode(args)));
    } catch (error) {
      return failure(error, "throw");
    }
  },

  hasGlobalFunction(name) {
    const descriptor = objectGetOwnPropertyDescriptor(realmGlobal, name);
    return descriptor !== undefined
      && objectHasOwn(descriptor, "value")
      && typeof descriptor.value === "function";
  },
};
