// Run in the component and the standalone SpiderMonkey ASan shell.
(() => {
    function check(ok) {
        if (!ok) throw new Error("unexpected substring or iteration result");
    }
    // The portable interpreter must wrap the low 32 bits even on overflow.
    function multiply(a, b) { return Math.imul(a, b); }
    for (let i = 0; i < 200; ++i) {
        check(multiply(2147483647, 2) === -2);
        check(multiply(-2147483648, -1) === -2147483648);
        check(multiply(-1, -1) === 1);
        check(multiply(65536, 65536) === 0);
    }
    function prefix(s, end) {
        return s.substring(0, end);
    }
    const zero = {valueOf() { return 0; }};
    for (const s of ["", "a", "abc", "é\x00😀\ud800", "字".repeat(300) + "xyz"]) {
        for (const end of [NaN, -Infinity, -7, -0, 0.1, 1, 1.99, 3, 4, s.length,
                           2 ** 32, Number.MAX_VALUE, Infinity]) {
            check(prefix(s, end) === s.substring(zero, end));
            check(s.substring(-0, end) === s.substring(zero, end));
        }
    }
    const proto = String.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "substring");
    const builtin = desc.value;
    check(desc.configurable && desc.writable && !desc.enumerable);
    check(builtin.name === "substring" && builtin.length === 2);
    check(!Object.hasOwn(builtin, "prototype"));
    for (const invalid of [() => new builtin(), () => builtin.call(null, 0, 1),
                           () => prefix("abc", Symbol()), () => builtin.call("a", Symbol(), 1)]) {
        let failed = false;
        try { invalid(); } catch (e) { failed = e instanceof TypeError; }
        check(failed);
    }
    const wide = "😀".repeat(500);
    const rope = wide + "a".repeat(500);
    const saved = Reflect.apply(builtin, rope, [0, 701, Symbol()]);
    try {
        proto.substring = () => "override";
        check(prefix(rope, 42) === "override");
        if (typeof gc === "function") gc();
        check(saved === wide.slice(0, 701));
        check(builtin.call(saved, 0, 63) === wide.slice(0, 63));
        check(builtin.call(saved, 20, zero) === wide.slice(0, 20));
    } finally { Object.defineProperty(proto, "substring", desc); }
    let trace = "";
    const receiver = {toString() { trace += "s"; return "abc"; }};
    const end = {valueOf() { trace += "e"; return 2; }};
    check(String.prototype.substring.call(receiver, 0, end) === "ab");
    check(trace === "se");
    let threw = false;
    try { prefix("abc", 1n); } catch (e) { threw = e instanceof TypeError; }
    check(threw);

    // Exercise the same GetProp and compare sites with primitive strings,
    // ropes, atoms, and user-defined properties after the ICs warm up.
    function size(v) { return v.length; }
    function compare(a, b, same) {
        check((a === b) === same && (a !== b) === !same);
    }
    const units = "x".repeat(256);
    for (let i = 0; i < 80; ++i) {
        const suffix = i % 2 ? "\ud800" : "😀";
        const s = units + suffix;
        check(size(s) === (i % 2 ? 257 : 258));
        check(size("") === 0 && size("a\0b") === 3);
        compare(s, s, true);
        compare(s, units, false);
        compare(s, [units, suffix].join(""), true);
        compare(s, units + (i % 2 ? "\ud801" : "😁"), false);
        compare("a", "b", false);
        compare(s, new String(s), false);
        check(size(new String(s)) === size(s));
        check(size({get length() { return i; }}) === i);
        check(size(new Proxy({}, {get: (_, k) => k})) === "length");
        if (typeof gc === "function" && i % 20 === 0) gc();
    }
    let caught = false;
    try { size({get length() { throw 42; }}); } catch (e) { caught = e === 42; }
    check(caught && size("after") === 5);

    // Exercise the same two-argument call site after warming the builtin.
    // A public name, a proxy or a replacement cannot select the fast path.
    for (let i = 0; i < 200; ++i) {
        const s = i % 2 ? "a😀\0\uD800" : "0123456789".repeat(50);
        for (const n of [-1, 0, 2, 31, 500, 2147483647]) {
            check(prefix(s, n) === s.slice(0, Math.max(n, 0)));
        }
        check(prefix(rope, 42) === wide.slice(0, 42));
        if (typeof gc === "function" && i % 50 === 0) gc();
    }
    let invoked = 0;
    try {
        proto.substring = function String_substring() { return ++invoked; };
        check(prefix("hello", 3) === 1);
        proto.substring = new Proxy(builtin, {apply() { return ++invoked; }});
        check(prefix("hello", 3) === 2);
        proto.substring = proto.slice;
        check(prefix("hello", -1) === "hell");
    } finally { Object.defineProperty(proto, "substring", desc); }
    check(prefix("hello", 3) === "hel" && invoked === 2);

    function add(a, b) { return a + b; }
    for (let i = 0; i < 100; ++i) {
        for (const a of [-0, 0, -1, 0.125, 2147483647, Infinity, -Infinity, NaN]) {
            for (const b of [true, false]) check(Object.is(add(a, b), a + Number(b)));
        }
        check(add("a", false) === "afalse" && add(1, new Boolean(true)) === 2);
    }
    let conversions = 0;
    check(add(5, {valueOf() { ++conversions; return false; }}) === 5 && conversions === 1);
    caught = false;
    try { add(1n, true); } catch (e) { caught = e instanceof TypeError; }
    check(caught);

    function keys(obj) {
        let result = "";
        for (const k in obj) result += k;
        return result;
    }
    for (let i = 0; i < 40; ++i) {
        const obj = Object.assign(Object.create({d: 4}), {a: 1, b: 2, c: 3});
        check(keys(obj) === "abcd");
        let seen = "";
        for (const k in obj) {
            seen += k;
            if (k === "a") {
                delete obj.b;
                check(keys(obj) === "acd");
            }
        }
        check(seen === "acd");
        for (const k in obj) { if (k === "a") break; }
        check(keys(obj) === "acd");
    }
    let calls = 0;
    const proxy = new Proxy({a: 1, b: 2}, {
        ownKeys() { ++calls; return ["b", "a"]; }
    });
    check(keys(proxy) === "ba" && keys(proxy) === "ba" && calls === 2);
    return true;
})()
