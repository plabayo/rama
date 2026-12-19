function none(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count += yes();
    return count;
}
function numeric(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count = inc(count);
    return count;
}
function twoStrings(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count += suffix("example.org", ".org");
    return count;
}
function stringResult(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count += copy("😀é") === "😀é";
    return count;
}
function threeNumbers(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count += sum(1, 2, -2);
    return count;
}
function variadic(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count += nargs(42);
    return count;
}
function structured(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) count += pass({a: 1}).a;
    return count;
}
function failure(n) {
    let count = 0;
    for (let i = 0; i < n; ++i) {
        try { fail(); } catch (e) { count += e.message.includes("rejected"); }
    }
    return count;
}
