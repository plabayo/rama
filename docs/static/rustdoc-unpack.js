// Restore the generated document at its original URL so rustdoc can resolve
// relative assets, search indexes, source links, and platform-specific paths.
if ("serviceWorker" in navigator && "DecompressionStream" in window) {
    const worker = new URL("../docs/rustdoc-worker.js", document.currentScript.src);
    navigator.serviceWorker.register(worker).catch(() => {
        // This document and subsequent wrappers still load if registration is blocked.
    });
}

(async () => {
    try {
        const payload = document.getElementById("rustdoc-gzip").textContent;
        const bytes = typeof Uint8Array.fromBase64 === "function"
            ? Uint8Array.fromBase64(payload)
            : Uint8Array.from(atob(payload), (character) => character.charCodeAt(0));
        const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
        const html = await new Response(stream).text();

        document.open();
        document.write(html);
        document.close();
    } catch (error) {
        document.body.textContent = "Could not open this API page. Reload it in a browser with gzip decompression support.";
        console.error("Could not unpack rustdoc", error);
    }
})();
