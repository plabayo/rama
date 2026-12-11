// Return the original HTML as the navigation response so the browser can keep
// the previous page on screen until the next rustdoc document is ready to paint.
self.addEventListener("activate", (event) => {
    event.waitUntil(Promise.all([
        self.registration.navigationPreload?.enable(),
        self.clients.claim(),
    ]));
});

self.addEventListener("fetch", (event) => {
    const { request } = event;
    if (request.method !== "GET" || request.mode !== "navigate") return;
    const url = new URL(request.url);
    if (!url.href.startsWith(self.registration.scope)) return;
    if (!url.pathname.endsWith(".html") && !url.pathname.endsWith("/")) return;
    event.respondWith(restorePage(event));
});

async function restorePage(event) {
    const response = await event.preloadResponse || await fetch(event.request);
    if (response.status !== 200 || !response.headers.get("content-type")?.includes("text/html")) {
        return response;
    }

    try {
        const wrapper = await response.clone().text();
        const marker = '<script type="application/octet-stream" id="rustdoc-gzip">';
        const start = wrapper.indexOf(marker);
        if (start < 0) return response;
        const end = wrapper.indexOf("</script>", start + marker.length);
        if (end < 0) return response;
        const payload = wrapper.slice(start + marker.length, end);
        const bytes = typeof Uint8Array.fromBase64 === "function"
            ? Uint8Array.fromBase64(payload)
            : Uint8Array.from(atob(payload), (character) => character.charCodeAt(0));
        const html = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
        const headers = new Headers(response.headers);
        headers.set("Content-Type", "text/html; charset=utf-8");
        headers.delete("Content-Encoding");
        headers.delete("Content-Length");
        return new Response(html, { headers });
    } catch {
        // The wrapper has its own decoder for browsers without the fast path.
        return response;
    }
}
