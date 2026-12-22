package org.ramaproxy.fp

import android.content.Context
import android.os.Build
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.chromium.net.CronetEngine
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.CookieHandler
import java.net.CookieManager
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

// Execute the same ordered journey as iOS. Only copies of one scenario overlap.
internal fun collect(context: Context, base: URL, proxyPort: Int, quic: Boolean): String {
    require(base.protocol in listOf("http", "https"))
    val scenarios = context.assets.open("scenarios.json").bufferedReader().use {
        JSONArray(it.readText())
    }
    // A fragment selects the strict transport for a cloud journey. It stays off the wire.
    val strict = base.ref
    val query = base.query?.let { "?$it&rama-fp-platform=android&rama-fp-app=${context.packageName}" }.orEmpty()
    val results = JSONArray()
    val workers = Executors.newFixedThreadPool(2)
    val callbacks = Executors.newSingleThreadExecutor()

    // A session-local proxy keeps unrelated emulator traffic out of the inspector.
    // Embedded Cronet uses system proxy settings, so only exercise it directly.
    val proxy = if (proxyPort == 0) null else
        Proxy(Proxy.Type.HTTP, InetSocketAddress("10.0.2.2", proxyPort))
    val ok = OkHttpClient.Builder().cookieJar(ProbeCookies()).proxy(proxy).build()
    val engine = if (proxy == null) CronetEngine.Builder(context).apply {
        // The fixture starts a fresh engine with no cached Alt-Svc entry.
        if (quic || strict == "h3") {
            val port = if (base.port < 0) base.defaultPort else base.port
            addQuicHint(base.host, port, port)
        }
    }.build() else null
    val previousCookies = CookieHandler.getDefault()

    try {
        fun journey(client: String, send: (URL, JSONObject) -> Pair<Int, String>) {
            if (strict == "h3" && client != "Cronet") return
            if (strict == "h2" && client == "Dalvik") return
            CookieHandler.setDefault(CookieManager())

            for (i in 0 until scenarios.length()) {
                val spec = scenarios.getJSONObject(i)
                val name = spec.getString("name")
                if (proxy != null && name != "get") continue
                if (name == "ws" && (client != "OkHttp" || strict != null)) continue

                val path = spec.optString("path", "/report")
                val url = URL(base, path + query)
                val pending = List(spec.optInt("count", 1)) {
                    workers.submit<JSONObject> {
                        val (status, protocol) = try {
                            if (name == "ws") echo(ok, url) else send(url, spec)
                        } catch (error: Exception) {
                            0 to error.javaClass.simpleName
                        }
                        JSONObject().put("client", client).put("scenario", name)
                            .put("status", status).put("protocolName", protocol)
                    }
                }
                pending.forEach { results.put(it.get(45, TimeUnit.SECONDS)) }
            }
        }

        journey("Dalvik") { url, spec -> request(url, spec, proxy) }
        journey("OkHttp") { url, spec -> request(ok, url, spec) }
        engine?.let { journey("Cronet", Cronet(it, callbacks)::request) }
    } finally {
        workers.shutdownNow()
        ok.connectionPool.evictAll()
        engine?.shutdown()
        callbacks.shutdownNow()
        CookieHandler.setDefault(previousCookies)
    }

    return JSONObject().put("os", Build.VERSION.RELEASE).put("results", results).toString()
}

// One origin per run. Keep redirect and cookie probes last so cookies cannot
// affect the default samples.
private class ProbeCookies : CookieJar {
    private val cookies = mutableMapOf<String, Cookie>()

    @Synchronized override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
        cookies.forEach { this.cookies[it.name] = it }
    }

    @Synchronized override fun loadForRequest(url: HttpUrl) =
        cookies.values.filter { it.matches(url) && it.expiresAt > System.currentTimeMillis() }
}

internal fun JSONObject.customHeaders(apply: (String, String) -> Unit) {
    optJSONObject("headers")?.let { headers ->
        headers.keys().forEach { apply(it, headers.getString(it)) }
    }
}

private fun request(url: URL, spec: JSONObject, proxy: Proxy?): Pair<Int, String> {
    val connection = (proxy?.let { url.openConnection(it) } ?: url.openConnection()) as HttpURLConnection
    return with(connection) {
        connectTimeout = 15000
        readTimeout = 15000
        requestMethod = spec.getString("method")
        spec.customHeaders(::setRequestProperty)
        if (spec.has("body")) {
            doOutput = true
            setRequestProperty("Content-Type", spec.getString("type"))
            outputStream.use { it.write(spec.getString("body").toByteArray()) }
        }
        val status = responseCode
        val protocol = getHeaderField("x-rama-protocol").orEmpty()
        (if (status >= 400) errorStream else inputStream)?.use { it.readBytes() }
        status to protocol
    }
}

private fun request(ok: OkHttpClient, url: URL, spec: JSONObject): Pair<Int, String> {
    val body = if (spec.has("body"))
        spec.getString("body").toRequestBody(spec.getString("type").toMediaType()) else null
    val builder = Request.Builder().url(url).method(spec.getString("method"), body)
    spec.customHeaders { k, v -> builder.header(k, v) }
    return ok.newCall(builder.build()).execute().use {
        it.body?.bytes()
        it.code to it.header("x-rama-protocol").orEmpty()
    }
}

private fun echo(ok: OkHttpClient, url: URL): Pair<Int, String> {
    val result = CompletableFuture<String>()
    val socket = ok.newWebSocket(Request.Builder().url(url).build(), object : WebSocketListener() {
        var version: String? = null

        override fun onMessage(webSocket: WebSocket, text: String) {
            if (version == null) {
                version = JSONObject(text).getString("version")
                webSocket.send("rama")
            } else if (text == "rama") {
                result.complete(version)
                webSocket.close(1000, null)
            }
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            result.completeExceptionally(t)
        }
    })
    return try { 101 to result.get(15, TimeUnit.SECONDS) } finally { socket.cancel() }
}
