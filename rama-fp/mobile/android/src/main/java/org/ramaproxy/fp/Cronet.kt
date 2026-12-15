package org.ramaproxy.fp

import org.chromium.net.*
import org.json.JSONObject
import java.net.URL
import java.nio.ByteBuffer
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit

// Cronet's URLConnection bridge rejects PATCH. Exercise its native async API
// for all methods so request defaults and the connection pool stay consistent.
internal class Cronet(private val engine: CronetEngine, private val executor: ExecutorService) {
    fun request(url: URL, spec: JSONObject): Pair<Int, String> {
        val result = CompletableFuture<Pair<Int, String>>()
        val callback = object : UrlRequest.Callback() {

            override fun onRedirectReceived(req: UrlRequest, info: UrlResponseInfo, location: String) {
                if (URL(location).authority == url.authority) req.followRedirect() else req.cancel()
            }

            override fun onResponseStarted(req: UrlRequest, info: UrlResponseInfo) {
                req.read(ByteBuffer.allocateDirect(16384))
            }

            override fun onReadCompleted(req: UrlRequest, info: UrlResponseInfo, data: ByteBuffer) {
                data.clear()
                req.read(data)
            }

            override fun onSucceeded(req: UrlRequest, info: UrlResponseInfo) {
                val headers = info.allHeaders
                val protocol = headers["x-rama-protocol"]?.firstOrNull()
                    ?: if (headers["alt-svc"]?.any { it.contains("h3=") } == true) "bootstrap" else ""
                result.complete(info.httpStatusCode to protocol)
            }

            override fun onFailed(req: UrlRequest, info: UrlResponseInfo?, error: CronetException) {
                result.completeExceptionally(error)
            }

            override fun onCanceled(req: UrlRequest, info: UrlResponseInfo?) {
                result.cancel(false)
            }
        }

        val builder = engine.newUrlRequestBuilder(url.toString(), callback, executor)
            .setHttpMethod(spec.getString("method"))
        spec.customHeaders { k, v -> builder.addHeader(k, v) }
        if (spec.has("body")) {
            builder.addHeader("Content-Type", spec.getString("type"))
            builder.setUploadDataProvider(UploadDataProviders.create(spec.getString("body").toByteArray()), executor)
        }

        val request = builder.build()
        request.start()
        return try { result.get(25, TimeUnit.SECONDS) } finally { if (!request.isDone) request.cancel() }
    }
}
