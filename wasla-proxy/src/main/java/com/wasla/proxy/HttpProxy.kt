package com.wasla.proxy

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64
import java.util.concurrent.ExecutorService

/**
 * بروكسي HTTP: طلبات عادية (absolute-form) و CONNECT للأنفاق (HTTPS وغيره).
 *
 * - حل DNS بيحصل هنا على جهاز إسلام: بنتصل بـ InetSocketAddress(hostname, port)
 *   فالاسم بيتحل بمحلّل نظام الجهاز المضيف (اللي بيعدي على الـVPN)،
 *   ومش بنطلب من العميل يحل الاسم بنفسه.
 * - مصادقة اختيارية: Proxy-Authorization: Basic لو فيه [ProxyAuthenticator].
 * - keep-alive للطلبات العادية على نفس اتصال العميل لما الهدف نفسه،
 *   وبيقفل بمهلة خمول. CONNECT بيحوّل الاتصال لنفق خام.
 */
internal class HttpProxyHandler(
    private val config: ProxyConfig,
    private val registry: ConnectionRegistry,
    private val relayExecutor: ExecutorService,
) {
    fun handle(client: Socket) {
        registry.register(client)
        try {
            client.soTimeout = config.idleTimeoutMs
            client.tcpNoDelay = true
            val input = client.getInputStream()
            val output = client.getOutputStream()
            while (true) {
                val headerBlock = input.readHttpHeaderBlock() ?: return
                val request = parseRequest(headerBlock)
                if (request == null) {
                    output.writeAscii("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                }
                if (!isAuthorized(request)) {
                    output.writeAscii(
                        "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                            "Proxy-Authenticate: Basic realm=\"wasla\"\r\n" +
                            "Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    return
                }
                val keepAlive = if (request.method.equals("CONNECT", ignoreCase = true)) {
                    handleConnect(client, request)
                    false // بعد CONNECT الاتصال بقى نفق، مفيش طلبات تانية عليه
                } else {
                    handlePlainRequest(client, request)
                }
                if (!keepAlive) return
            }
        } catch (_: IOException) {
            // عميل قفل أو مهلة خمول أو إيقاف نظيف: ننهي بهدوء.
        } finally {
            registry.unregister(client)
            client.closeQuietly()
        }
    }

    private class HttpRequest(
        val method: String,
        val target: String,
        val version: String,
        val headers: Map<String, String>,
        val rawHeaderBlock: String,
    )

    private fun parseRequest(headerBlock: String): HttpRequest? {
        val lines = headerBlock.split("\r\n")
        if (lines.isEmpty()) return null
        val parts = lines[0].split(' ')
        if (parts.size != 3) return null
        val headers = LinkedHashMap<String, String>()
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
        }
        return HttpRequest(parts[0], parts[1], parts[2], headers, headerBlock)
    }

    private fun isAuthorized(request: HttpRequest): Boolean {
        val authenticator = config.authenticator ?: return true
        val header = request.headers["proxy-authorization"] ?: return false
        if (!header.startsWith("Basic ", ignoreCase = true)) return false
        val decoded = try {
            String(Base64.getDecoder().decode(header.substring(6).trim()), Charsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val colon = decoded.indexOf(':')
        if (colon < 0) return false
        return authenticator.authenticate(decoded.substring(0, colon), decoded.substring(colon + 1))
    }

    /** CONNECT host:port — نفق خام بعد رد 200. */
    private fun handleConnect(client: Socket, request: HttpRequest) {
        val output = client.getOutputStream()
        val (host, port) = splitHostPort(request.target, defaultPort = 443)
            ?: run {
                output.writeAscii("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            }
        val target = connectTo(host, port)
        if (target == null) {
            output.writeAscii("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        }
        registry.register(target)
        try {
            output.writeAscii("HTTP/1.1 200 Connection Established\r\n\r\n")
            client.soTimeout = 0 // النفق يعيش لحد ما طرف يقفل أو الإيقاف النظيف يقتله
            relayBidirectional(client, target, relayExecutor)
        } finally {
            registry.unregister(target)
            target.closeQuietly()
        }
    }

    /**
     * طلب HTTP عادي بصيغة absolute-form (GET http://host/path) أو origin-form مع Host.
     * بنعيد كتابة سطر الطلب لـ origin-form، نشيل هيدرز البروكسي، ونمرر الجسم
     * والرد. بيرجع true لو اتصال العميل ينفع يكمل لطلب تاني (keep-alive بسيط:
     * بس لما الرد له Content-Length معروف ومفيش Connection: close).
     */
    private fun handlePlainRequest(client: Socket, request: HttpRequest): Boolean {
        val output = client.getOutputStream()
        val absolute = parseAbsoluteTarget(request.target)
        val hostPort = when {
            absolute != null -> absolute.first
            request.headers.containsKey("host") ->
                splitHostPort(request.headers.getValue("host"), defaultPort = 80)
            else -> null
        }
        val path = absolute?.second ?: request.target
        if (hostPort == null) {
            output.writeAscii("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return false
        }
        val (host, port) = hostPort
        val target = connectTo(host, port)
        if (target == null) {
            output.writeAscii("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return false
        }
        registry.register(target)
        try {
            val targetOut = target.getOutputStream()
            val forwarded = StringBuilder()
            forwarded.append(request.method).append(' ').append(path).append(' ')
                .append(request.version).append("\r\n")
            for ((name, value) in request.headers) {
                if (name == "proxy-authorization" || name == "proxy-connection") continue
                forwarded.append(name).append(": ").append(value).append("\r\n")
            }
            forwarded.append("\r\n")
            targetOut.writeAscii(forwarded.toString())

            // تمرير جسم الطلب لو موجود (Content-Length بس؛ chunked طلبات نادرة من العملاء)
            val requestBodyLength = request.headers["content-length"]?.toLongOrNull() ?: 0L
            if (requestBodyLength > 0) {
                copyExactly(client.getInputStream(), targetOut, requestBodyLength)
            }
            return forwardResponse(target, output, request)
        } catch (_: IOException) {
            return false
        } finally {
            registry.unregister(target)
            target.closeQuietly()
        }
    }

    /** يمرر رد الهدف للعميل. بيرجع هل ينفع keep-alive على اتصال العميل. */
    private fun forwardResponse(target: Socket, clientOut: java.io.OutputStream, request: HttpRequest): Boolean {
        val targetIn = target.getInputStream()
        val headerBlock = targetIn.readHttpHeaderBlock() ?: return false
        clientOut.writeAscii(headerBlock + "\r\n\r\n")

        val lines = headerBlock.split("\r\n")
        val headers = HashMap<String, String>()
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] =
                line.substring(colon + 1).trim()
        }
        val statusCode = lines[0].split(' ').getOrNull(1)?.toIntOrNull() ?: 0
        val noBody = request.method.equals("HEAD", ignoreCase = true) ||
            statusCode in 100..199 || statusCode == 204 || statusCode == 304
        if (noBody) return wantsKeepAlive(request, headers)

        val transferEncoding = headers["transfer-encoding"]?.lowercase() ?: ""
        val contentLength = headers["content-length"]?.toLongOrNull()
        return when {
            transferEncoding.contains("chunked") -> {
                forwardChunked(targetIn, clientOut)
                wantsKeepAlive(request, headers)
            }
            contentLength != null -> {
                copyExactly(targetIn, clientOut, contentLength)
                wantsKeepAlive(request, headers)
            }
            else -> {
                // جسم لحد قفل الاتصال: نمرر لحد EOF وبعدين نقفل اتصال العميل.
                copyUntilEof(targetIn, clientOut)
                false
            }
        }
    }

    private fun wantsKeepAlive(request: HttpRequest, responseHeaders: Map<String, String>): Boolean {
        val requestConnection = request.headers["proxy-connection"] ?: request.headers["connection"]
        if (requestConnection?.contains("close", ignoreCase = true) == true) return false
        if (responseHeaders["connection"]?.contains("close", ignoreCase = true) == true) return false
        return true
    }

    private fun forwardChunked(input: java.io.InputStream, output: java.io.OutputStream) {
        val lineBuffer = StringBuilder()
        while (true) {
            // سطر حجم القطعة
            lineBuffer.setLength(0)
            var prev = -1
            while (true) {
                val b = input.readByteOrEof()
                output.write(b)
                if (prev == '\r'.code && b == '\n'.code) break
                if (b != '\r'.code) lineBuffer.append(b.toChar())
                prev = b
            }
            val sizeText = lineBuffer.toString().substringBefore(';').trim()
            val size = sizeText.toLongOrNull(16) ?: throw IOException("حجم chunk غير صالح")
            if (size == 0L) {
                // trailers لحد سطر فاضي
                var trailerPrev = -1
                var lineLength = 0
                while (true) {
                    val b = input.readByteOrEof()
                    output.write(b)
                    if (trailerPrev == '\r'.code && b == '\n'.code) {
                        if (lineLength == 0) break
                        lineLength = 0
                    } else if (b != '\r'.code) {
                        lineLength++
                    }
                    trailerPrev = b
                }
                output.flush()
                return
            }
            copyExactly(input, output, size + 2) // القطعة + CRLF
        }
    }

    private fun copyExactly(input: java.io.InputStream, output: java.io.OutputStream, count: Long) {
        var remaining = count
        val buffer = ByteArray(32 * 1024)
        while (remaining > 0) {
            val read = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
            if (read < 0) throw IOException("انتهى الاتصال أثناء تمرير الجسم")
            output.write(buffer, 0, read)
            remaining -= read
        }
        output.flush()
    }

    private fun copyUntilEof(input: java.io.InputStream, output: java.io.OutputStream) {
        val buffer = ByteArray(32 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            output.write(buffer, 0, read)
            output.flush()
        }
    }

    /**
     * اتصال بالهدف مع حل DNS على جهاز إسلام: تمرير الاسم لـ InetSocketAddress
     * بيخلي نظام الجهاز المضيف يحله (عبر DNS الـVPN)، مش العميل.
     */
    private fun connectTo(host: String, port: Int): Socket? {
        return try {
            val socket = Socket()
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), config.connectTimeoutMs)
            socket.soTimeout = config.idleTimeoutMs
            socket
        } catch (_: IOException) {
            null
        }
    }

    /** يفك "host:port" أو "[ipv6]:port" أو "host". */
    internal fun splitHostPort(text: String, defaultPort: Int): Pair<String, Int>? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close < 0) return null
            val host = trimmed.substring(1, close)
            val rest = trimmed.substring(close + 1)
            val port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() else defaultPort
            return if (port != null && port in 1..65535) host to port else null
        }
        val colon = trimmed.lastIndexOf(':')
        if (colon > 0 && trimmed.indexOf(':') == colon) {
            val port = trimmed.substring(colon + 1).toIntOrNull() ?: return null
            if (port !in 1..65535) return null
            return trimmed.substring(0, colon) to port
        }
        return trimmed to defaultPort
    }

    /** يفك absolute-form: http://host[:port]/path?query → (host,port) to path */
    private fun parseAbsoluteTarget(target: String): Pair<Pair<String, Int>, String>? {
        val schemeEnd = target.indexOf("://")
        if (schemeEnd < 0) return null
        val rest = target.substring(schemeEnd + 3)
        val slash = rest.indexOf('/')
        val authority = if (slash >= 0) rest.substring(0, slash) else rest
        val path = if (slash >= 0) rest.substring(slash) else "/"
        // شيل userinfo لو موجود
        val hostPortText = authority.substringAfterLast('@')
        val hostPort = splitHostPort(hostPortText, defaultPort = 80) ?: return null
        return hostPort to path
    }
}
