package com.wasla.proxy

import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.atomic.AtomicInteger

/** أدوات إدخال/إخراج مشتركة بين HTTP و SOCKS5 وخادم الإعداد. */

/** سجل الاتصالات الحية عشان الإيقاف النظيف يقفلها كلها فورًا (Kill Switch رقم 5). */
internal class ConnectionRegistry {
    private val closeables = ConcurrentHashMap.newKeySet<Closeable>()

    fun register(closeable: Closeable) {
        closeables.add(closeable)
    }

    fun unregister(closeable: Closeable) {
        closeables.remove(closeable)
    }

    /** يقفل كل الاتصالات الحية. آمن يتنده أكتر من مرة. */
    fun closeAll() {
        val snapshot = closeables.toList()
        closeables.clear()
        for (closeable in snapshot) {
            try {
                closeable.close()
            } catch (_: IOException) {
                // القفل أثناء الإيقاف: تجاهل، الهدف إن الاتصال يموت.
            }
        }
    }

    val size: Int get() = closeables.size
}

/** مجمّع خيوط daemon بأسماء واضحة؛ الإيقاف بيقفل الاتصالات فالخيوط بتخرج لوحدها. */
internal fun daemonExecutor(namePrefix: String, maxThreads: Int): ExecutorService {
    val counter = AtomicInteger(0)
    val factory = ThreadFactory { runnable ->
        Thread(runnable, "$namePrefix-${counter.incrementAndGet()}").apply { isDaemon = true }
    }
    return Executors.newFixedThreadPool(maxThreads, factory)
}

/** يقرأ بايت واحد أو يرمي EOFException. */
internal fun InputStream.readByteOrEof(): Int {
    val b = read()
    if (b < 0) throw EOFException("انتهى الاتصال فجأة")
    return b
}

/** يقرأ بالضبط [count] بايت. */
internal fun InputStream.readFully(count: Int): ByteArray {
    val buffer = ByteArray(count)
    var offset = 0
    while (offset < count) {
        val read = read(buffer, offset, count - offset)
        if (read < 0) throw EOFException("انتهى الاتصال أثناء قراءة $count بايت")
        offset += read
    }
    return buffer
}

/**
 * يقرأ هيدر HTTP (لحد CRLFCRLF) ويرجعه كنص من غير الفاصل الأخير.
 * بحد أقصى [maxBytes] حماية من هيدر ضخم. بيرجع null لو الاتصال قفل قبل أي بايت.
 */
internal fun InputStream.readHttpHeaderBlock(maxBytes: Int = 64 * 1024): String? {
    val buffer = StringBuilder()
    var matched = 0 // طول تطابق لاحقة \r\n\r\n الحالية
    var anyByte = false
    while (true) {
        val b = read()
        if (b < 0) {
            return if (anyByte) buffer.toString() else null
        }
        anyByte = true
        buffer.append(b.toChar())
        if (buffer.length > maxBytes) throw IOException("هيدر HTTP أكبر من الحد المسموح")
        matched = when {
            matched == 0 && b == '\r'.code -> 1
            matched == 1 && b == '\n'.code -> 2
            matched == 2 && b == '\r'.code -> 3
            matched == 3 && b == '\n'.code -> 4
            b == '\r'.code -> 1
            else -> 0
        }
        if (matched == 4) {
            return buffer.substring(0, buffer.length - 4)
        }
    }
}

/** يكتب نص ASCII ويفلش. */
internal fun OutputStream.writeAscii(text: String) {
    write(text.toByteArray(Charsets.US_ASCII))
    flush()
}

/**
 * ترحيل ثنائي الاتجاه بين سوكيت العميل وسوكيت الهدف لحد ما أي اتجاه يقفل.
 * بيشتغل على خيطين من [executor] وبيستنى لحد ما الاتجاهين يخلصوا أو السوكيتات تتقفل
 * من بره (إيقاف نظيف). نصف القفل (half-close) مدعوم: EOF في اتجاه بيقفل إخراج
 * الطرف التاني ويسيب الاتجاه المعاكس يكمل.
 */
internal fun relayBidirectional(
    client: Socket,
    target: Socket,
    executor: ExecutorService,
    initialClientBytes: ByteArray = ByteArray(0),
) {
    val done = java.util.concurrent.CountDownLatch(2)
    fun pump(from: Socket, to: Socket, initial: ByteArray) {
        try {
            val input = from.getInputStream()
            val output = to.getOutputStream()
            if (initial.isNotEmpty()) {
                output.write(initial)
                output.flush()
            }
            val buffer = ByteArray(32 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                output.write(buffer, 0, read)
                output.flush()
            }
        } catch (_: IOException) {
            // اتصال اتقفل أو اتقطع: ننهي الاتجاه ده.
        } finally {
            try {
                to.shutdownOutput()
            } catch (_: IOException) {
            }
            done.countDown()
        }
    }
    executor.execute { pump(client, target, initialClientBytes) }
    executor.execute { pump(target, client, ByteArray(0)) }
    try {
        done.await()
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

/** يقفل سوكيت بهدوء. */
internal fun Socket.closeQuietly() {
    try {
        close()
    } catch (_: IOException) {
    }
}

/** يقفل سوكيت UDP بهدوء. */
internal fun DatagramSocket.closeQuietly() {
    try {
        close()
    } catch (_: Exception) {
    }
}
