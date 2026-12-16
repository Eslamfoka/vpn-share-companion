package com.wasla.proxy

import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * قلب بروكسي «وصلة VPN» — Muse رقم 3.
 *
 * الوحدة دي مرشح الحل الأساسي لمشكلة «متصل بس مفيش نت» وقت الـVPN:
 * تطبيقنا على موبايل إسلام بيفتح الاتصالات لبره فتعدي جوه النفق ويرجع
 * النت للجهاز التاني. التصميم وحدوده الصريحة في README.
 *
 * ضمانات القلب:
 * - رفض التشغيل لو مفيش VPN شغال ([VpnChecker] بيتحقن من طبقة أندرويد).
 * - الاستماع على عناوين الواجهات المحلية الممررة بس؛ رفض 0.0.0.0 والعناوين العامة.
 * - حل DNS على جهاز إسلام (الاسم بيتحل بمحلّل نظام الجهاز المضيف عبر الـVPN).
 * - إيقاف نظيف فوري: [stop] بيقفل المستمعين وكل الاتصالات الحية، فالـKill Switch
 *   بتاع رقم 5 يقدر يوقف المشاركة في لحظتها.
 */
class WaslaProxyCore(
    private val config: ProxyConfig,
    private val vpnChecker: VpnChecker,
) {
    private val running = AtomicBoolean(false)
    private val registry = ConnectionRegistry()
    private val connectionSlots = Semaphore(config.maxConnections)
    private var serverSockets: List<ServerSocket> = emptyList()
    private var acceptExecutor: ExecutorService? = null
    private var workerExecutor: ExecutorService? = null
    private var relayExecutor: ExecutorService? = null

    val isRunning: Boolean get() = running.get()

    /** عدد الاتصالات الحية دلوقتي (للعرض/المراقبة). */
    val activeConnections: Int get() = registry.size

    /**
     * عناوين المستمعين الفعلية بعد بدء ناجح، بصيغة "host:port" — مصدر الحقيقة
     * اللي طبقة الدمج تعرضه في الواجهة وتسجّله في سجل العمليات وتتحقق منه،
     * بدل أي عنوان «متوقع» ممكن يكون السيرفر مش مربوط عليه أصلًا.
     * (إضافة المدير 2026-12-16 — من غير أي تغيير في منطق البروكسي.)
     */
    fun listeningEndpoints(): List<String> =
        serverSockets.map { socket ->
            val host = socket.inetAddress?.hostAddress ?: "?"
            "$host:${socket.localPort}"
        }

    /**
     * بدء التشغيل. بيرمي [VpnNotActiveException] لو مفيش VPN،
     * و[NonLocalBindAddressException] لو أي عنوان ربط مش محلي،
     * و[ProxyStartException] لو الربط فشل (بورت مشغول مثلًا).
     */
    @Synchronized
    fun start() {
        if (running.get()) return
        if (!vpnChecker.isVpnActive()) throw VpnNotActiveException()
        validateBindAddresses(config.bindAddresses)

        val workers = daemonExecutor("wasla-worker", config.maxConnections)
        val relays = daemonExecutor("wasla-relay", config.maxConnections * 2)
        val httpHandler = HttpProxyHandler(config, registry, relays)
        val socksHandler = Socks5ProxyHandler(config, registry, relays)
        val setupHandler = if (config.setupEnabled) SetupServerHandler(config, registry) else null

        val opened = mutableListOf<ServerSocket>()
        try {
            for (address in config.bindAddresses) {
                opened += listen(address, config.httpPort) { socket -> httpHandler.handle(socket) }
                opened += listen(address, config.socksPort) { socket -> socksHandler.handle(socket) }
                if (setupHandler != null) {
                    opened += listen(address, config.setupPort) { socket -> setupHandler.handle(socket) }
                }
            }
        } catch (e: IOException) {
            opened.forEach { try { it.close() } catch (_: IOException) {} }
            workers.shutdownNow()
            relays.shutdownNow()
            throw ProxyStartException("فشل فتح مستمعي البروكسي: ${e.message}")
        }

        serverSockets = opened
        workerExecutor = workers
        relayExecutor = relays
        acceptExecutor = daemonExecutor("wasla-accept", opened.size)
        running.set(true)
        for (serverSocket in opened) {
            acceptExecutor?.execute { acceptLoop(serverSocket) }
        }
    }

    private class Listener(
        val serverSocket: ServerSocket,
        val handler: (Socket) -> Unit,
    )

    private val listeners = mutableListOf<Listener>()

    private fun listen(
        address: java.net.InetAddress,
        port: Int,
        handler: (Socket) -> Unit,
    ): ServerSocket {
        val serverSocket = ServerSocket()
        serverSocket.reuseAddress = true
        serverSocket.bind(InetSocketAddress(address, port), 128)
        synchronized(listeners) { listeners += Listener(serverSocket, handler) }
        return serverSocket
    }

    private fun acceptLoop(serverSocket: ServerSocket) {
        val handler = synchronized(listeners) {
            listeners.firstOrNull { it.serverSocket === serverSocket }?.handler
        } ?: return
        while (running.get()) {
            val client = try {
                serverSocket.accept()
            } catch (_: IOException) {
                break // المستمع اتقفل (إيقاف) أو خطأ قاتل
            }
            if (!connectionSlots.tryAcquire()) {
                client.closeQuietly() // وصلنا لحد الاتصالات: ارفض الجديد
                continue
            }
            val workers = workerExecutor
            if (workers == null) {
                connectionSlots.release()
                client.closeQuietly()
                break
            }
            try {
                workers.execute {
                    try {
                        handler(client)
                    } finally {
                        connectionSlots.release()
                    }
                }
            } catch (_: Exception) {
                connectionSlots.release()
                client.closeQuietly()
            }
        }
    }

    /**
     * إيقاف نظيف فوري: يقفل المستمعين وكل الاتصالات الحية (عميل وهدف وUDP)
     * فأي ترحيل شغال بيموت في لحظتها. آمن يتنده أكتر من مرة ومن أي خيط —
     * ده اللي الـKill Switch بتاع رقم 5 هيندهه.
     */
    @Synchronized
    fun stop() {
        if (!running.getAndSet(false)) {
            // حتى لو مش شغال، اتأكد إن مفيش اتصالات متبقية.
            registry.closeAll()
            return
        }
        for (serverSocket in serverSockets) {
            try {
                serverSocket.close()
            } catch (_: IOException) {
            }
        }
        serverSockets = emptyList()
        synchronized(listeners) { listeners.clear() }
        registry.closeAll()
        acceptExecutor?.shutdownNow()
        workerExecutor?.shutdownNow()
        relayExecutor?.shutdownNow()
        acceptExecutor = null
        workerExecutor = null
        relayExecutor = null
    }
}

/**
 * حارس المشاركة: بيراقب حالة الـVPN ولو وقع أثناء المشاركة بيوقف كل حاجة فورًا
 * (القلب + أي إيقاف إضافي عند طبقة الدمج) عشان مفيش ترافيك يعدي بره النفق.
 *
 * المنطق مستقل عن أندرويد وقابل للاختبار: بياخد [VpnChecker] وcallback للإيقاف.
 * طبقة أندرويد تقدر كمان تنده [onVpnLost] مباشرة من NetworkCallback أول ما
 * شبكة الـVPN تختفي، والفحص الدوري هنا شبكة أمان إضافية.
 */
class ShareGuard(
    private val vpnChecker: VpnChecker,
    private val onVpnLost: () -> Unit,
    private val pollIntervalMs: Long = 2_000,
) {
    private val watching = AtomicBoolean(false)
    private var scheduler: ScheduledExecutorService? = null

    val isWatching: Boolean get() = watching.get()

    /** يبدأ المراقبة. لو الـVPN مش شغال أصلًا من البداية، بيوقف فورًا. */
    @Synchronized
    fun startWatching() {
        if (watching.get()) return
        if (!vpnChecker.isVpnActive()) {
            onVpnLost()
            return
        }
        watching.set(true)
        val executor = Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "wasla-share-guard").apply { isDaemon = true }
        }
        scheduler = executor
        executor.scheduleWithFixedDelay(
            { checkOnce() },
            pollIntervalMs, pollIntervalMs, TimeUnit.MILLISECONDS
        )
    }

    /** فحص واحد: لو الـVPN وقع، أوقف المشاركة ووقف المراقبة. */
    fun checkOnce() {
        if (!watching.get()) return
        if (!vpnChecker.isVpnActive()) {
            stopWatching()
            onVpnLost()
        }
    }

    /** إشارة فورية من طبقة أندرويد (NetworkCallback.onLost لشبكة VPN). */
    fun onVpnLostSignal() {
        if (watching.get()) {
            stopWatching()
            onVpnLost()
        }
    }

    @Synchronized
    fun stopWatching() {
        watching.set(false)
        scheduler?.shutdownNow()
        scheduler = null
    }
}
