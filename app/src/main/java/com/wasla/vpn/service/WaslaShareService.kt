package com.wasla.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.wasla.proxy.AndroidVpnChecker
import com.wasla.proxy.AndroidVpnWatcher
import com.wasla.proxy.ProxyConfig
import com.wasla.proxy.ProxyStartException
import com.wasla.proxy.ShareGuard
import com.wasla.proxy.WaslaProxyCore
import com.wasla.vpn.MainActivity
import com.wasla.vpn.R
import com.wasla.vpn.ShareController
import com.wasla.vpn.security.SessionManager
import com.wasla.vpn.transport.TransportDiscovery
import com.wasla.vpn.transport.TransportEndpoint
import com.wasla.vpn.transport.TransportKind
import com.wasla.vpn.transport.TransportWatcher
import com.wasla.vpn.ui.ConnectedDeviceUi
import com.wasla.vpn.ui.ShareMethod
import com.wasla.vpn.ui.SharePhase
import com.wasla.vpn.ui.WaslaUiState
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.concurrent.thread

/**
 * خدمة المشاركة الأمامية في «وصلة VPN»:
 * بتربط قلب البروكسي (رقم ٣) + الوسائل (رقم ٤) + الأمان (رقم ٥) في جلسة واحدة،
 * وبتكتب حالة الواجهة (رقم ٢) في [ShareController].
 *
 * قواعد ثابتة: مفيش بدء من غير VPN شغال، الاستماع على عنوان واجهة محلية
 * واحدة بس، ولو الـVPN وقع أو الوسيلة اختفت المشاركة تقف فورًا (Kill Switch).
 *
 * إصلاح المدير 2026-12-16 (فشل ميداني: صفحة الإعداد لا تُفتح من أي جهاز):
 * - مفيش عرض لعنوان على إنه «جاهز» قبل التحقق الفعلي إن سيرفر الإعداد بيرد
 *   عليه باتصال TCP حقيقي ([verifySetupReachable])؛ والعناوين المعروضة/المسجلة
 *   بتتاخد من مستمعي القلب الفعليين (listeningEndpoints) كمصدر حقيقة واحد.
 * - لو الهوتسبوت لسه بيقوم وقت ضغطة «شير»، الخدمة بتستنى الواجهة تظهر
 *   (حالة انتظار لحد ٦٠ ثانية) بدل الفشل الفوري أو الربط على عنوان وهمي.
 * - الربط بيضم اللوب باك جنب عنوان الواجهة عشان نقدر نفرّق بين «السيرفر ميت»
 *   و«طريق الهوتسبوت محجوب» (غالبًا Kill Switch الـVPN)، وكل فشل بيظهر
 *   للمستخدم برسالة واضحة بدل رابط ميت صامت.
 */
class WaslaShareService : Service() {

    private var core: WaslaProxyCore? = null
    private var guard: ShareGuard? = null
    private var vpnWatcher: AndroidVpnWatcher? = null
    private var transportWatcher: TransportWatcher? = null
    private var sessionManager: SessionManager? = null
    private var currentEndpoint: TransportEndpoint? = null

    @Volatile private var polling = false
    @Volatile private var tornDown = true
    private var lastNotificationText: String? = null

    /** هل اتأكدنا فعليًا إن سيرفر الإعداد بيرد على عنوان الواجهة المعروض؟ */
    @Volatile private var setupVerified = false

    /** وضع انتظار ظهور واجهة مشاركة بعد ضغطة «شير» (الهوتسبوت لسه بيقوم). */
    @Volatile private var pendingStart = false
    @Volatile private var pendingDeadlineMs = 0L
    private var pendingThread: Thread? = null

    private lateinit var vpnChecker: AndroidVpnChecker

    override fun onCreate() {
        super.onCreate()
        vpnChecker = AndroidVpnChecker(this)
        createNotificationChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startSharing()
            ACTION_STOP -> stopSharing(SharePhase.IDLE, null)
            ACTION_REGEN_PASSWORD -> {
                sessionManager?.regeneratePassword()
                refreshState()
            }
            ACTION_DISCONNECT_DEVICE -> {
                intent.getStringExtra(EXTRA_DEVICE_ID)?.let { sessionManager?.disconnectDevice(it) }
                refreshState()
            }
        }
        return START_STICKY
    }

    private fun startSharing() {
        if (core != null || pendingStart) return
        tornDown = false
        setupVerified = false
        // الخدمة الأمامية لازم تتعلن فورًا، وبعدين نكمل التجهيز.
        ServiceCompat.startForeground(
            this, NOTIFICATION_ID, buildNotification("بنجهّز المشاركة…"),
            if (Build.VERSION.SDK_INT >= 29) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            } else {
                0
            },
        )
        ShareController.update {
            it.copy(phase = SharePhase.STARTING, errorMessage = null, method = ShareController.selectedMethod)
        }

        if (!vpnChecker.isVpnActive()) {
            failStart("الـVPN مش شغال — شغّل تطبيق الـVPN بتاعك الأول")
            return
        }
        val session = SessionManager().also { it.startSession() }
        sessionManager = session

        val endpoint = pickEndpoint()
        if (endpoint == null) {
            // الهوتسبوت ممكن يكون لسه بيقوم: نستنى الواجهة تظهر بدل الفشل الفوري،
            // والمراقب هيبدأ المشاركة تلقائيًا أول ما يلاقيها (حد أقصى دقيقة).
            pendingStart = true
            pendingDeadlineMs = System.currentTimeMillis() + PENDING_TIMEOUT_MS
            ShareController.update {
                it.copy(
                    phase = SharePhase.STARTING,
                    errorMessage = "مستني واجهة الهوتسبوت/USB تظهر… شغّل الهوتسبوت وسيبه ثواني",
                    method = ShareController.selectedMethod,
                )
            }
            session.logEvent("بدء المشاركة اتأجل: مفيش واجهة مشاركة ظاهرة لسه — في الانتظار")
            transportWatcher = TransportWatcher { endpoints -> handleTransportChange(endpoints) }
                .also { it.start() }
            startPendingTimeout()
            return
        }
        beginSharing(endpoint, session)
    }

    /** بدء فعلي بعد ما لقينا واجهة: ربط + حراسة + مراقبة + تحقق إن السيرفر بيرد. */
    private fun beginSharing(endpoint: TransportEndpoint, session: SessionManager) {
        pendingStart = false
        currentEndpoint = endpoint

        if (!startCore(endpoint, session)) return

        // مصدر الحقيقة: العناوين اللي القلب مربوط عليها فعليًا، في السجل والواجهة.
        session.logEvent(
            "المستمعون مربوطين فعليًا على: " +
                (core?.listeningEndpoints()?.joinToString() ?: "غير معروف"),
        )

        guard = ShareGuard(vpnChecker, onVpnLost = { handleVpnLost() }).also { it.startWatching() }
        vpnWatcher = AndroidVpnWatcher(this) { guard?.onVpnLostSignal() }.also { it.start() }
        if (transportWatcher == null) {
            transportWatcher = TransportWatcher { endpoints -> handleTransportChange(endpoints) }
                .also { it.start() }
        }

        session.logEvent("المشاركة بدأت على ${endpoint.kind} (${endpoint.ipv4})")
        startPolling()
        refreshState()
        verifySetupReachable(endpoint, session, allowRebind = true)
    }

    /** مهلة وضع الانتظار: لو مفيش واجهة ظهرت في دقيقة، فشل واضح للمستخدم. */
    private fun startPendingTimeout() {
        pendingThread = thread(isDaemon = true, name = "wasla-pending-timeout") {
            while (pendingStart && !tornDown) {
                if (System.currentTimeMillis() >= pendingDeadlineMs) {
                    pendingStart = false
                    failStart("مفيش وسيلة مشاركة ظهرت: شغّل الهوتسبوت أو وصّل كابل USB الأول")
                    return@thread
                }
                try {
                    Thread.sleep(500)
                } catch (_: InterruptedException) {
                    return@thread
                }
            }
        }
    }

    private fun startCore(endpoint: TransportEndpoint, session: SessionManager): Boolean {
        val config = ProxyConfig(
            // عنوان الواجهة هو العنوان المعروض للجهاز التاني؛ واللوب باك زيادة
            // عشان التحقق المحلي وفتح صفحة الإعداد على نفس الجهاز وقت الفحص.
            bindAddresses = listOf(
                InetAddress.getByName(endpoint.ipv4),
                InetAddress.getLoopbackAddress(),
            ),
            httpPort = HTTP_PORT,
            socksPort = SOCKS_PORT,
            setupPort = SETUP_PORT,
            authenticator = session,
            sessionGate = session,
        )
        val newCore = WaslaProxyCore(config, vpnChecker)
        return try {
            newCore.start()
            core = newCore
            // العنوان المعروض لازم يكون القلب مربوط عليه فعليًا ببورت الإعداد.
            val bound = newCore.listeningEndpoints()
            if ("${endpoint.ipv4}:$SETUP_PORT" !in bound) {
                newCore.stop()
                core = null
                failStart("السيرفر ما اتربطش على عنوان الهوتسبوت ${endpoint.ipv4} — المربوط فعليًا: $bound")
                false
            } else {
                true
            }
        } catch (e: ProxyStartException) {
            failStart(e.message ?: "فشل بدء البروكسي")
            false
        }
    }

    /**
     * التحقق الفعلي إن سيرفر الإعداد بيقبل اتصالات على العنوان المعروض:
     * اتصال TCP خام (من غير أي طلب HTTP، فبوابة الجلسة مش بتتسجل كجهاز).
     * - لو ما ردش: إعادة اكتشاف وربط مرة واحدة (الواجهة ممكن تكون لسه بتستقر).
     * - لو اللوب باك بيرد وعنوان الهوتسبوت لأ: الطريق محجوب (غالبًا Kill Switch
     *   تطبيق الـVPN بيمنع الشبكة المحلية) — رسالة واضحة بدل رابط ميت.
     * - لو حتى اللوب باك ما بيردش: مشكلة في التطبيق نفسه — رسالة واضحة برضه.
     */
    private fun verifySetupReachable(
        endpoint: TransportEndpoint,
        session: SessionManager,
        allowRebind: Boolean,
    ) {
        thread(isDaemon = true, name = "wasla-verify-setup") {
            var attempts = 0
            while (!tornDown && core != null && attempts < VERIFY_ATTEMPTS) {
                if (tcpConnect(endpoint.ipv4, SETUP_PORT)) {
                    setupVerified = true
                    session.logEvent(
                        "اتأكد فعليًا: سيرفر الإعداد بيرد على ${endpoint.ipv4}:$SETUP_PORT",
                    )
                    refreshState()
                    return@thread
                }
                attempts++
                try {
                    Thread.sleep(VERIFY_DELAY_MS)
                } catch (_: InterruptedException) {
                    return@thread
                }
            }
            if (tornDown || core == null) return@thread

            val loopbackOk = tcpConnect(LOOPBACK_HOST, SETUP_PORT)
            if (loopbackOk && allowRebind) {
                session.logEvent(
                    "عنوان الهوتسبوت ${endpoint.ipv4} ما ردش والسيرفر حي محليًا — إعادة اكتشاف وربط مرة واحدة",
                )
                core?.stop()
                core = null
                setupVerified = false
                val rediscovered = pickEndpoint() ?: endpoint
                currentEndpoint = rediscovered
                if (!startCore(rediscovered, session)) return@thread
                session.logEvent(
                    "بعد إعادة الربط، المستمعون فعليًا على: " +
                        (core?.listeningEndpoints()?.joinToString() ?: "غير معروف"),
                )
                refreshState()
                verifySetupReachable(rediscovered, session, allowRebind = false)
                return@thread
            }
            if (loopbackOk) {
                failWhileRunning(
                    "سيرفر الإعداد شغال على الجهاز لكن الوصول لعنوان الهوتسبوت " +
                        "${endpoint.ipv4} محجوب — غالبًا Kill Switch تطبيق الـVPN أو إعداد " +
                        "«منع الاتصالات من غير VPN». فعّل «السماح بالشبكة المحلية/LAN» في " +
                        "تطبيق الـVPN (أو اقفل الـKill Switch) ودوس شير تاني.",
                    "طريق الهوتسبوت محجوب رغم إن السيرفر حي محليًا",
                )
            } else {
                failWhileRunning(
                    "سيرفر الإعداد مش بيرد حتى على نفس الجهاز — دي مشكلة في التطبيق. " +
                        "ابعت سكرين من الشاشة دي للمدير.",
                    "سيرفر الإعداد لا يرد حتى على اللوب باك",
                )
            }
        }
    }

    /** اتصال TCP خام بمهلة قصيرة: true لو البورت قبل الاتصال. */
    private fun tcpConnect(host: String, port: Int): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), VERIFY_TIMEOUT_MS)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    /** فشل أثناء التشغيل (بعد ما القلب بدأ): إيقاف نظيف + رسالة واضحة في الواجهة. */
    private fun failWhileRunning(message: String, logReason: String) {
        if (tornDown) return
        sessionManager?.logEvent("فشل أثناء التشغيل: $logReason")
        teardown()
        sessionManager?.endSession(logReason)
        sessionManager = null
        ShareController.update {
            WaslaUiState(
                vpnConnected = vpnChecker.isVpnActive(),
                phase = SharePhase.ERROR,
                method = ShareController.selectedMethod,
                errorMessage = message,
            )
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun failStart(message: String) {
        pendingStart = false
        pendingThread?.interrupt()
        pendingThread = null
        transportWatcher?.stop()
        transportWatcher = null
        sessionManager?.endSession("فشل البدء")
        sessionManager = null
        ShareController.update {
            WaslaUiState(
                vpnConnected = vpnChecker.isVpnActive(),
                phase = SharePhase.ERROR,
                method = ShareController.selectedMethod,
                errorMessage = message,
            )
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** سقوط الـVPN = Kill Switch: كل حاجة تقف في لحظتها ومفيش ترافيك مكشوف. */
    private fun handleVpnLost() {
        if (tornDown) return
        sessionManager?.logEvent("الـVPN وقع — Kill Switch وقف المشاركة فورًا")
        teardown()
        sessionManager?.endSession("سقوط الـVPN")
        sessionManager = null
        ShareController.update {
            WaslaUiState(
                vpnConnected = false,
                phase = SharePhase.VPN_LOST,
                method = ShareController.selectedMethod,
                errorMessage = "الـVPN وقع فالمشاركة وقفت فورًا — شغّل الـVPN ودوس شير تاني",
            )
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopSharing(phase: SharePhase, errorMessage: String?) {
        if (tornDown && core == null && !pendingStart) return
        teardown()
        sessionManager?.endSession("إيقاف يدوي من المستخدم")
        sessionManager = null
        ShareController.update {
            WaslaUiState(
                vpnConnected = vpnChecker.isVpnActive(),
                phase = phase,
                method = ShareController.selectedMethod,
                errorMessage = errorMessage,
            )
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** تغيير الوسائل: وضع الانتظار يبدأ أول ما واجهة تظهر؛ نفس العنوان = تجاهل؛ عنوان بديل = إعادة ربط؛ اختفاء = إيقاف. */
    private fun handleTransportChange(endpoints: List<TransportEndpoint>) {
        if (tornDown) return
        if (pendingStart) {
            if (endpoints.isEmpty()) return
            val session = sessionManager ?: return
            val endpoint = TransportDiscovery.selectEndpoint(endpoints, preferredKinds()) ?: return
            session.logEvent("واجهة المشاركة ظهرت: ${endpoint.kind} (${endpoint.ipv4}) — بدء تلقائي")
            beginSharing(endpoint, session)
            return
        }
        val current = currentEndpoint ?: return
        if (core == null) return
        if (endpoints.any { it.ipv4 == current.ipv4 }) return
        val session = sessionManager ?: return
        val replacement = endpoints.firstOrNull { it.kind == current.kind } ?: endpoints.firstOrNull()
        if (replacement == null) {
            session.logEvent("وسيلة المشاركة اختفت — إيقاف المشاركة")
            stopSharing(SharePhase.ERROR, "وسيلة المشاركة وقفت (الهوتسبوت/الكابل اتقفل) فالمشاركة وقفت")
            return
        }
        session.logEvent("عنوان الوسيلة اتغير: ${current.ipv4} ← ${replacement.ipv4} — إعادة ربط")
        core?.stop()
        core = null
        setupVerified = false
        currentEndpoint = replacement
        if (!startCore(replacement, session)) return
        session.logEvent(
            "بعد إعادة الربط، المستمعون فعليًا على: " +
                (core?.listeningEndpoints()?.joinToString() ?: "غير معروف"),
        )
        refreshState()
        verifySetupReachable(replacement, session, allowRebind = false)
    }

    private fun teardown() {
        tornDown = true
        polling = false
        pendingStart = false
        pendingThread?.interrupt()
        pendingThread = null
        setupVerified = false
        transportWatcher?.stop()
        transportWatcher = null
        vpnWatcher?.stop()
        vpnWatcher = null
        guard?.stopWatching()
        guard = null
        core?.stop()
        core = null
        currentEndpoint = null
    }

    override fun onDestroy() {
        teardown()
        super.onDestroy()
    }

    private fun startPolling() {
        if (polling) return
        polling = true
        thread(isDaemon = true, name = "wasla-state-poll") {
            while (polling) {
                try {
                    Thread.sleep(2_000)
                } catch (_: InterruptedException) {
                    break
                }
                if (polling) refreshState()
            }
        }
    }

    private fun refreshState() {
        val activeCore = core ?: return
        val session = sessionManager ?: return
        val endpoint = currentEndpoint ?: return
        val devices = session.connectedDevices().map { device ->
            ConnectedDeviceUi(
                id = device.ip,
                name = "جهاز ${device.ip}",
                downloadedBytes = 0,
                uploadedBytes = 0,
            )
        }
        val phase = when {
            activeCore.activeConnections > 0 -> SharePhase.DEVICE_CONNECTED
            devices.isNotEmpty() -> SharePhase.DEVICE_CONNECTED
            else -> SharePhase.WAITING_DEVICE
        }
        ShareController.update {
            it.copy(
                vpnConnected = true,
                phase = phase,
                method = ShareController.selectedMethod,
                proxyHost = endpoint.ipv4,
                httpPort = HTTP_PORT,
                socksPort = SOCKS_PORT,
                username = session.username,
                password = session.password,
                setupUrl = "http://${endpoint.ipv4}:$SETUP_PORT/",
                // «جاهز» بتتقال بس بعد تحقق فعلي إن السيرفر بيرد على العنوان ده.
                setupPageReady = setupVerified,
                devices = devices,
                errorMessage = null,
            )
        }
        val text = "المشاركة شغالة على ${endpoint.ipv4} — ${phase.label}"
        if (text != lastNotificationText) {
            lastNotificationText = text
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun preferredKinds(): List<TransportKind> = when (ShareController.selectedMethod) {
        ShareMethod.HOTSPOT ->
            listOf(TransportKind.SYSTEM_HOTSPOT, TransportKind.LOCAL_HOTSPOT)
        ShareMethod.USB -> listOf(TransportKind.USB)
        ShareMethod.BLUETOOTH -> listOf(TransportKind.BLUETOOTH)
    }

    private fun pickEndpoint(): TransportEndpoint? =
        TransportDiscovery.selectEndpoint(TransportDiscovery.discover(), preferredKinds())

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID, "مشاركة وصلة VPN", NotificationManager.IMPORTANCE_LOW,
        )
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        val openApp = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_wasla)
            .setContentTitle("وصلة VPN")
            .setContentText(text)
            .setContentIntent(openApp)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.wasla.vpn.action.START_SHARE"
        const val ACTION_STOP = "com.wasla.vpn.action.STOP_SHARE"
        const val ACTION_REGEN_PASSWORD = "com.wasla.vpn.action.REGEN_PASSWORD"
        const val ACTION_DISCONNECT_DEVICE = "com.wasla.vpn.action.DISCONNECT_DEVICE"
        const val EXTRA_DEVICE_ID = "com.wasla.vpn.extra.DEVICE_ID"

        private const val CHANNEL_ID = "wasla_share"
        private const val NOTIFICATION_ID = 42
        private const val HTTP_PORT = 8080
        private const val SOCKS_PORT = 1080
        private const val SETUP_PORT = 8081
        private const val LOOPBACK_HOST = "127.0.0.1"
        private const val PENDING_TIMEOUT_MS = 60_000L
        private const val VERIFY_ATTEMPTS = 5
        private const val VERIFY_DELAY_MS = 1_200L
        private const val VERIFY_TIMEOUT_MS = 2_000
    }
}
