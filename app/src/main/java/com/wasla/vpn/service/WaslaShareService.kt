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
import kotlin.concurrent.thread

/**
 * خدمة المشاركة الأمامية في «وصلة VPN»:
 * بتربط قلب البروكسي (رقم ٣) + الوسائل (رقم ٤) + الأمان (رقم ٥) في جلسة واحدة،
 * وبتكتب حالة الواجهة (رقم ٢) في [ShareController].
 *
 * قواعد ثابتة: مفيش بدء من غير VPN شغال، الاستماع على عنوان واجهة محلية
 * واحدة بس، ولو الـVPN وقع أو الوسيلة اختفت المشاركة تقف فورًا (Kill Switch).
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
        if (core != null) return
        tornDown = false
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
        val endpoint = pickEndpoint()
        if (endpoint == null) {
            failStart("مفيش وسيلة مشاركة متاحة: شغّل الهوتسبوت أو وصّل كابل USB الأول")
            return
        }
        val session = SessionManager().also { it.startSession() }
        sessionManager = session
        currentEndpoint = endpoint

        if (!startCore(endpoint, session)) return

        guard = ShareGuard(vpnChecker, onVpnLost = { handleVpnLost() }).also { it.startWatching() }
        vpnWatcher = AndroidVpnWatcher(this) { guard?.onVpnLostSignal() }.also { it.start() }
        transportWatcher = TransportWatcher { endpoints -> handleTransportChange(endpoints) }
            .also { it.start() }

        session.logEvent("المشاركة بدأت على ${endpoint.kind} (${endpoint.ipv4})")
        startPolling()
        refreshState()
    }

    private fun startCore(endpoint: TransportEndpoint, session: SessionManager): Boolean {
        val config = ProxyConfig(
            bindAddresses = listOf(InetAddress.getByName(endpoint.ipv4)),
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
            true
        } catch (e: ProxyStartException) {
            failStart(e.message ?: "فشل بدء البروكسي")
            false
        }
    }

    private fun failStart(message: String) {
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
        if (tornDown && core == null) return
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

    /** تغيير الوسائل: نفس العنوان = تجاهل؛ عنوان بديل = إعادة ربط؛ اختفاء = إيقاف. */
    private fun handleTransportChange(endpoints: List<TransportEndpoint>) {
        val current = currentEndpoint ?: return
        if (tornDown || core == null) return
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
        currentEndpoint = replacement
        if (!startCore(replacement, session)) return
        refreshState()
    }

    private fun teardown() {
        tornDown = true
        polling = false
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
                setupPageReady = true,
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

    private fun pickEndpoint(): TransportEndpoint? {
        val all = TransportDiscovery.discover()
        val preferredKinds = when (ShareController.selectedMethod) {
            ShareMethod.HOTSPOT ->
                listOf(TransportKind.SYSTEM_HOTSPOT, TransportKind.LOCAL_HOTSPOT)
            ShareMethod.USB -> listOf(TransportKind.USB)
            ShareMethod.BLUETOOTH -> listOf(TransportKind.BLUETOOTH)
        }
        return all.firstOrNull { it.kind in preferredKinds } ?: all.firstOrNull()
    }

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
    }
}
