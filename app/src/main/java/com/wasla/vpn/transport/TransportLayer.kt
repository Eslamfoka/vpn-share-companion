package com.wasla.vpn.transport

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.provider.Settings
import androidx.core.content.ContextCompat
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * طبقة الوسائل في «وصلة VPN» — Muse رقم ٤.
 *
 * مسؤوليتها الوحيدة: اكتشاف واجهات الشبكة المحلية اللي الجهاز التاني
 * ممكن يوصل منها لتطبيقنا (هوتسبوت النظام / هوتسبوت محلي / USB / بلوتوث)،
 * وإرجاع عناوين IPv4 الخاصة بتاعتها عشان قلب البروكسي (رقم ٣) يسمع عليها هي بس.
 *
 * قواعد أمان ثابتة:
 * - ممنوع إرجاع 0.0.0.0 أو أي عنوان عام — الاستماع على واجهة محلية محددة بس.
 * - واجهات الـVPN نفسها (tun/ppp) مستبعدة دايمًا؛ دي مخرج النفق مش مدخل الجهاز التاني.
 * - مفيش أي محاولة لتفعيل Tethering برمجيًا بصلاحيات مخفية؛ أندرويد بيمنع ده
 *   على التطبيقات العادية، فبنفتح شاشة إعدادات النظام والمستخدم يفعّل بنفسه.
 */

enum class TransportKind { SYSTEM_HOTSPOT, LOCAL_HOTSPOT, USB, BLUETOOTH, ETHERNET }

data class TransportEndpoint(
    val kind: TransportKind,
    val interfaceName: String,
    val ipv4: String,
) {
    /** العنوان اللي يتحط في إعداد البروكسي على الجهاز التاني. */
    fun proxyHost(): String = ipv4
}

object TransportDiscovery {

    /** تصنيف اسم الواجهة — دالة نقية قابلة للاختبار على JVM. */
    fun classify(name: String): TransportKind? {
        val n = name.lowercase()
        return when {
            n.startsWith("tun") || n.startsWith("ppp") || n == "lo" -> null
            n.startsWith("rndis") || n.startsWith("usb") || n.startsWith("ncm") -> TransportKind.USB
            n.startsWith("bt-pan") || n.startsWith("bnep") -> TransportKind.BLUETOOTH
            n.startsWith("ap") || n.startsWith("swlan") || n.startsWith("softap") ->
                TransportKind.SYSTEM_HOTSPOT
            // wlan1/wlan2 غالبًا واجهة الهوتسبوت الثانية؛ wlan0 هي اتصال الواي فاي نفسه
            n.startsWith("wlan") && n != "wlan0" -> TransportKind.SYSTEM_HOTSPOT
            n.startsWith("eth") -> TransportKind.ETHERNET
            else -> null
        }
    }

    /** عنوان IPv4 خاص صالح للاستماع المحلي؟ دالة نقية قابلة للاختبار. */
    fun isPrivateIpv4(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        val (a, b) = octets[0] to octets[1]
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168)
        // ملحوظة: 169.254 (link-local) مستبعد عمدًا — مش عنوان هوتسبوت مستقر.
    }

    /** كل نقاط الوصول المحلية المتاحة دلوقتي، مرتّبة بالأولوية: هوتسبوت، USB، بلوتوث. */
    fun discover(): List<TransportEndpoint> {
        val found = mutableListOf<TransportEndpoint>()
        val interfaces = runCatching { NetworkInterface.getNetworkInterfaces() }
            .getOrNull() ?: return emptyList()
        for (iface in interfaces) {
            if (!runCatching { iface.isUp }.getOrDefault(false)) continue
            // wlan0 حالة خاصة: أجهزة كتير بتعيد استخدامها كواجهة AP لما الواي فاي
            // مقفول، وساعتها هي واجهة الهوتسبوت نفسها؛ ولو الواي فاي شغال فهي
            // اتصال LAN عادي. في الحالتين عنوان محلي صالح كملاذ أخير، فبنقبلها
            // كـ ETHERNET (أقل أولوية) بدل استبعادها تمامًا (إصلاح المدير 2026-12-16).
            val kind = classify(iface.name)
                ?: if (iface.name.equals("wlan0", ignoreCase = true)) {
                    TransportKind.ETHERNET
                } else {
                    continue
                }
            for (addr in iface.inetAddresses) {
                if (addr !is Inet4Address) continue
                val host = addr.hostAddress ?: continue
                if (!isPrivateIpv4(host)) continue
                found += TransportEndpoint(kind, iface.name, host)
            }
        }
        val priority = listOf(
            TransportKind.SYSTEM_HOTSPOT, TransportKind.LOCAL_HOTSPOT,
            TransportKind.USB, TransportKind.BLUETOOTH, TransportKind.ETHERNET,
        )
        return found.sortedBy { priority.indexOf(it.kind) }
    }

    /** أفضل نقطة وصول حالية أو null لو مفيش وسيلة مشاركة شغالة. */
    fun best(): TransportEndpoint? = discover().firstOrNull()

    /**
     * اختيار نقطة الوصول حسب أولوية وسيلة المشاركة اللي اختارها المستخدم:
     * أول نقطة من الأنواع المفضلة، ولو مفيش أي واحدة منها يبقى أول نقطة متاحة.
     * دالة نقية قابلة للاختبار (إصلاح المدير 2026-12-16: كانت متنفذة جوه الخدمة).
     */
    fun selectEndpoint(
        endpoints: List<TransportEndpoint>,
        preferredKinds: List<TransportKind>,
    ): TransportEndpoint? =
        endpoints.firstOrNull { it.kind in preferredKinds } ?: endpoints.firstOrNull()
}

/**
 * مراقب دوري: الواجهات بتظهر وتختفي والـIP بيتغير كل مرة الهوتسبوت يشتغل،
 * فبنعيد الاكتشاف كل ثانيتين ونبلّغ بس لما المجموعة تتغير فعليًا.
 * المدير/الواجهة يوقفوا البروكسي أو يعيدوا ربطه عند التغيير (Kill Switch عند رقم ٣/٥).
 */
class TransportWatcher(
    private val intervalMs: Long = 2_000L,
    private val onChange: (List<TransportEndpoint>) -> Unit,
) {
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var last: List<TransportEndpoint> = emptyList()
    @Volatile private var running = false

    fun start() {
        if (running) return
        running = true
        val t = HandlerThread("wasla-transport-watcher").apply { start() }
        thread = t
        handler = Handler(t.looper).also { it.post(poll) }
    }

    fun stop() {
        running = false
        handler?.removeCallbacks(poll)
        thread?.quitSafely()
        thread = null
        handler = null
    }

    private val poll = object : Runnable {
        override fun run() {
            if (!running) return
            val current = TransportDiscovery.discover()
            if (current != last) {
                last = current
                onChange(current)
            }
            handler?.postDelayed(this, intervalMs)
        }
    }
}

/**
 * الهوتسبوت المحلي (LocalOnlyHotspot) — بديل لما هوتسبوت النظام مش متاح.
 * حدوده الصريحة: الاسم وكلمة السر بيولّدهم النظام ومش بنتحكم فيهم،
 * ومفيش إنترنت من خلاله بذاته — الجهاز التاني بيكلّم البروكسي بتاعنا بس،
 * وهو ده المطلوب أصلًا في وصلة. بيحتاج إذن موقع/أجهزة قريبة حسب نسخة أندرويد.
 */
class LocalHotspotController(context: Context) {
    private val appContext = context.applicationContext
    private var reservation: WifiManager.LocalOnlyHotspotReservation? = null

    fun hasPermission(): Boolean {
        val permission = if (Build.VERSION.SDK_INT >= 33) {
            Manifest.permission.NEARBY_WIFI_DEVICES
        } else {
            Manifest.permission.ACCESS_FINE_LOCATION
        }
        return ContextCompat.checkSelfPermission(appContext, permission) ==
            PackageManager.PERMISSION_GRANTED
    }

    /** يبدأ الهوتسبوت المحلي؛ onReady بيستلم (الاسم، كلمة السر) لعرضهم/QR. */
    fun start(onReady: (ssid: String, passphrase: String) -> Unit, onFailed: (Int) -> Unit) {
        if (!hasPermission()) { onFailed(-1); return }
        val wifi = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val callback = object : WifiManager.LocalOnlyHotspotCallback() {
            override fun onStarted(res: WifiManager.LocalOnlyHotspotReservation) {
                reservation = res
                val (ssid, pass) = if (Build.VERSION.SDK_INT >= 30) {
                    val cfg = res.softApConfiguration
                    (cfg.ssid ?: "") to (cfg.passphrase ?: "")
                } else {
                    @Suppress("DEPRECATION")
                    val cfg = res.wifiConfiguration
                    (cfg?.SSID?.trim('"') ?: "") to (cfg?.preSharedKey?.trim('"') ?: "")
                }
                onReady(ssid, pass)
            }
            override fun onFailed(reason: Int) = onFailed(reason)
            override fun onStopped() { reservation = null }
        }
        runCatching { wifi.startLocalOnlyHotspot(callback, null) }
            .onFailure { onFailed(-2) }
    }

    fun stop() {
        runCatching { reservation?.close() }
        reservation = null
    }
}

/** فتح شاشات النظام اللي المستخدم يفعّل منها الوسيلة بنفسه — مفيش تفعيل صامت. */
object TransportSettings {
    fun openTetheringSettings(context: Context) {
        val direct = Intent().setComponent(
            ComponentName("com.android.settings", "com.android.settings.TetherSettings")
        )
        val fallback = Intent(Settings.ACTION_WIRELESS_SETTINGS)
        runCatching { context.startActivity(direct) }
            .recoverCatching { context.startActivity(fallback) }
    }
}
