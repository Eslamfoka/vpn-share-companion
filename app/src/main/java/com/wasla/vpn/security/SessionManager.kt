package com.wasla.vpn.security

import com.wasla.proxy.ProxyAuthenticator
import com.wasla.proxy.SessionGate
import java.net.InetAddress
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * طبقة الأمان في «وصلة VPN» — تنفيذ المدير من مواصفة Muse رقم ٥ المسلّمة
 * (كود رقم ٥ المضغوط لم يصل فعليًا في الجروب؛ اتنفذت مواصفته من تقريره وملخصه):
 * - يوزر + كلمة سر مؤقتة لكل جلسة، بانتهاء قابل للظبط.
 * - قبول عملاء محليين بس: القلب بيربط على واجهات محلية أصلًا، والبوابة دي
 *   بتحكم مين يقدر يفتح صفحة الإعداد ويشوف بيانات الاتصال.
 * - حد أجهزة + فصل يدوي لأي جهاز (حظر عنوانه من بوابة الإعداد).
 * - سجل عمليات بس (بدء/إيقاف/جهاز جديد/فصل/سقوط VPN) — مفيش تسجيل محتوى تصفح أبدًا.
 * - Kill Switch: الخدمة بتربط ShareGuard بتاع القلب بالإيقاف الفوري؛
 *   والجلسة هنا بتتقفل مع أي إيقاف فالمصادقة تموت معاها.
 */
class SessionManager(
    private val deviceLimit: Int = DEFAULT_DEVICE_LIMIT,
    private val sessionDurationMs: Long = DEFAULT_SESSION_DURATION_MS,
) : ProxyAuthenticator, SessionGate {

    data class Device(val ip: String, val firstSeenAtMs: Long)

    private val lock = Any()
    private var active = false
    private var expiresAtMs = 0L
    private var currentUsername: String? = null
    private var currentPassword: String? = null
    private val devices = linkedMapOf<String, Device>()
    private val blockedIps = mutableSetOf<String>()
    private val opsLog = ArrayDeque<String>()

    val username: String? get() = synchronized(lock) { currentUsername }
    val password: String? get() = synchronized(lock) { currentPassword }

    val isSessionActive: Boolean
        get() = synchronized(lock) { active && System.currentTimeMillis() < expiresAtMs }

    fun startSession() {
        synchronized(lock) {
            currentUsername = SESSION_USERNAME
            currentPassword = generatePassword()
            expiresAtMs = System.currentTimeMillis() + sessionDurationMs
            active = true
            devices.clear()
            blockedIps.clear()
            logLocked("بدء جلسة مشاركة جديدة (تنتهي بعد ${sessionDurationMs / 60_000} دقيقة)")
        }
    }

    /** كلمة سر جديدة من غير ما الجلسة تقع — المصادقة الجديدة بتستخدمها فورًا. */
    fun regeneratePassword() {
        synchronized(lock) {
            if (!active) return
            currentPassword = generatePassword()
            logLocked("توليد كلمة سر جديدة للجلسة")
        }
    }

    fun endSession(reason: String) {
        synchronized(lock) {
            if (active) logLocked("إنهاء الجلسة: $reason")
            active = false
            currentPassword = null
            devices.clear()
        }
    }

    /** مصادقة البروكسي (HTTP Basic + SOCKS5 user/pass) — من غير جلسة حية الكل بيترفض. */
    override fun authenticate(username: String, password: String): Boolean {
        synchronized(lock) {
            if (!active || System.currentTimeMillis() >= expiresAtMs) return false
            return username == currentUsername && password == currentPassword
        }
    }

    /**
     * بوابة خادم الإعداد: الجهاز اللي يفتح صفحة الإعداد بيتم تسجيله كجهاز عرف
     * بيانات الاتصال، وحد الأجهزة بيمنع اللي بعده، والمفصول بيتحظر.
     */
    override fun isSetupAllowed(remoteAddress: InetAddress): Boolean {
        val ip = remoteAddress.hostAddress ?: return false
        synchronized(lock) {
            if (!active || System.currentTimeMillis() >= expiresAtMs) return false
            if (ip in blockedIps) return false
            if (!devices.containsKey(ip)) {
                if (devices.size >= deviceLimit) {
                    logLocked("رفض جهاز جديد ($ip): اتوصل لحد الأجهزة ($deviceLimit)")
                    return false
                }
                devices[ip] = Device(ip, System.currentTimeMillis())
                logLocked("جهاز جديد وصل لصفحة الإعداد: $ip")
            }
            return true
        }
    }

    /** فصل جهاز يدويًا: حظره من بوابة الإعداد فيتوقف تعريفه واتصالاته الجديدة. */
    fun disconnectDevice(ip: String) {
        synchronized(lock) {
            blockedIps += ip
            devices.remove(ip)
            logLocked("فصل جهاز يدويًا: $ip")
        }
    }

    fun connectedDevices(): List<Device> = synchronized(lock) { devices.values.toList() }

    fun opsLog(): List<String> = synchronized(lock) { opsLog.toList() }

    fun logEvent(message: String) {
        synchronized(lock) { logLocked(message) }
    }

    private fun logLocked(message: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        opsLog.addLast("[$ts] $message")
        while (opsLog.size > MAX_LOG_ENTRIES) opsLog.removeFirst()
    }

    private fun generatePassword(): String {
        val random = SecureRandom()
        return buildString {
            repeat(PASSWORD_LENGTH) {
                append(PASSWORD_ALPHABET[random.nextInt(PASSWORD_ALPHABET.length)])
            }
        }
    }

    companion object {
        const val SESSION_USERNAME = "wasla"
        const val DEFAULT_DEVICE_LIMIT = 3
        const val DEFAULT_SESSION_DURATION_MS = 2 * 60 * 60 * 1000L
        private const val PASSWORD_LENGTH = 10
        private const val PASSWORD_ALPHABET =
            "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
        private const val MAX_LOG_ENTRIES = 200
    }
}
