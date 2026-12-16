package com.wasla.proxy

import java.net.InetAddress

/**
 * إعدادات قلب البروكسي «وصلة VPN» — Muse رقم 3.
 *
 * الملف ده فيه الواجهات اللي باقي الفريق يربط عليها:
 * - [VpnChecker]: فحص وجود VPN شغال قبل التشغيل (تنفيذه في طبقة أندرويد).
 * - [ProxyAuthenticator]: مصادقة اختيارية يوزر/كلمة سر (رقم 5 يربطها بجلساته).
 * - [SessionGate]: بوابة جلسة خادم الإعداد (رقم 5 مسؤول عن تفعيلها وانتهائها).
 *
 * منطق البروكسي نفسه مستقل عن أندرويد تمامًا (java.net بس) عشان يتختبر على JVM.
 */

/** فحص: هل فيه VPN شغال دلوقتي؟ التنفيذ الأندرويدي في AndroidVpnChecker. */
fun interface VpnChecker {
    fun isVpnActive(): Boolean
}

/**
 * مصادقة اختيارية للبروكسي (HTTP Proxy-Authorization Basic و SOCKS5 user/pass).
 * رقم 5 يقدر يربطها بمصادقة الجلسة بتاعته. لو مش موجودة (null) البروكسي بيشتغل
 * من غير مصادقة — وده قرار طبقة الدمج، مش القلب.
 */
fun interface ProxyAuthenticator {
    fun authenticate(username: String, password: String): Boolean
}

/**
 * بوابة جلسة خادم الإعداد المحلي: صفحة الإعداد والبروفايل وملف PAC ما يتقدموش
 * إلا لما [isSetupAllowed] ترجع true. رقم 5 مسؤول إنها ترتبط بجلسة شغالة
 * وبنفس مصادقة الجلسة وتنتهي معاها؛ القلب هنا بس بيستشيرها قبل كل طلب.
 */
fun interface SessionGate {
    fun isSetupAllowed(remoteAddress: InetAddress): Boolean
}

/** بوابة مفتوحة دايمًا — للاختبار بس، مش للإنتاج. */
object AllowAllSessionGate : SessionGate {
    override fun isSetupAllowed(remoteAddress: InetAddress): Boolean = true
}

/** استثناءات تشغيل واضحة عشان طبقة الدمج تعرض سبب الرفض للمستخدم. */
open class ProxyStartException(message: String) : Exception(message)

class VpnNotActiveException :
    ProxyStartException("رفض التشغيل: مفيش VPN شغال على الجهاز دلوقتي.")

class NonLocalBindAddressException(address: InetAddress) :
    ProxyStartException(
        "رفض الربط على ${address.hostAddress}: مسموح بس بعناوين الواجهات المحلية " +
            "(خاصة/رابط محلي/لوب باك)، وممنوع 0.0.0.0 أو أي عنوان عام."
    )

/**
 * إعدادات تشغيل البروكسي.
 *
 * @param bindAddresses عناوين الواجهات المحلية اللي هنسمع عليها بس
 *        (مثلًا عنوان الهوتسبوت 192.168.43.1). لازم عنوان واحد على الأقل،
 *        وكلها لازم تكون محلية — القلب بيرفض 0.0.0.0 والعناوين العامة.
 * @param httpPort بورت بروكسي HTTP (CONNECT + طلبات عادية).
 * @param socksPort بورت بروكسي SOCKS5 (TCP CONNECT + UDP ASSOCIATE).
 * @param setupPort بورت خادم الإعداد المحلي (صفحة + PAC + بروفايل)، أو 0 لتعطيله.
 * @param authenticator مصادقة اختيارية؛ null يعني من غير مصادقة.
 * @param sessionGate بوابة جلسة خادم الإعداد؛ مطلوبة لو setupPort مفعّل.
 * @param connectTimeoutMs مهلة الاتصال بالهدف.
 * @param idleTimeoutMs مهلة خمول اتصالات العملاء قبل القفل.
 * @param maxConnections حد أقصى للاتصالات المتزامنة (حماية من الاستنزاف).
 */
data class ProxyConfig(
    val bindAddresses: List<InetAddress>,
    val httpPort: Int = 8080,
    val socksPort: Int = 1080,
    val setupPort: Int = 8081,
    val authenticator: ProxyAuthenticator? = null,
    val sessionGate: SessionGate? = null,
    val connectTimeoutMs: Int = 15_000,
    val idleTimeoutMs: Int = 120_000,
    val maxConnections: Int = 128,
) {
    init {
        require(bindAddresses.isNotEmpty()) { "لازم عنوان واجهة محلية واحد على الأقل." }
        require(httpPort in 1..65535) { "بورت HTTP غير صالح: $httpPort" }
        require(socksPort in 1..65535) { "بورت SOCKS5 غير صالح: $socksPort" }
        require(setupPort in 0..65535) { "بورت الإعداد غير صالح: $setupPort" }
        require(httpPort != socksPort) { "بورت HTTP وبورت SOCKS5 لازم يختلفوا." }
        require(setupPort == 0 || (setupPort != httpPort && setupPort != socksPort)) {
            "بورت الإعداد لازم يختلف عن بورتات البروكسي."
        }
        require(maxConnections > 0) { "maxConnections لازم يكون أكبر من صفر." }
    }

    val setupEnabled: Boolean get() = setupPort > 0
}

/**
 * هل العنوان ده محلي مسموح الربط عليه؟
 * مسموح: لوب باك، خاص (RFC1918 + IPv6 ULA)، رابط محلي (169.254/16 و fe80::/10).
 * ممنوع: 0.0.0.0 / :: (any-local) وأي عنوان عام.
 */
internal fun isLocalBindAddress(address: InetAddress): Boolean {
    if (address.isAnyLocalAddress) return false
    return address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress
}

/** يتحقق من كل عناوين الربط ويرفض التشغيل لو أي عنوان مش محلي. */
internal fun validateBindAddresses(addresses: List<InetAddress>) {
    for (address in addresses) {
        if (!isLocalBindAddress(address)) throw NonLocalBindAddressException(address)
    }
}
