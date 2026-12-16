package com.wasla.vpn.ui

/** حالة الواجهة فقط — القلب (رقم ٣) والوسائل (رقم ٤) والأمان (رقم ٥) يغذّوها. */
enum class ShareMethod(val label: String) {
    HOTSPOT("هوتسبوت Wi-Fi"),
    USB("USB للابتوب"),
    BLUETOOTH("بلوتوث (احتياطي)"),
}

/** الحقيقة على الشاشة: «النت شغال عنده» لا تظهر إلا لما ترافيك يعدّي فعلًا من البروكسي. */
enum class SharePhase(val label: String) {
    IDLE("المشاركة واقفة"),
    STARTING("بنجهّز المشاركة…"),
    WAITING_DEVICE("مستني جهاز يوصل"),
    DEVICE_CONNECTED("جهاز وصل — لسه مفيش ترافيك"),
    TRAFFIC_FLOWING("النت شغال عند الجهاز التاني ✅"),
    VPN_LOST("الـVPN وقع — المشاركة وقفت فورًا"),
    ERROR("حصلت مشكلة"),
}

data class ConnectedDeviceUi(
    val id: String,
    val name: String,
    val downloadedBytes: Long,
    val uploadedBytes: Long,
)

data class WaslaUiState(
    val vpnConnected: Boolean = false,
    val phase: SharePhase = SharePhase.IDLE,
    val method: ShareMethod = ShareMethod.HOTSPOT,
    val proxyHost: String? = null,       // IP واجهة الهوتسبوت/USB من رقم ٤
    val httpPort: Int? = null,
    val socksPort: Int? = null,
    val username: String? = null,        // من رقم ٥ — جلسة مؤقتة
    val password: String? = null,
    val setupUrl: String? = null,        // رابط الإعداد المحلي بدل الـQR (قرار إسلام)
    val setupPageReady: Boolean = false,
    val devices: List<ConnectedDeviceUi> = emptyList(),
    val sessionDownloadedBytes: Long = 0,
    val sessionUploadedBytes: Long = 0,
    val dataLimitBytes: Long? = null,
    val errorMessage: String? = null,
) {
    val isSharing: Boolean
        get() = phase in setOf(
            SharePhase.STARTING, SharePhase.WAITING_DEVICE,
            SharePhase.DEVICE_CONNECTED, SharePhase.TRAFFIC_FLOWING,
        )

    /** نص الاتصال القياسي — نفس محتوى رابط الإعداد، وبديل كامل للابتوب من غير مسح. */
    val connectionText: String?
        get() {
            val host = proxyHost ?: return null
            val port = httpPort ?: return null
            return buildString {
                appendLine("وصلة VPN — بيانات الاتصال")
                appendLine("البروكسي (HTTP): $host")
                appendLine("البورت: $port")
                socksPort?.let { appendLine("بورت SOCKS5: $it") }
                username?.let { appendLine("اليوزر: $it") }
                password?.let { appendLine("كلمة السر: $it") }
                setupUrl?.let { appendLine("رابط الإعداد: $it") }
            }.trim()
        }
}

interface WaslaUiActions {
    fun onShareClicked()                 // زرار «شير» الكبير / إيقاف
    fun onMethodSelected(method: ShareMethod)
    fun onCopyConnectionText()
    fun onRegeneratePassword()
    fun onDisconnectDevice(deviceId: String)
}
