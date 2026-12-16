package com.wasla.proxy

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * طبقة أندرويد الرفيعة فوق القلب المستقل:
 * - [AndroidVpnChecker]: فحص وجود VPN شغال عبر NetworkCapabilities.TRANSPORT_VPN.
 * - [AndroidVpnWatcher]: إشارة فورية عند سقوط الـVPN تتوصل بـ ShareGuard.
 * - [localInterfaceAddresses]: عناوين الواجهات المحلية (هوتسبوت/USB/واي فاي)
 *   اللي طبقة الدمج تمررها للقلب كعناوين ربط.
 *
 * الملف ده بيحتاج android.jar فمش بيتحمّل في اختبارات JVM؛ باقي الوحدة مستقلة.
 * ملحوظة صلاحيات: فحص الشبكات بيحتاج ACCESS_NETWORK_STATE في المانيفست.
 */

/** هل فيه شبكة VPN نشطة دلوقتي؟ */
class AndroidVpnChecker(context: Context) : VpnChecker {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE)
            as ConnectivityManager

    override fun isVpnActive(): Boolean {
        // كل الشبكات الحالية: لو أي واحدة عليها TRANSPORT_VPN يبقى فيه VPN شغال،
        // حتى لو مش هي الشبكة الافتراضية.
        @Suppress("DEPRECATION")
        val networks = connectivityManager.allNetworks
        for (network in networks) {
            val capabilities = connectivityManager.getNetworkCapabilities(network) ?: continue
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true
        }
        return false
    }
}

/**
 * مراقبة فورية لسقوط الـVPN: أول ما آخر شبكة VPN تختفي بينده [onVpnLost]
 * (اللي المفروض يوصل لـ ShareGuard.onVpnLostSignal أو إيقاف المشاركة مباشرة).
 */
class AndroidVpnWatcher(
    context: Context,
    private val onVpnLost: () -> Unit,
) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE)
            as ConnectivityManager
    private val vpnNetworks = mutableSetOf<Network>()
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start() {
        if (callback != null) return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .build()
        val networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(vpnNetworks) { vpnNetworks += network }
            }

            override fun onLost(network: Network) {
                val empty = synchronized(vpnNetworks) {
                    vpnNetworks -= network
                    vpnNetworks.isEmpty()
                }
                if (empty) onVpnLost()
            }
        }
        callback = networkCallback
        connectivityManager.registerNetworkCallback(request, networkCallback)
    }

    fun stop() {
        callback?.let { connectivityManager.unregisterNetworkCallback(it) }
        callback = null
        synchronized(vpnNetworks) { vpnNetworks.clear() }
    }
}

/**
 * عناوين IPv4 المحلية على واجهات الجهاز (هوتسبوت، USB tethering، واي فاي).
 * طبقة الدمج تختار منها عنوان واجهة المشاركة وتمرره للقلب؛ القلب نفسه
 * بيرفض أي عنوان مش محلي كشبكة أمان أخيرة.
 */
fun localInterfaceAddresses(): List<InetAddress> {
    val result = mutableListOf<InetAddress>()
    val interfaces = NetworkInterface.getNetworkInterfaces() ?: return result
    for (networkInterface in interfaces) {
        if (!networkInterface.isUp || networkInterface.isLoopback) continue
        for (address in networkInterface.inetAddresses) {
            if (address is Inet4Address && isLocalBindAddress(address)) {
                result += address
            }
        }
    }
    return result
}
