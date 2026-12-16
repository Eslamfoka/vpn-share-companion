package com.wasla.vpn.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * اختبارات منطق اختيار عناوين الربط (تصنيف الواجهات + صلاحية العنوان + أولوية
 * الاختيار) — الجزء اللي اتسبب في فشل «صفحة الإعداد لا ترد» الميداني:
 * العنوان المعروض لازم ييجي من اختيار صحيح لواجهة محلية حقيقية.
 * دوال نقية على JVM، من غير أي اعتماد على أندرويد وقت التشغيل.
 */
class TransportSelectionTest {

    @Test
    fun classify_hotspotInterfaces() {
        assertEquals(TransportKind.SYSTEM_HOTSPOT, TransportDiscovery.classify("ap0"))
        assertEquals(TransportKind.SYSTEM_HOTSPOT, TransportDiscovery.classify("swlan0"))
        assertEquals(TransportKind.SYSTEM_HOTSPOT, TransportDiscovery.classify("softap0"))
        assertEquals(TransportKind.SYSTEM_HOTSPOT, TransportDiscovery.classify("wlan1"))
        assertEquals(TransportKind.SYSTEM_HOTSPOT, TransportDiscovery.classify("wlan2"))
    }

    @Test
    fun classify_otherTransports() {
        assertEquals(TransportKind.USB, TransportDiscovery.classify("rndis0"))
        assertEquals(TransportKind.USB, TransportDiscovery.classify("usb0"))
        assertEquals(TransportKind.BLUETOOTH, TransportDiscovery.classify("bt-pan"))
        assertEquals(TransportKind.ETHERNET, TransportDiscovery.classify("eth0"))
    }

    @Test
    fun classify_excludedInterfaces() {
        // واجهات الـVPN والحلقة المحلية مش مداخل للجهاز التاني أبدًا،
        // وwlan0 مستبعدة من التصنيف الصارم (بتتاخد كملاذ أخير في discover بس).
        assertNull(TransportDiscovery.classify("tun0"))
        assertNull(TransportDiscovery.classify("ppp0"))
        assertNull(TransportDiscovery.classify("lo"))
        assertNull(TransportDiscovery.classify("wlan0"))
        assertNull(TransportDiscovery.classify("rmnet0"))
    }

    @Test
    fun isPrivateIpv4_acceptsHotspotRanges() {
        assertTrue(TransportDiscovery.isPrivateIpv4("10.72.98.13")) // عنوان الحالة الميدانية
        assertTrue(TransportDiscovery.isPrivateIpv4("192.168.43.1"))
        assertTrue(TransportDiscovery.isPrivateIpv4("172.16.0.1"))
        assertTrue(TransportDiscovery.isPrivateIpv4("172.31.255.254"))
    }

    @Test
    fun isPrivateIpv4_rejectsPublicAndMalformed() {
        assertFalse(TransportDiscovery.isPrivateIpv4("8.8.8.8"))
        assertFalse(TransportDiscovery.isPrivateIpv4("172.32.0.1"))
        assertFalse(TransportDiscovery.isPrivateIpv4("169.254.1.1")) // link-local مستبعد عمدًا
        assertFalse(TransportDiscovery.isPrivateIpv4("0.0.0.0"))
        assertFalse(TransportDiscovery.isPrivateIpv4("10.72.98"))
        assertFalse(TransportDiscovery.isPrivateIpv4("10.72.98.300"))
        assertFalse(TransportDiscovery.isPrivateIpv4("not-an-ip"))
    }

    @Test
    fun selectEndpoint_prefersRequestedKind() {
        val usb = TransportEndpoint(TransportKind.USB, "rndis0", "192.168.42.129")
        val hotspot = TransportEndpoint(TransportKind.SYSTEM_HOTSPOT, "ap0", "10.72.98.13")
        val picked = TransportDiscovery.selectEndpoint(
            listOf(usb, hotspot),
            listOf(TransportKind.SYSTEM_HOTSPOT, TransportKind.LOCAL_HOTSPOT),
        )
        assertEquals(hotspot, picked)
    }

    @Test
    fun selectEndpoint_fallsBackToFirstAvailable() {
        val usb = TransportEndpoint(TransportKind.USB, "rndis0", "192.168.42.129")
        val picked = TransportDiscovery.selectEndpoint(
            listOf(usb),
            listOf(TransportKind.SYSTEM_HOTSPOT, TransportKind.LOCAL_HOTSPOT),
        )
        assertEquals(usb, picked)
    }

    @Test
    fun selectEndpoint_emptyListIsNull() {
        assertNull(
            TransportDiscovery.selectEndpoint(
                emptyList(),
                listOf(TransportKind.SYSTEM_HOTSPOT),
            ),
        )
    }
}
