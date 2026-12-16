package com.wasla.proxy

import org.junit.Test

/**
 * غلاف JUnit فوق harness الـmain بتاع Muse رقم ٣ (ProxyCoreTest.kt)
 * عشان اختبارات القلب تشتغل كبوابة جودة في بناء CI قبل تجميع الـAPK.
 * الـharness نفسه بينده exitProcess(1) لو أي فحص فشل، ففشله بيوقّع البناء.
 */
class ProxyCoreHarnessTest {
    @Test
    fun proxyCoreHarness() {
        main()
    }
}
