package com.wasla.proxy

import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.util.UUID

/**
 * خادم إعداد محلي صغير على واجهة الهوتسبوت (تعديل المدير، رسالة 1310):
 * - GET /            صفحة إعداد عربية بسيطة بزرار «اتصل» وإرشاد أندرويد قصير.
 * - GET /proxy.pac   ملف PAC (وكمان /wpad.dat لنفس المحتوى) لاكتشاف ويندوز التلقائي.
 * - GET /wasla.mobileconfig  بروفايل آيفون/ماك بإعدادات بروكسي HTTP+HTTPS.
 *
 * حدود صريحة: الخادم ده بيقدّم الصفحة والبروفايل وPAC جاهزين، لكن فتح الصفحة
 * تلقائيًا كـ Captive Portal مش مضمون من تطبيق عادي من غير روت، لأنه محتاج
 * تحكم في DHCP/DNS الهوتسبوت. الفتح التلقائي بيشتغل على قد ما نظام الهوتسبوت
 * والجهاز التاني يسمحوا، والرابط المحلي الواضح هو البديل المضمون.
 *
 * بوابة الجلسة: كل طلب بيعدي على [SessionGate] الأول؛ رقم 5 مسؤول إن البوابة
 * ما تفتحش إلا بجلسة شغالة وبنفس مصادقة الجلسة وتنتهي معاها. لو البوابة مقفولة
 * الرد 403 من غير أي محتوى إعداد.
 */
internal class SetupServerHandler(
    private val config: ProxyConfig,
    private val registry: ConnectionRegistry,
) {
    fun handle(client: Socket) {
        registry.register(client)
        try {
            client.soTimeout = config.idleTimeoutMs
            val input = client.getInputStream()
            val output = client.getOutputStream()
            val headerBlock = input.readHttpHeaderBlock() ?: return
            val requestLine = headerBlock.lineSequence().firstOrNull() ?: return
            val parts = requestLine.split(' ')
            if (parts.size != 3 || !parts[0].equals("GET", ignoreCase = true)) {
                respond(output, 405, "Method Not Allowed", "text/plain; charset=utf-8", "GET only")
                return
            }
            val path = parts[1].substringBefore('?')

            // بوابة جلسة رقم 5: مفيش إعداد من غير جلسة شغالة.
            val gate = config.sessionGate
            if (gate == null || !gate.isSetupAllowed(client.inetAddress)) {
                respond(
                    output, 403, "Forbidden", "text/plain; charset=utf-8",
                    "صفحة الإعداد مش مفعّلة دلوقتي. شغّل جلسة المشاركة من تطبيق وصلة الأول."
                )
                return
            }

            // عنوان البروكسي اللي العميل وصلنا عليه هو العنوان الصح ليه.
            val proxyHost = client.localAddress.hostAddress
            when (path) {
                "/", "/index.html" -> respond(
                    output, 200, "OK", "text/html; charset=utf-8",
                    setupPageHtml(proxyHost)
                )
                "/proxy.pac", "/wpad.dat" -> respond(
                    output, 200, "OK", "application/x-ns-proxy-autoconfig",
                    pacFile(proxyHost)
                )
                "/wasla.mobileconfig" -> respond(
                    output, 200, "OK", "application/x-apple-aspen-config",
                    mobileConfig(proxyHost),
                    extraHeaders = "Content-Disposition: attachment; filename=\"wasla.mobileconfig\"\r\n"
                )
                else -> respond(output, 404, "Not Found", "text/plain; charset=utf-8", "مش موجود")
            }
        } catch (_: IOException) {
            // عميل قفل أو مهلة: ننهي بهدوء.
        } finally {
            registry.unregister(client)
            client.closeQuietly()
        }
    }

    private fun respond(
        output: java.io.OutputStream,
        status: Int,
        reason: String,
        contentType: String,
        body: String,
        extraHeaders: String = "",
    ) {
        val bodyBytes = body.toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 $status $reason\r\n" +
            "Content-Type: $contentType\r\n" +
            "Content-Length: ${bodyBytes.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            extraHeaders +
            "Connection: close\r\n\r\n"
        output.writeAscii(head)
        output.write(bodyBytes)
        output.flush()
    }

    /** ملف PAC: كل الترافيك عبر بروكسي HTTP، والعناوين المحلية مباشرة. */
    internal fun pacFile(proxyHost: String): String = """
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host) ||
                shExpMatch(host, "192.168.*") ||
                shExpMatch(host, "10.*") ||
                shExpMatch(host, "172.16.*") ||
                shExpMatch(host, "localhost")) {
                return "DIRECT";
            }
            return "PROXY $proxyHost:${config.httpPort}; DIRECT";
        }
    """.trimIndent() + "\n"

    /**
     * بروفايل iOS/macOS: إعداد بروكسي يدوي HTTP وHTTPS على نفس العنوان والبورت.
     * ملحوظة: البروفايل من غير توقيع، فالآيفون هيطلب تأكيد تثبيت من المستخدم —
     * ده سلوك نظام آبل الطبيعي ومفيش طريقة لتجاوزه من تطبيق.
     */
    internal fun mobileConfig(proxyHost: String): String {
        val payloadUuid = UUID.randomUUID().toString().uppercase()
        val configUuid = UUID.randomUUID().toString().uppercase()
        return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key>
            <string>com.apple.proxy.http.global</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>com.wasla.proxy.global</string>
            <key>PayloadUUID</key>
            <string>$payloadUuid</string>
            <key>PayloadDisplayName</key>
            <string>وصلة VPN — بروكسي</string>
            <key>ProxyType</key>
            <string>Manual</string>
            <key>ProxyServer</key>
            <string>$proxyHost</string>
            <key>ProxyServerPort</key>
            <integer>${config.httpPort}</integer>
            <key>ProxyPACFallbackAllowed</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>وصلة VPN</string>
    <key>PayloadIdentifier</key>
    <string>com.wasla.proxy.profile</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>$configUuid</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadRemovalDisallowed</key>
    <false/>
</dict>
</plist>
"""
    }

    /** صفحة إعداد عربية بسيطة: زرار اتصال للآيفون/الماك، وإرشاد ويندوز وأندرويد. */
    internal fun setupPageHtml(proxyHost: String): String = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>وصلة VPN — إعداد الاتصال</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;padding:24px;background:#0f172a;color:#f8fafc}
.card{max-width:520px;margin:auto;background:#1e293b;border-radius:16px;padding:24px}
h1{font-size:22px;margin:0 0 8px} p{line-height:1.8;color:#cbd5e1}
.btn{display:block;text-align:center;background:#22c55e;color:#052e16;font-weight:700;
padding:16px;border-radius:12px;text-decoration:none;font-size:18px;margin:16px 0}
code{background:#0f172a;padding:2px 8px;border-radius:6px;direction:ltr;display:inline-block}
ol{line-height:2;color:#cbd5e1}
</style>
</head>
<body>
<div class="card">
<h1>وصلة VPN</h1>
<p>أنت متصل بهوتسبوت وصلة. دوس «اتصل» عشان جهازك يستخدم نت الـVPN.</p>
<a class="btn" href="/wasla.mobileconfig">اتصل — آيفون / ماك</a>
<p>بعد التنزيل: الإعدادات ← تم تنزيل ملف التعريف ← تثبيت.</p>
<h2>ويندوز</h2>
<p>الإعدادات ← الشبكة والإنترنت ← الوكيل ← إعداد تلقائي، وحط الرابط ده:</p>
<p><code>http://$proxyHost:${config.setupPort}/proxy.pac</code></p>
<h2>أندرويد</h2>
<ol>
<li>الإعدادات ← الشبكة ← الواي فاي ← شبكة وصلة ← تعديل.</li>
<li>خيارات متقدمة ← الوكيل ← يدوي.</li>
<li>المضيف: <code>$proxyHost</code> والمنفذ: <code>${config.httpPort}</code></li>
<li>احفظ، والنت هيشتغل على طول.</li>
</ol>
</div>
</body>
</html>
"""
}
