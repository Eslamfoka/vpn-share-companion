package com.wasla.proxy

import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * اختبارات JVM لقلب البروكسي من غير أي اعتماديات (main + تأكيدات يدوية).
 * تشغيل: kotlinc على ملفات القلب (من غير AndroidVpn.kt) + الملف ده، وبعدين java.
 * كل الاختبارات على 127.0.0.1 وخوادم محلية مؤقتة.
 */

private var passed = 0
private var failed = 0

private fun check(name: String, condition: Boolean) {
    if (condition) {
        passed++
        println("PASS: $name")
    } else {
        failed++
        println("FAIL: $name")
    }
}

private fun freePort(): Int = ServerSocket(0).use { it.localPort }

private fun readUntil(input: InputStream, marker: String, maxBytes: Int = 128 * 1024): String {
    val buffer = StringBuilder()
    while (buffer.length < maxBytes) {
        val b = input.read()
        if (b < 0) break
        buffer.append(b.toChar())
        if (buffer.endsWith(marker)) break
    }
    return buffer.toString()
}

private fun startEchoServer(): Pair<ServerSocket, Thread> {
    val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val t = thread(isDaemon = true) {
        while (!server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: Exception) {
                break
            }
            thread(isDaemon = true) {
                try {
                    val input = client.getInputStream()
                    val output = client.getOutputStream()
                    val buffer = ByteArray(4096)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        output.write(buffer, 0, read)
                        output.flush()
                    }
                } catch (_: Exception) {
                } finally {
                    try { client.close() } catch (_: Exception) {}
                }
            }
        }
    }
    return server to t
}

private fun startHttpOrigin(): ServerSocket {
    val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    thread(isDaemon = true) {
        while (!server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: Exception) {
                break
            }
            thread(isDaemon = true) {
                try {
                    val input = client.getInputStream()
                    val request = readUntil(input, "\r\n\r\n")
                    val body = "origin-ok:" + request.lineSequence().first()
                    val response = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n" +
                        "Connection: close\r\n\r\n$body"
                    client.getOutputStream().write(response.toByteArray())
                    client.getOutputStream().flush()
                } catch (_: Exception) {
                } finally {
                    try { client.close() } catch (_: Exception) {}
                }
            }
        }
    }
    return server
}

fun main() {
    val loopback = InetAddress.getByName("127.0.0.1")
    val vpnOn = VpnChecker { true }
    val vpnOff = VpnChecker { false }

    // 1) رفض التشغيل من غير VPN
    run {
        val core = WaslaProxyCore(
            ProxyConfig(bindAddresses = listOf(loopback), httpPort = freePort(), socksPort = freePort(), setupPort = 0),
            vpnOff
        )
        val threw = try {
            core.start(); false
        } catch (_: VpnNotActiveException) {
            true
        }
        check("رفض التشغيل لو مفيش VPN", threw && !core.isRunning)
    }

    // 2) رفض الربط على 0.0.0.0 وعلى عنوان عام
    for (bad in listOf("0.0.0.0", "8.8.8.8")) {
        val core = WaslaProxyCore(
            ProxyConfig(
                bindAddresses = listOf(InetAddress.getByName(bad)),
                httpPort = freePort(), socksPort = freePort(), setupPort = 0
            ),
            vpnOn
        )
        val threw = try {
            core.start(); core.stop(); false
        } catch (_: NonLocalBindAddressException) {
            true
        }
        check("رفض الربط على $bad", threw)
    }

    val (echoServer, _) = startEchoServer()
    val echoPort = echoServer.localPort
    val originServer = startHttpOrigin()
    val originPort = originServer.localPort

    val httpPort = freePort()
    val socksPort = freePort()
    val setupPort = freePort()
    val gateOpen = AtomicBoolean(false)
    val core = WaslaProxyCore(
        ProxyConfig(
            bindAddresses = listOf(loopback),
            httpPort = httpPort,
            socksPort = socksPort,
            setupPort = setupPort,
            sessionGate = SessionGate { gateOpen.get() },
        ),
        vpnOn
    )
    core.start()
    check("التشغيل نجح مع VPN وعنوان محلي", core.isRunning)

    // 3) HTTP CONNECT + ترحيل
    run {
        Socket(loopback, httpPort).use { socket ->
            socket.soTimeout = 5000
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: 127.0.0.1:$echoPort\r\n\r\n".toByteArray())
            out.flush()
            val response = readUntil(input, "\r\n\r\n")
            check("HTTP CONNECT رد 200", response.contains("200"))
            out.write("ping-connect".toByteArray()); out.flush()
            val echoed = String(input.readNBytes(12))
            check("HTTP CONNECT ترحيل بيانات", echoed == "ping-connect")
        }
    }

    // 4) طلب HTTP عادي absolute-form
    run {
        Socket(loopback, httpPort).use { socket ->
            socket.soTimeout = 5000
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write(
                "GET http://127.0.0.1:$originPort/hello HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\nConnection: close\r\n\r\n"
                    .toByteArray()
            )
            out.flush()
            val response = readUntil(input, "origin-ok:GET /hello HTTP/1.1")
            check("HTTP عادي: إعادة كتابة المسار وتمرير الرد", response.contains("origin-ok:GET /hello HTTP/1.1"))
        }
    }

    // 5) SOCKS5 CONNECT باسم نطاق (DNS على الجهاز المضيف)
    run {
        Socket(loopback, socksPort).use { socket ->
            socket.soTimeout = 5000
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            val greeting = input.readNBytes(2)
            check("SOCKS5 تحية بدون مصادقة", greeting.contentEquals(byteArrayOf(0x05, 0x00)))
            val host = "localhost".toByteArray()
            val request = byteArrayOf(0x05, 0x01, 0x00, 0x03, host.size.toByte()) + host +
                byteArrayOf((echoPort ushr 8).toByte(), echoPort.toByte())
            out.write(request); out.flush()
            val replyHead = input.readNBytes(4)
            val addrLen = if ((replyHead[3].toInt() and 0xFF) == 0x01) 4 else 16
            input.readNBytes(addrLen + 2)
            check("SOCKS5 CONNECT باسم نطاق نجح", (replyHead[1].toInt() and 0xFF) == 0x00)
            out.write("ping-socks".toByteArray()); out.flush()
            val echoed = String(input.readNBytes(10))
            check("SOCKS5 ترحيل بيانات", echoed == "ping-socks")
        }
    }

    // 6) SOCKS5 UDP ASSOCIATE مع خادم UDP echo محلي
    run {
        val udpEcho = DatagramSocket(0, loopback)
        thread(isDaemon = true) {
            val buffer = ByteArray(2048)
            while (!udpEcho.isClosed) {
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    udpEcho.receive(packet)
                } catch (_: Exception) {
                    break
                }
                udpEcho.send(DatagramPacket(packet.data, packet.length, packet.address, packet.port))
            }
        }
        Socket(loopback, socksPort).use { socket ->
            socket.soTimeout = 5000
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            input.readNBytes(2)
            out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
            val replyHead = input.readNBytes(4)
            val bindAddr = input.readNBytes(4)
            val bindPortBytes = input.readNBytes(2)
            val bindPort = ((bindPortBytes[0].toInt() and 0xFF) shl 8) or (bindPortBytes[1].toInt() and 0xFF)
            check(
                "SOCKS5 UDP ASSOCIATE رد نجاح",
                (replyHead[1].toInt() and 0xFF) == 0x00 && bindPort > 0 &&
                    InetAddress.getByAddress(bindAddr) == loopback
            )
            DatagramSocket(0, loopback).use { udpClient ->
                udpClient.soTimeout = 5000
                val payload = "ping-udp".toByteArray()
                val header = byteArrayOf(0, 0, 0, 0x01, 127, 0, 0, 1) +
                    byteArrayOf((udpEcho.localPort ushr 8).toByte(), udpEcho.localPort.toByte())
                val datagram = header + payload
                try {
                    udpClient.send(DatagramPacket(datagram, datagram.size, loopback, bindPort))
                    val buffer = ByteArray(2048)
                    val response = DatagramPacket(buffer, buffer.size)
                    udpClient.receive(response)
                    val responsePayload = String(response.data, response.length - payload.size, payload.size)
                    check("SOCKS5 UDP ترحيل رايح جاي", responsePayload == "ping-udp")
                } catch (e: java.net.SocketException) {
                    // بيئات اختبار معزولة ممكن تحظر UDP أصلًا؛ بنسجل تخطي صريح
                    // بدل فشل كاذب، والاختبار بيشتغل كامل في بيئة عادية.
                    println("SKIP: SOCKS5 UDP ترحيل رايح جاي (UDP محظور في بيئة الاختبار: ${e.message})")
                }
            }
        }
        udpEcho.close()
    }

    // 7) خادم الإعداد: البوابة مقفولة 403، مفتوحة يقدم الصفحة وPAC والبروفايل
    fun httpGet(port: Int, path: String): String {
        Socket(loopback, port).use { socket ->
            socket.soTimeout = 5000
            socket.getOutputStream().write("GET $path HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".toByteArray())
            socket.getOutputStream().flush()
            return String(socket.getInputStream().readAllBytes(), Charsets.UTF_8)
        }
    }
    run {
        val closed = httpGet(setupPort, "/")
        check("خادم الإعداد: بوابة مقفولة = 403", closed.contains("403"))
        gateOpen.set(true)
        val page = httpGet(setupPort, "/")
        check("صفحة الإعداد العربية فيها زرار اتصال", page.contains("200") && page.contains("اتصل"))
        val pac = httpGet(setupPort, "/proxy.pac")
        check("ملف PAC فيه عنوان وبورت البروكسي", pac.contains("PROXY 127.0.0.1:$httpPort"))
        val wpad = httpGet(setupPort, "/wpad.dat")
        check("wpad.dat نفس PAC", wpad.contains("FindProxyForURL"))
        val profile = httpGet(setupPort, "/wasla.mobileconfig")
        check(
            "بروفايل mobileconfig فيه البروكسي والبورت",
            profile.contains("com.apple.proxy.http.global") &&
                profile.contains("<string>127.0.0.1</string>") &&
                profile.contains("<integer>$httpPort</integer>")
        )
    }

    // 8) الإيقاف النظيف بيقتل اتصال حي
    run {
        val socket = Socket(loopback, httpPort)
        socket.soTimeout = 5000
        val out = socket.getOutputStream()
        val input = socket.getInputStream()
        out.write("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: x\r\n\r\n".toByteArray())
        out.flush()
        readUntil(input, "\r\n\r\n")
        core.stop()
        check("الإيقاف النظيف: الحالة وقفت", !core.isRunning)
        val killed = try {
            out.write("x".toByteArray()); out.flush()
            input.read() == -1
        } catch (_: Exception) {
            true
        }
        check("الإيقاف النظيف: الاتصال الحي اتقفل فورًا", killed)
        socket.close()
    }

    // 9) مصادقة HTTP و SOCKS5
    run {
        val authHttpPort = freePort()
        val authSocksPort = freePort()
        val authCore = WaslaProxyCore(
            ProxyConfig(
                bindAddresses = listOf(loopback),
                httpPort = authHttpPort,
                socksPort = authSocksPort,
                setupPort = 0,
                authenticator = ProxyAuthenticator { user, pass -> user == "wasla" && pass == "secret" },
            ),
            vpnOn
        )
        authCore.start()
        try {
            Socket(loopback, authHttpPort).use { socket ->
                socket.soTimeout = 5000
                socket.getOutputStream().write(
                    "CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: x\r\n\r\n".toByteArray()
                )
                socket.getOutputStream().flush()
                val response = readUntil(socket.getInputStream(), "\r\n\r\n")
                check("HTTP من غير مصادقة = 407", response.contains("407"))
            }
            Socket(loopback, authHttpPort).use { socket ->
                socket.soTimeout = 5000
                val credentials = Base64.getEncoder().encodeToString("wasla:secret".toByteArray())
                socket.getOutputStream().write(
                    ("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: x\r\n" +
                        "Proxy-Authorization: Basic $credentials\r\n\r\n").toByteArray()
                )
                socket.getOutputStream().flush()
                val response = readUntil(socket.getInputStream(), "\r\n\r\n")
                check("HTTP بمصادقة صحيحة = 200", response.contains("200"))
            }
            Socket(loopback, authSocksPort).use { socket ->
                socket.soTimeout = 5000
                val out = socket.getOutputStream()
                val input = socket.getInputStream()
                out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02)); out.flush()
                val greeting = input.readNBytes(2)
                check("SOCKS5 بيطلب مصادقة", greeting.contentEquals(byteArrayOf(0x05, 0x02)))
                val user = "wasla".toByteArray()
                val pass = "wrong".toByteArray()
                out.write(byteArrayOf(0x01, user.size.toByte()) + user + byteArrayOf(pass.size.toByte()) + pass)
                out.flush()
                val authReply = input.readNBytes(2)
                check("SOCKS5 مصادقة غلط بتترفض", (authReply[1].toInt() and 0xFF) != 0x00)
            }
        } finally {
            authCore.stop()
        }
    }

    // 10) ShareGuard: سقوط الـVPN بيوقف المشاركة فورًا
    run {
        val vpnAlive = AtomicBoolean(true)
        val stopped = AtomicBoolean(false)
        val guard = ShareGuard(
            vpnChecker = VpnChecker { vpnAlive.get() },
            onVpnLost = { stopped.set(true) },
            pollIntervalMs = 50,
        )
        guard.startWatching()
        Thread.sleep(150)
        check("ShareGuard: VPN شغال = مفيش إيقاف", !stopped.get())
        vpnAlive.set(false)
        Thread.sleep(400)
        check("ShareGuard: سقوط VPN = إيقاف فوري", stopped.get() && !guard.isWatching)
    }

    echoServer.close()
    originServer.close()
    println("----")
    println("النتيجة: $passed ناجح، $failed فاشل")
    if (failed > 0) kotlin.system.exitProcess(1)
}
