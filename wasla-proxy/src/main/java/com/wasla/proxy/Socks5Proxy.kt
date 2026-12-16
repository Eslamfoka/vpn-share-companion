package com.wasla.proxy

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ExecutorService

/**
 * بروكسي SOCKS5 (RFC 1928 + مصادقة RFC 1929):
 * - TCP CONNECT لعناوين IPv4/IPv6/أسماء نطاقات. أسماء النطاقات بتتحل هنا على
 *   جهاز إسلام (InetAddress.getByName بمحلّل نظام الجهاز المضيف عبر الـVPN)،
 *   فالعميل مش بيحل DNS بنفسه — وده بيمنع تسريب DNS من الجهاز التاني.
 * - UDP ASSOCIATE: ترحيل داتاجرامات UDP للعناوين المطلوبة. حدود صريحة:
 *   التجزئة (FRAG) غير مدعومة (الداتاجرام المجزأة بتتسقط)، والترحيل بيعتمد على
 *   إن نظام أندرويد يوجّه UDP الصادر من التطبيق داخل نفق الـVPN — وده سلوك
 *   نظام/VPN لازم يتأكد على جهاز حقيقي، مش مضمون من الكود لوحده.
 * - BIND غير مدعوم (رد 0x07).
 */
internal class Socks5ProxyHandler(
    private val config: ProxyConfig,
    private val registry: ConnectionRegistry,
    private val relayExecutor: ExecutorService,
) {
    fun handle(client: Socket) {
        registry.register(client)
        try {
            client.soTimeout = config.idleTimeoutMs
            client.tcpNoDelay = true
            val input = client.getInputStream()
            val output = client.getOutputStream()

            // تحية: VER NMETHODS METHODS...
            val version = input.readByteOrEof()
            if (version != 0x05) return
            val methodCount = input.readByteOrEof()
            val methods = input.readFully(methodCount).map { it.toInt() and 0xFF }
            val authenticator = config.authenticator
            if (authenticator != null) {
                if (0x02 !in methods) {
                    output.write(byteArrayOf(0x05, 0xFF.toByte())); output.flush(); return
                }
                output.write(byteArrayOf(0x05, 0x02)); output.flush()
                if (!authenticate(client, authenticator)) return
            } else {
                if (0x00 !in methods) {
                    output.write(byteArrayOf(0x05, 0xFF.toByte())); output.flush(); return
                }
                output.write(byteArrayOf(0x05, 0x00)); output.flush()
            }

            // طلب: VER CMD RSV ATYP DST.ADDR DST.PORT
            val header = input.readFully(4)
            if ((header[0].toInt() and 0xFF) != 0x05) return
            val command = header[1].toInt() and 0xFF
            val addressType = header[3].toInt() and 0xFF
            val destination = readAddress(input, addressType) ?: run {
                sendReply(output, 0x08) // نوع عنوان غير مدعوم
                return
            }
            when (command) {
                0x01 -> handleConnect(client, destination)
                0x03 -> handleUdpAssociate(client)
                else -> sendReply(output, 0x07) // أمر غير مدعوم (BIND وغيره)
            }
        } catch (_: IOException) {
            // عميل قفل أو مهلة أو إيقاف نظيف.
        } finally {
            registry.unregister(client)
            client.closeQuietly()
        }
    }

    /** مصادقة يوزر/كلمة سر (RFC 1929). */
    private fun authenticate(client: Socket, authenticator: ProxyAuthenticator): Boolean {
        val input = client.getInputStream()
        val output = client.getOutputStream()
        val version = input.readByteOrEof()
        if (version != 0x01) return false
        val userLength = input.readByteOrEof()
        val username = String(input.readFully(userLength), Charsets.UTF_8)
        val passwordLength = input.readByteOrEof()
        val password = String(input.readFully(passwordLength), Charsets.UTF_8)
        val ok = authenticator.authenticate(username, password)
        output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
        output.flush()
        return ok
    }

    private class Destination(val host: String?, val address: InetAddress?, val port: Int)

    /** يقرأ DST.ADDR + DST.PORT حسب ATYP. الاسم بيتحل بعدين على الجهاز المضيف. */
    private fun readAddress(input: java.io.InputStream, addressType: Int): Destination? {
        return when (addressType) {
            0x01 -> {
                val bytes = input.readFully(4)
                val port = readPort(input)
                Destination(null, InetAddress.getByAddress(bytes), port)
            }
            0x03 -> {
                val length = input.readByteOrEof()
                val host = String(input.readFully(length), Charsets.UTF_8)
                val port = readPort(input)
                Destination(host, null, port)
            }
            0x04 -> {
                val bytes = input.readFully(16)
                val port = readPort(input)
                Destination(null, InetAddress.getByAddress(bytes), port)
            }
            else -> null
        }
    }

    private fun readPort(input: java.io.InputStream): Int {
        val bytes = input.readFully(2)
        return ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
    }

    private fun handleConnect(client: Socket, destination: Destination) {
        val output = client.getOutputStream()
        val target = Socket()
        try {
            target.tcpNoDelay = true
            // حل الاسم هنا على جهاز إسلام لو العميل بعت اسم نطاق.
            val address = destination.address ?: InetAddress.getByName(destination.host)
            target.connect(InetSocketAddress(address, destination.port), config.connectTimeoutMs)
        } catch (_: IOException) {
            target.closeQuietly()
            sendReply(output, 0x05) // الاتصال اترفض/فشل
            return
        }
        registry.register(target)
        try {
            sendReply(output, 0x00, target.localAddress, target.localPort)
            client.soTimeout = 0
            target.soTimeout = 0
            relayBidirectional(client, target, relayExecutor)
        } finally {
            registry.unregister(target)
            target.closeQuietly()
        }
    }

    /**
     * UDP ASSOCIATE: بنفتح سوكيت UDP على نفس عنوان الواجهة المحلية اللي العميل
     * وصل منها، ونرحّل الداتاجرامات. الربط بينتهي لما اتصال TCP التحكم يقفل
     * (حسب RFC 1928) أو الإيقاف النظيف يقفل السوكيتات.
     *
     * حدود: FRAG != 0 بيتسقط؛ مصدر الداتاجرام لازم يكون نفس IP العميل
     * (أول داتاجرام بيحدد بورت العميل)؛ الردود بتتغلّف بهيدر SOCKS5 UDP.
     */
    private fun handleUdpAssociate(client: Socket) {
        val output = client.getOutputStream()
        val localAddress = client.localAddress
        val udpSocket = DatagramSocket(InetSocketAddress(localAddress, 0))
        registry.register(udpSocket)
        try {
            sendReply(output, 0x00, localAddress, udpSocket.localPort)
            val clientIp = client.inetAddress
            var clientUdpPort = -1
            // خيط يراقب قفل اتصال التحكم ويقفل سوكيت UDP معاه.
            relayExecutor.execute {
                try {
                    val buffer = ByteArray(64)
                    while (client.getInputStream().read(buffer) >= 0) {
                        // أي بيانات على اتصال التحكم بتتجاهل؛ المهم القفل.
                    }
                } catch (_: IOException) {
                } finally {
                    udpSocket.closeQuietly()
                }
            }
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    udpSocket.receive(packet)
                } catch (_: IOException) {
                    break // اتقفل (تحكم قفل أو إيقاف نظيف)
                }
                val data = packet.data.copyOf(packet.length)
                if (packet.address == clientIp && (clientUdpPort == -1 || packet.port == clientUdpPort)) {
                    // من العميل: فك هيدر SOCKS5 UDP وابعت للهدف.
                    clientUdpPort = packet.port
                    val parsed = parseUdpHeader(data) ?: continue
                    val (destination, payloadOffset) = parsed
                    try {
                        val targetAddress = destination.address
                            ?: InetAddress.getByName(destination.host)
                        val outPacket = DatagramPacket(
                            data, payloadOffset, data.size - payloadOffset,
                            targetAddress, destination.port
                        )
                        udpSocket.send(outPacket)
                    } catch (_: IOException) {
                        // هدف مش بيتحل/مش بيوصل: اسقط الداتاجرام وكمل.
                    }
                } else if (clientUdpPort != -1) {
                    // رد من هدف: غلّفه بهيدر SOCKS5 UDP وابعه للعميل.
                    val header = buildUdpHeader(packet.address, packet.port)
                    val outData = header + data
                    try {
                        udpSocket.send(DatagramPacket(outData, outData.size, clientIp, clientUdpPort))
                    } catch (_: IOException) {
                    }
                }
            }
        } finally {
            registry.unregister(udpSocket)
            udpSocket.closeQuietly()
        }
    }

    /** يفك هيدر SOCKS5 UDP: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA. */
    private fun parseUdpHeader(data: ByteArray): Pair<Destination, Int>? {
        if (data.size < 4) return null
        val frag = data[2].toInt() and 0xFF
        if (frag != 0) return null // التجزئة غير مدعومة
        val addressType = data[3].toInt() and 0xFF
        var offset = 4
        val destination = when (addressType) {
            0x01 -> {
                if (data.size < offset + 4 + 2) return null
                val address = InetAddress.getByAddress(data.copyOfRange(offset, offset + 4))
                offset += 4
                val port = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
                offset += 2
                Destination(null, address, port)
            }
            0x03 -> {
                if (data.size < offset + 1) return null
                val length = data[offset].toInt() and 0xFF
                offset += 1
                if (data.size < offset + length + 2) return null
                val host = String(data, offset, length, Charsets.UTF_8)
                offset += length
                val port = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
                offset += 2
                Destination(host, null, port)
            }
            0x04 -> {
                if (data.size < offset + 16 + 2) return null
                val address = InetAddress.getByAddress(data.copyOfRange(offset, offset + 16))
                offset += 16
                val port = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
                offset += 2
                Destination(null, address, port)
            }
            else -> return null
        }
        return destination to offset
    }

    private fun buildUdpHeader(address: InetAddress, port: Int): ByteArray {
        val addressBytes = address.address
        val type = if (addressBytes.size == 4) 0x01 else 0x04
        val header = ByteArray(4 + addressBytes.size + 2)
        header[0] = 0; header[1] = 0; header[2] = 0
        header[3] = type.toByte()
        addressBytes.copyInto(header, 4)
        header[4 + addressBytes.size] = (port ushr 8).toByte()
        header[5 + addressBytes.size] = port.toByte()
        return header
    }

    /** رد SOCKS5: VER REP RSV ATYP BND.ADDR BND.PORT */
    private fun sendReply(
        output: java.io.OutputStream,
        replyCode: Int,
        bindAddress: InetAddress? = null,
        bindPort: Int = 0,
    ) {
        val addressBytes = bindAddress?.address ?: byteArrayOf(0, 0, 0, 0)
        val type = if (addressBytes.size == 4) 0x01 else 0x04
        val reply = ByteArray(4 + addressBytes.size + 2)
        reply[0] = 0x05
        reply[1] = replyCode.toByte()
        reply[2] = 0
        reply[3] = type.toByte()
        addressBytes.copyInto(reply, 4)
        reply[4 + addressBytes.size] = (bindPort ushr 8).toByte()
        reply[5 + addressBytes.size] = bindPort.toByte()
        try {
            output.write(reply)
            output.flush()
        } catch (_: IOException) {
        }
    }
}
