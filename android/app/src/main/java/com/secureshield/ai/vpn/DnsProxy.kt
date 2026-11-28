package com.secureshield.ai.vpn

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Forwards permitted DNS queries to an upstream resolver over a VPN-protected UDP socket.
 */
class DnsProxy(
    private val socketProtector: (DatagramSocket) -> Boolean = { true },
    private val primaryResolver: String = DEFAULT_PRIMARY_RESOLVER,
    private val fallbackResolver: String = DEFAULT_FALLBACK_RESOLVER,
    private val timeoutMillis: Int = DEFAULT_TIMEOUT_MILLIS
) {
    companion object {
        const val DEFAULT_PRIMARY_RESOLVER = "1.1.1.1"
        const val DEFAULT_FALLBACK_RESOLVER = "8.8.8.8"
        const val DEFAULT_TIMEOUT_MILLIS = 2000
        private const val DNS_PORT = 53
        private const val MAX_DNS_RESPONSE_BYTES = 4096
    }

    fun forwardQuery(dnsPayload: ByteArray): ByteArray? {
        return sendToResolver(dnsPayload, primaryResolver)
            ?: sendToResolver(dnsPayload, fallbackResolver)
    }

    private fun sendToResolver(dnsPayload: ByteArray, resolverHost: String): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            if (!socketProtector(socket)) {
                return null
            }
            socket.soTimeout = timeoutMillis
            val addr = InetAddress.getByName(resolverHost)
            val request = DatagramPacket(dnsPayload, dnsPayload.size, addr, DNS_PORT)
            socket.send(request)

            val respBuffer = ByteArray(MAX_DNS_RESPONSE_BYTES)
            val response = DatagramPacket(respBuffer, respBuffer.size)
            socket.receive(response)
            respBuffer.copyOfRange(0, response.length)
        } catch (_: Exception) {
            null
        } finally {
            runCatching { socket?.close() }
        }
    }
}

