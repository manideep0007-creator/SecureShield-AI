package com.secureshield.ai.vpn

import java.nio.ByteBuffer

data class ParsedDnsPacket(
    val ipVersion: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val transactionId: Int,
    val queryName: String,
    val qType: Int,
    val qClass: Int,
    val dnsPayload: ByteArray,
    val questionEndOffset: Int
)

/**
 * Zero-external-dependency, bounds-checked IPv4/IPv6 + UDP + RFC 1035 DNS packet parser and builder.
 * Rejects malformed, truncated, or pointer-looped DNS packets safely.
 */
object DnsPacketParser {

    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val DNS_HEADER_LEN = 12
    private const val MAX_QNAME_HOPS = 16
    private const val MAX_QNAME_BYTES = 255

    fun parseIpUdpDns(packet: ByteArray, length: Int = packet.size): ParsedDnsPacket? {
        if (length < 28 || length > packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F

        val ipHeaderLen: Int
        val srcIp: ByteArray
        val dstIp: ByteArray
        val protocol: Int

        when (version) {
            4 -> {
                val ihl = (packet[0].toInt() and 0x0F) * 4
                if (ihl < 20 || length < ihl + 8) return null
                val totalLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
                if (totalLen < ihl + 8 || totalLen > length) return null
                protocol = packet[9].toInt() and 0xFF
                if (protocol != PROTO_UDP) return null
                ipHeaderLen = ihl
                srcIp = packet.copyOfRange(12, 16)
                dstIp = packet.copyOfRange(16, 20)
            }
            6 -> {
                if (length < 48) return null
                protocol = packet[6].toInt() and 0xFF
                if (protocol != PROTO_UDP) return null
                val payloadLen = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
                if (payloadLen < 8 || 40 + payloadLen > length) return null
                ipHeaderLen = 40
                srcIp = packet.copyOfRange(8, 24)
                dstIp = packet.copyOfRange(24, 40)
            }
            else -> return null
        }

        val udpStart = ipHeaderLen
        val srcPort = ((packet[udpStart].toInt() and 0xFF) shl 8) or (packet[udpStart + 1].toInt() and 0xFF)
        val dstPort = ((packet[udpStart + 2].toInt() and 0xFF) shl 8) or (packet[udpStart + 3].toInt() and 0xFF)
        val udpLen = ((packet[udpStart + 4].toInt() and 0xFF) shl 8) or (packet[udpStart + 5].toInt() and 0xFF)

        if (dstPort != DNS_PORT || udpLen < 8 + DNS_HEADER_LEN || udpStart + udpLen > length) {
            return null
        }

        val dnsStart = udpStart + 8
        val dnsLen = udpLen - 8
        val dnsPayload = packet.copyOfRange(dnsStart, dnsStart + dnsLen)
        val parsedMsg = parseDnsMessage(dnsPayload) ?: return null

        return ParsedDnsPacket(
            ipVersion = version,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            transactionId = parsedMsg.transactionId,
            queryName = parsedMsg.queryName,
            qType = parsedMsg.qType,
            qClass = parsedMsg.qClass,
            dnsPayload = dnsPayload,
            questionEndOffset = parsedMsg.questionEndOffset
        )
    }

    data class ParsedDnsMessage(
        val transactionId: Int,
        val queryName: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int
    )

    fun parseDnsMessage(dns: ByteArray, length: Int = dns.size): ParsedDnsMessage? {
        if (length < DNS_HEADER_LEN || length > dns.size) return null

        val flags = ((dns[2].toInt() and 0xFF) shl 8) or (dns[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val txId = ((dns[0].toInt() and 0xFF) shl 8) or (dns[1].toInt() and 0xFF)
        val (qName, nextOffset) = readQName(dns, DNS_HEADER_LEN, length) ?: return null
        if (nextOffset + 4 > length) return null

        val qType = ((dns[nextOffset].toInt() and 0xFF) shl 8) or (dns[nextOffset + 1].toInt() and 0xFF)
        val qClass = ((dns[nextOffset + 2].toInt() and 0xFF) shl 8) or (dns[nextOffset + 3].toInt() and 0xFF)

        return ParsedDnsMessage(
            transactionId = txId,
            queryName = qName,
            qType = qType,
            qClass = qClass,
            questionEndOffset = nextOffset + 4
        )
    }

    private fun readQName(dns: ByteArray, startOffset: Int, length: Int): Pair<String, Int>? {
        val sb = StringBuilder(64)
        var offset = startOffset
        var endAfterName = -1
        var hops = 0
        var totalBytes = 0

        while (offset < length) {
            val len = dns[offset].toInt() and 0xFF
            if (len == 0) {
                if (endAfterName == -1) endAfterName = offset + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= length) return null
                if (++hops > MAX_QNAME_HOPS) return null
                if (endAfterName == -1) endAfterName = offset + 2
                val ptr = ((len and 0x3F) shl 8) or (dns[offset + 1].toInt() and 0xFF)
                if (ptr >= length || ptr < DNS_HEADER_LEN) return null
                offset = ptr
                continue
            }
            if ((len and 0xC0) != 0) return null
            offset++
            if (offset + len > length) return null
            totalBytes += len + 1
            if (totalBytes > MAX_QNAME_BYTES) return null

            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                val ch = dns[offset + i].toInt() and 0xFF
                sb.append(ch.toChar())
            }
            offset += len
        }

        if (endAfterName == -1 || sb.isEmpty()) return null
        return sb.toString() to endAfterName
    }

    /**
     * Builds an NXDOMAIN (RCODE=3) or SERVFAIL (RCODE=2) DNS response payload from a parsed query.
     */
    fun buildErrorDnsPayload(query: ParsedDnsPacket, rcode: Int): ByteArray {
        val qEnd = query.questionEndOffset.coerceIn(DNS_HEADER_LEN, query.dnsPayload.size)
        val out = ByteArray(qEnd)
        System.arraycopy(query.dnsPayload, 0, out, 0, qEnd)
        // QR=1, copy RD bit, set RA=1, set RCODE
        val reqFlags = ((query.dnsPayload[2].toInt() and 0xFF) shl 8) or (query.dnsPayload[3].toInt() and 0xFF)
        val rdBit = reqFlags and 0x0100
        val respFlags = 0x8080 or rdBit or (rcode and 0x0F)
        out[2] = ((respFlags ushr 8) and 0xFF).toByte()
        out[3] = (respFlags and 0xFF).toByte()
        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        out[4] = 0; out[5] = 1
        out[6] = 0; out[7] = 0
        out[8] = 0; out[9] = 0
        out[10] = 0; out[11] = 0
        return out
    }

    /**
     * Wraps a DNS response payload into a complete IPv4 or IPv6 + UDP packet addressed back to the requester.
     */
    fun buildIpUdpResponse(request: ParsedDnsPacket, dnsResponsePayload: ByteArray): ByteArray? {
        val udpLen = 8 + dnsResponsePayload.size
        return when (request.ipVersion) {
            4 -> {
                val totalLen = 20 + udpLen
                val packet = ByteArray(totalLen)
                packet[0] = 0x45.toByte()
                packet[1] = 0
                packet[2] = ((totalLen ushr 8) and 0xFF).toByte()
                packet[3] = (totalLen and 0xFF).toByte()
                packet[4] = 0; packet[5] = 0
                packet[6] = 0x40; packet[7] = 0 // Don't fragment
                packet[8] = 64 // TTL
                packet[9] = PROTO_UDP.toByte()
                // Src = original dst, Dst = original src
                System.arraycopy(request.dstIp, 0, packet, 12, 4)
                System.arraycopy(request.srcIp, 0, packet, 16, 4)
                val ipChecksum = computeChecksum(packet, 0, 20)
                packet[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
                packet[11] = (ipChecksum and 0xFF).toByte()

                writeUdpHeaderAndPayload(
                    packet = packet,
                    udpOffset = 20,
                    srcPort = request.dstPort,
                    dstPort = request.srcPort,
                    udpLen = udpLen,
                    payload = dnsResponsePayload
                )
                val udpChecksum = computeUdpChecksumV4(request.dstIp, request.srcIp, packet, 20, udpLen)
                packet[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
                packet[27] = (udpChecksum and 0xFF).toByte()
                packet
            }
            6 -> {
                val totalLen = 40 + udpLen
                val packet = ByteArray(totalLen)
                packet[0] = 0x60.toByte()
                packet[4] = ((udpLen ushr 8) and 0xFF).toByte()
                packet[5] = (udpLen and 0xFF).toByte()
                packet[6] = PROTO_UDP.toByte()
                packet[7] = 64 // Hop limit
                System.arraycopy(request.dstIp, 0, packet, 8, 16)
                System.arraycopy(request.srcIp, 0, packet, 24, 16)

                writeUdpHeaderAndPayload(
                    packet = packet,
                    udpOffset = 40,
                    srcPort = request.dstPort,
                    dstPort = request.srcPort,
                    udpLen = udpLen,
                    payload = dnsResponsePayload
                )
                val udpChecksum = computeUdpChecksumV6(request.dstIp, request.srcIp, packet, 40, udpLen)
                packet[46] = ((udpChecksum ushr 8) and 0xFF).toByte()
                packet[47] = (udpChecksum and 0xFF).toByte()
                packet
            }
            else -> null
        }
    }

    private fun writeUdpHeaderAndPayload(
        packet: ByteArray,
        udpOffset: Int,
        srcPort: Int,
        dstPort: Int,
        udpLen: Int,
        payload: ByteArray
    ) {
        packet[udpOffset] = ((srcPort ushr 8) and 0xFF).toByte()
        packet[udpOffset + 1] = (srcPort and 0xFF).toByte()
        packet[udpOffset + 2] = ((dstPort ushr 8) and 0xFF).toByte()
        packet[udpOffset + 3] = (dstPort and 0xFF).toByte()
        packet[udpOffset + 4] = ((udpLen ushr 8) and 0xFF).toByte()
        packet[udpOffset + 5] = (udpLen and 0xFF).toByte()
        packet[udpOffset + 6] = 0
        packet[udpOffset + 7] = 0
        System.arraycopy(payload, 0, packet, udpOffset + 8, payload.size)
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun computeUdpChecksumV4(srcIp: ByteArray, dstIp: ByteArray, packet: ByteArray, udpOffset: Int, udpLen: Int): Int {
        val pseudo = ByteBuffer.allocate(12 + udpLen)
        pseudo.put(srcIp, 0, 4)
        pseudo.put(dstIp, 0, 4)
        pseudo.put(0.toByte())
        pseudo.put(PROTO_UDP.toByte())
        pseudo.putShort(udpLen.toShort())
        pseudo.put(packet, udpOffset, udpLen)
        val csum = computeChecksum(pseudo.array(), 0, pseudo.capacity())
        return if (csum == 0) 0xFFFF else csum
    }

    private fun computeUdpChecksumV6(srcIp: ByteArray, dstIp: ByteArray, packet: ByteArray, udpOffset: Int, udpLen: Int): Int {
        val pseudo = ByteBuffer.allocate(40 + udpLen)
        pseudo.put(srcIp, 0, 16)
        pseudo.put(dstIp, 0, 16)
        pseudo.putInt(udpLen)
        pseudo.put(0.toByte()); pseudo.put(0.toByte()); pseudo.put(0.toByte())
        pseudo.put(PROTO_UDP.toByte())
        pseudo.put(packet, udpOffset, udpLen)
        val csum = computeChecksum(pseudo.array(), 0, pseudo.capacity())
        return if (csum == 0) 0xFFFF else csum
    }
}

