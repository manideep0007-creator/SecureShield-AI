package com.secureshield.ai.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress

class DnsPacketParserTest {

    private fun buildDnsQueryPayload(domain: String, txId: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // Standard query, RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QTYPE=A
        out.write(0x00); out.write(0x01) // QCLASS=IN
        return out.toByteArray()
    }

    private fun wrapIpv4Udp(dnsPayload: ByteArray, dstPort: Int = 53): ByteArray {
        val totalLen = 20 + 8 + dnsPayload.size
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[9] = 17.toByte() // UDP
        System.arraycopy(InetAddress.getByName("10.88.0.1").address, 0, pkt, 12, 4)
        System.arraycopy(InetAddress.getByName("10.88.0.2").address, 0, pkt, 16, 4)
        pkt[20] = 0xD4.toByte(); pkt[21] = 0x31.toByte() // srcPort 54321
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        val udpLen = 8 + dnsPayload.size
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsPayload, 0, pkt, 28, dnsPayload.size)
        return pkt
    }

    private fun wrapIpv6Udp(dnsPayload: ByteArray, dstPort: Int = 53): ByteArray {
        val udpLen = 8 + dnsPayload.size
        val pkt = ByteArray(40 + udpLen)
        pkt[0] = 0x60.toByte()
        pkt[4] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[5] = (udpLen and 0xFF).toByte()
        pkt[6] = 17.toByte() // UDP
        System.arraycopy(InetAddress.getByName("fd00::1").address, 0, pkt, 8, 16)
        System.arraycopy(InetAddress.getByName("fd00::2").address, 0, pkt, 24, 16)
        pkt[40] = 0xD4.toByte(); pkt[41] = 0x31.toByte()
        pkt[42] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[43] = (dstPort and 0xFF).toByte()
        pkt[44] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[45] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsPayload, 0, pkt, 48, dnsPayload.size)
        return pkt
    }

    @Test
    fun parseIpv4UdpDns_extractsHostnameAndBuildsNxdomainResponse() {
        val dns = buildDnsQueryPayload("phishing.example.org", txId = 0xABCD)
        val pkt = wrapIpv4Udp(dns)
        val parsed = DnsPacketParser.parseIpUdpDns(pkt)
        assertNotNull(parsed)
        assertEquals(4, parsed!!.ipVersion)
        assertEquals("phishing.example.org", parsed.queryName)
        assertEquals(0xABCD, parsed.transactionId)

        val nxPayload = DnsPacketParser.buildErrorDnsPayload(parsed, 3)
        assertEquals(0x81, nxPayload[2].toInt() and 0xFF)
        assertEquals(0x83, nxPayload[3].toInt() and 0xFF) // RA=1, RCODE=3 (NXDOMAIN)

        val respPkt = DnsPacketParser.buildIpUdpResponse(parsed, nxPayload)
        assertNotNull(respPkt)
        // Src/Dst IPs swapped
        assertArrayEquals(parsed.dstIp, respPkt!!.copyOfRange(12, 16))
        assertArrayEquals(parsed.srcIp, respPkt.copyOfRange(16, 20))
    }

    @Test
    fun parseIpv6UdpDns_extractsHostnameAndBuildsResponse() {
        val dns = buildDnsQueryPayload("ipv6.example.com", txId = 0x4242)
        val pkt = wrapIpv6Udp(dns)
        val parsed = DnsPacketParser.parseIpUdpDns(pkt)
        assertNotNull(parsed)
        assertEquals(6, parsed!!.ipVersion)
        assertEquals("ipv6.example.com", parsed.queryName)

        val resp = DnsPacketParser.buildIpUdpResponse(parsed, DnsPacketParser.buildErrorDnsPayload(parsed, 3))
        assertNotNull(resp)
        assertEquals(6, (resp!![0].toInt() ushr 4) and 0x0F)
    }

    @Test
    fun parseIpUdpDns_rejectsTruncatedMalformedAndPointerLoopedPackets() {
        assertNull(DnsPacketParser.parseIpUdpDns(ByteArray(10)))
        assertNull(DnsPacketParser.parseIpUdpDns(wrapIpv4Udp(buildDnsQueryPayload("example.com"), dstPort = 443)))

        // Truncated DNS payload
        val valid = wrapIpv4Udp(buildDnsQueryPayload("example.com"))
        assertNull(DnsPacketParser.parseIpUdpDns(valid, valid.size - 10))

        // Compression pointer self-loop at offset 12 -> points to offset 12 (0xC0 0x0C)
        val loopedDns = ByteArray(18)
        loopedDns[5] = 1 // QDCOUNT = 1
        loopedDns[12] = 0xC0.toByte()
        loopedDns[13] = 0x0C.toByte()
        assertNull(DnsPacketParser.parseDnsMessage(loopedDns))
    }
}

