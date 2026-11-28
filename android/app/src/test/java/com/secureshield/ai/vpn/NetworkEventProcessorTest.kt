package com.secureshield.ai.vpn

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.secureshield.ai.network.BatchReputationRequest
import com.secureshield.ai.network.BatchReputationResponse
import com.secureshield.ai.network.DomainReputationItem
import com.secureshield.ai.network.SecureShieldApi
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import retrofit2.Response
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList

@RunWith(RobolectricTestRunner::class)
class NetworkEventProcessorTest {

    private lateinit var store: LocalReputationStore
    private lateinit var cacheManager: ReputationCacheManager
    private lateinit var policyEngine: NetworkPolicyEngine

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        store = LocalReputationStore(context, dbName = "test_proc_${System.nanoTime()}.db", maxEntries = 100)
        cacheManager = ReputationCacheManager(store)
        policyEngine = NetworkPolicyEngine(cacheManager)
    }

    @After
    fun tearDown() {
        store.clear()
        store.close()
    }

    private fun makeParsedQuery(domain: String): ParsedDnsPacket {
        val out = ByteArrayOutputStream()
        out.write(0x12); out.write(0x34)
        out.write(0x01); out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (label in domain.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size); out.write(b)
        }
        out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        val dns = out.toByteArray()
        return ParsedDnsPacket(
            ipVersion = 4,
            srcIp = InetAddress.getByName("10.88.0.1").address,
            dstIp = InetAddress.getByName("10.88.0.2").address,
            srcPort = 54321,
            dstPort = 53,
            transactionId = 0x1234,
            queryName = domain,
            qType = 1,
            qClass = 1,
            dnsPayload = dns,
            questionEndOffset = dns.size
        )
    }

    @Test
    fun boundedQueue_dropsExcessPacketsOnSaturation() {
        val written = CopyOnWriteArrayList<ByteArray>()
        val processor = NetworkEventProcessor(
            context = null,
            policyEngine = policyEngine,
            cacheManager = cacheManager,
            dnsProxy = DnsProxy(primaryResolver = "127.0.0.1", fallbackResolver = "127.0.0.1", timeoutMillis = 50),
            packetWriter = { written.add(it) },
            queueCapacity = 16
        )
        // Do not start workers so queue fills deterministically
        repeat(30) { idx ->
            processor.enqueuePacket(makeParsedQuery("d$idx.example.com"))
        }
        assertTrue("Expected dropped packets > 0 when saturated", processor.droppedPackets.get() > 0)
        processor.stop()
    }

    @Test
    fun flushBatch_updatesLocalCacheAndBlocksSubsequentQueries() = runBlocking {
        val fakeApi = object : SecureShieldApi {
            override suspend fun scan(request: com.secureshield.ai.network.ScanInput) = throw UnsupportedOperationException()
            override suspend fun sendFeedback(request: com.secureshield.ai.network.FeedbackRequest) = throw UnsupportedOperationException()
            override suspend fun register(request: com.secureshield.ai.auth.RegisterRequest) = throw UnsupportedOperationException()
            override suspend fun login(request: com.secureshield.ai.auth.LoginRequest) = throw UnsupportedOperationException()
            override suspend fun googleAuth(request: com.secureshield.ai.auth.GoogleAuthRequest) = throw UnsupportedOperationException()
            override suspend fun logout(token: String) = throw UnsupportedOperationException()
            override suspend fun healthCheck() = throw UnsupportedOperationException()
            override suspend fun checkDomainReputationBatch(request: BatchReputationRequest): Response<BatchReputationResponse> {
                return Response.success(
                    BatchReputationResponse(
                        results = listOf(
                            DomainReputationItem(
                                domain = "cloud-evil.example.org",
                                verdict = "malicious",
                                risk_score = 95f,
                                cache_ttl_seconds = 3600,
                                source = "threat_feed:URLhaus"
                            )
                        ),
                        generated_at = "2026-11-28T00:00:00Z",
                        feed_freshness = mapOf("last_synced" to "2026-11-28T00:00:00Z"),
                        degraded = false
                    )
                )
            }
        }

        val written = CopyOnWriteArrayList<ByteArray>()
        val processor = NetworkEventProcessor(
            context = null,
            policyEngine = policyEngine,
            cacheManager = cacheManager,
            dnsProxy = DnsProxy(primaryResolver = "127.0.0.1", fallbackResolver = "127.0.0.1", timeoutMillis = 50),
            apiProvider = { fakeApi },
            packetWriter = { written.add(it) }
        )

        processor.flushBatch(listOf("cloud-evil.example.org"))
        assertEquals("Connected", processor.backendStatus)

        // Now processing a query for cloud-evil.example.org must block locally via NXDOMAIN
        processor.processDnsPacket(makeParsedQuery("cloud-evil.example.org"))
        assertEquals(1L, processor.threatsBlocked.get())
        assertEquals(1, written.size)
        val pct = processor.getLatencyPercentiles()
        assertEquals(1, pct.sampleCount)
        assertTrue("Expected DNS local decision < 20ms, got ${pct.p95Ms}ms", pct.p95Ms < 20.0)
        processor.stop()
    }
}

