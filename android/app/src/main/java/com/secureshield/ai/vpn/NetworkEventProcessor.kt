package com.secureshield.ai.vpn

import android.content.Context
import android.content.Intent
import com.secureshield.ai.BuildConfig
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.BatchReputationRequest
import com.secureshield.ai.network.EngineResult
import com.secureshield.ai.network.RiskAssessment
import com.secureshield.ai.network.SecureShieldApi
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.notification.SmartNotificationManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class LatencyPercentiles(
    val p50Ms: Double,
    val p95Ms: Double,
    val p99Ms: Double,
    val sampleCount: Int
)

/**
 * Bounded, local-first network event processor for DNS queries.
 * - Never blocks DNS resolution on cloud API calls.
 * - Uses a bounded queue to prevent memory growth under packet bursts.
 * - Batches unknown domains asynchronously to POST /api/network/reputation/batch.
 * - Measures real p50/p95/p99 decision latencies and hit/block counters.
 */
class NetworkEventProcessor(
    private val context: Context?,
    private val policyEngine: NetworkPolicyEngine,
    private val cacheManager: ReputationCacheManager,
    private val dnsProxy: DnsProxy,
    private val apiProvider: () -> SecureShieldApi = { ApiClient.api },
    private val packetWriter: (ByteArray) -> Unit,
    queueCapacity: Int = DEFAULT_QUEUE_CAPACITY
) {
    companion object {
        const val DEFAULT_QUEUE_CAPACITY = 256
        const val MAX_BACKEND_BATCH_SIZE = 25
        private const val BATCH_FLUSH_INTERVAL_MS = 1500L
        private const val LATENCY_RING_SIZE = 200
        private const val RCODE_SERVFAIL = 2
        private const val RCODE_NXDOMAIN = 3
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val packetQueue = Channel<ParsedDnsPacket>(capacity = queueCapacity.coerceIn(16, 1024))
    private val pendingSyncDomains = ConcurrentHashMap.newKeySet<String>()
    private val syncChannel = Channel<String>(capacity = 256)

    val domainsChecked = AtomicLong(0)
    val threatsBlocked = AtomicLong(0)
    val cacheHits = AtomicLong(0)
    val droppedPackets = AtomicLong(0)
    val backendRequests = AtomicLong(0)
    val lastDnsInspectionMillis = AtomicLong(0)
    private val cooldownUntilMs = AtomicLong(0)
    private val consecutive429Count = java.util.concurrent.atomic.AtomicInteger(0)

    @Volatile
    var backendStatus: String = "Standby"
        private set

    @Volatile
    var feedFreshness: String = "Local cache active"
        private set

    private val latencyRing = LongArray(LATENCY_RING_SIZE)
    private var latencyIndex = 0
    private var latencyCount = 0
    private val latencyLock = Any()

    @Volatile
    private var started = false

    fun start() {
        if (started) return
        started = true
        // Worker pool for DNS resolution (never blocks main thread)
        repeat(2) {
            scope.launch {
                for (packet in packetQueue) {
                    processDnsPacket(packet)
                }
            }
        }
        // Asynchronous batch reputation sync worker
        scope.launch {
            runBatchSyncLoop()
        }
    }

    fun enqueuePacket(packet: ParsedDnsPacket): Boolean {
        val sent = packetQueue.trySend(packet).isSuccess
        if (!sent) {
            droppedPackets.incrementAndGet()
        }
        return sent
    }

    internal fun processDnsPacket(packet: ParsedDnsPacket) {
        val t0 = System.nanoTime()
        val decision = policyEngine.evaluateDomain(packet.queryName)
        val elapsedNs = System.nanoTime() - t0
        recordLatency(elapsedNs)

        domainsChecked.incrementAndGet()
        lastDnsInspectionMillis.set(System.currentTimeMillis())
        if (decision.cacheHit) {
            cacheHits.incrementAndGet()
        }

        if (decision.needsBackendSync && pendingSyncDomains.add(decision.domain)) {
            if (!syncChannel.trySend(decision.domain).isSuccess) {
                pendingSyncDomains.remove(decision.domain)
            }
        }

        if (decision.action == PolicyAction.BLOCK) {
            threatsBlocked.incrementAndGet()
            val blockedDns = DnsPacketParser.buildErrorDnsPayload(packet, RCODE_NXDOMAIN)
            DnsPacketParser.buildIpUdpResponse(packet, blockedDns)?.let(packetWriter)
            notifyAndRecordThreat(decision)
            return
        }

        if (decision.action == PolicyAction.WARN) {
            notifyAndRecordThreat(decision)
        }

        val upstreamDns = dnsProxy.forwardQuery(packet.dnsPayload)
            ?: DnsPacketParser.buildErrorDnsPayload(packet, RCODE_SERVFAIL)
        DnsPacketParser.buildIpUdpResponse(packet, upstreamDns)?.let(packetWriter)
    }

    private suspend fun runBatchSyncLoop() {
        val batch = ArrayList<String>(MAX_BACKEND_BATCH_SIZE)
        while (true) {
            try {
                val first = syncChannel.receive()
                batch.add(first)
                val deadline = System.currentTimeMillis() + BATCH_FLUSH_INTERVAL_MS
                while (batch.size < MAX_BACKEND_BATCH_SIZE) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0) break
                    val next = syncChannel.tryReceive().getOrNull()
                    if (next != null) {
                        batch.add(next)
                    } else {
                        delay(50L)
                    }
                }
                flushBatch(batch)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                backendStatus = "Offline (local fallback)"
            } finally {
                batch.forEach { pendingSyncDomains.remove(it) }
                batch.clear()
            }
        }
    }

    internal suspend fun flushBatch(domains: List<String>) {
        if (domains.isEmpty()) return
        val nowMs = System.currentTimeMillis()
        val cooldownEnd = cooldownUntilMs.get()
        if (nowMs < cooldownEnd) {
            val remainingSec = ((cooldownEnd - nowMs + 999L) / 1000L).coerceAtLeast(1L)
            backendStatus = "Limited (retry in ${remainingSec}s)"
            return
        }
        backendRequests.incrementAndGet()
        try {
            val resp = apiProvider().checkDomainReputationBatch(
                BatchReputationRequest(
                    domains = domains.distinct(),
                    client_version = BuildConfig.VERSION_NAME
                )
            )
            if (resp.code() == 429) {
                val failures = consecutive429Count.incrementAndGet()
                val headerRetry = resp.headers()["Retry-After"]?.toLongOrNull() ?: 0L
                val expBackoff = (15L * (1L shl (failures - 1).coerceAtMost(4))).coerceAtMost(300L)
                val waitSec = maxOf(headerRetry, expBackoff).coerceAtLeast(1L)
                cooldownUntilMs.set(System.currentTimeMillis() + waitSec * 1000L)
                backendStatus = "Limited (retry in ${waitSec}s)"
                return
            }
            if (!resp.isSuccessful) {
                backendStatus = "Degraded (HTTP ${resp.code()})"
                return
            }
            consecutive429Count.set(0)
            cooldownUntilMs.set(0L)
            val body = resp.body() ?: run {
                backendStatus = "Degraded (empty response)"
                return
            }

            backendStatus = if (body.degraded) "Degraded (local cache)" else "Connected"
            val lastSynced = body.feed_freshness["last_synced"]?.toString()
            if (!lastSynced.isNullOrBlank()) {
                feedFreshness = lastSynced
            }

            for (item in body.results) {
                val verdict = when (item.verdict.lowercase()) {
                    "malicious" -> ReputationVerdict.BLOCK
                    "safe" -> ReputationVerdict.ALLOW
                    else -> ReputationVerdict.UNKNOWN
                }
                if (item.verdict.lowercase() != "unavailable") {
                    cacheManager.putVerdict(
                        rawDomain = item.domain,
                        verdict = verdict,
                        riskScore = item.risk_score,
                        source = item.source,
                        reason = if (verdict == ReputationVerdict.BLOCK) {
                            "Matched cloud threat feed (${item.source})"
                        } else {
                            "Cloud reputation: ${item.verdict}"
                        },
                        ttlSeconds = item.cache_ttl_seconds.toLong()
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            backendStatus = "Offline (local fallback)"
        }
    }

    private fun notifyAndRecordThreat(decision: NetworkPolicyDecision) {
        val ctx = context ?: return
        scope.launch {
            val classification = if (decision.action == PolicyAction.BLOCK) "Phishing" else "Suspicious"
            val scanId = "vpn-" + UUID.randomUUID().toString()
            val response = UnifiedScanResponse(
                scan_id = scanId,
                status = "completed",
                results = listOf(
                    EngineResult(
                        engine_name = "vpn_dns_guard",
                        risk_score = decision.riskScore,
                        confidence = 0.90f,
                        flags = listOf(decision.source),
                        evidence = emptyList(),
                        status = "success",
                        error_message = null,
                        metadata = mapOf("domain" to decision.domain)
                    )
                ),
                total_engines = 1,
                completed_engines = 1,
                skipped_engines = 0,
                risk_assessment = RiskAssessment(
                    risk_score = decision.riskScore,
                    classification = classification,
                    confidence = 0.90f,
                    contributing_engines = listOf("vpn_dns_guard"),
                    ignored_engines = emptyList(),
                    flags = listOf(decision.source),
                    evidence = emptyList(),
                    reasons = listOf(decision.reason),
                    recommended_action = if (decision.action == PolicyAction.BLOCK) {
                        "Blocked DNS resolution for malicious domain."
                    } else {
                        "Exercise caution when visiting this domain."
                    }
                ),
                risk_score = decision.riskScore,
                classification = classification
            )

            runCatching {
                val repo = ScanHistoryRepository(ctx)
                repo.saveCompletedScan(response, "vpn_dns")
                repo.close()
                ctx.sendBroadcast(Intent("com.secureshield.ai.ACTION_TELEMETRY_UPDATED").setPackage(ctx.packageName))
            }

            runCatching {
                SmartNotificationManager.handleScanVerdict(
                    context = ctx,
                    scanResult = response,
                    sourcePackage = "network_dns_guard",
                    targetDisplay = decision.domain
                )
            }
        }
    }

    private fun recordLatency(ns: Long) {
        synchronized(latencyLock) {
            latencyRing[latencyIndex] = ns
            latencyIndex = (latencyIndex + 1) % LATENCY_RING_SIZE
            if (latencyCount < LATENCY_RING_SIZE) {
                latencyCount++
            }
        }
    }

    fun getLatencyPercentiles(): LatencyPercentiles {
        val snapshot: LongArray
        synchronized(latencyLock) {
            if (latencyCount == 0) return LatencyPercentiles(0.0, 0.0, 0.0, 0)
            snapshot = latencyRing.copyOfRange(0, latencyCount)
        }
        snapshot.sort()
        fun pct(p: Double): Double {
            val idx = ((snapshot.size - 1) * p).toInt().coerceIn(0, snapshot.size - 1)
            return snapshot[idx] / 1_000_000.0
        }
        return LatencyPercentiles(
            p50Ms = pct(0.50),
            p95Ms = pct(0.95),
            p99Ms = pct(0.99),
            sampleCount = snapshot.size
        )
    }

    fun stop() {
        packetQueue.close()
        syncChannel.close()
        scope.cancel()
        pendingSyncDomains.clear()
    }
}

