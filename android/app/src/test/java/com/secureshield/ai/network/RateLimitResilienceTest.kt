package com.secureshield.ai.network

import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class RateLimitResilienceTest {

    private fun sampleResponse(status: String = "full_backend_scan"): UnifiedScanResponse =
        UnifiedScanResponse(
            scan_id = "scan-123",
            status = status,
            results = listOf(
                EngineResult("url_engine", 10f, 0.9f, emptyList(), emptyList(), "success", null, emptyMap())
            ),
            total_engines = 1,
            completed_engines = 1,
            skipped_engines = 0,
            risk_assessment = RiskAssessment(
                risk_score = 10f,
                classification = "Safe",
                confidence = 0.9f,
                contributing_engines = listOf("url_engine"),
                ignored_engines = emptyList(),
                flags = emptyList(),
                evidence = emptyList(),
                reasons = emptyList(),
                recommended_action = "No action needed."
            ),
            risk_score = 10f,
            classification = "Safe"
        )

    @Test
    fun `deduplicates concurrent identical scans and caches full backend results`() = runBlocking {
        var now = 1_000L
        val coordinator = ScanRequestCoordinator(cacheTtlMs = 60_000L, clockMs = { now })
        val input = ScanInput(url = "https://example.com")
        val key = coordinator.buildKey(input)
        val calls = AtomicInteger(0)

        val d1 = async {
            coordinator.deduplicate(key) {
                calls.incrementAndGet()
                delay(40L)
                sampleResponse("full_backend_scan")
            }
        }
        val d2 = async {
            coordinator.deduplicate(key) {
                calls.incrementAndGet()
                delay(40L)
                sampleResponse("full_backend_scan")
            }
        }

        val r1 = d1.await()
        val r2 = d2.await()
        assertEquals(1, calls.get())
        assertEquals(r1.scan_id, r2.scan_id)

        // Subsequent lookup within TTL hits cache
        assertNotNull(coordinator.getCached(key))
        now += 70_000L
        assertEquals(null, coordinator.getCached(key))
    }

    @Test
    fun `respects retry-after and exponential backoff cooldown`() {
        var now = 10_000L
        val coordinator = ScanRequestCoordinator(clockMs = { now })

        val wait1 = coordinator.recordRateLimit(retryAfterHeaderSeconds = 45)
        assertEquals(45, wait1)
        assertEquals(45, coordinator.remainingCooldownSeconds())

        now += 46_000L
        assertEquals(0, coordinator.remainingCooldownSeconds())

        // Second 429 without header uses exponential backoff (30s)
        val wait2 = coordinator.recordRateLimit(retryAfterHeaderSeconds = null)
        assertEquals(30, wait2)
        assertTrue(coordinator.remainingCooldownSeconds() > 0)

        coordinator.recordSuccess()
        assertEquals(0, coordinator.remainingCooldownSeconds())
    }

    @Test
    fun `debounces rapid duplicate triggers`() {
        var now = 5_000L
        val coordinator = ScanRequestCoordinator(debounceMs = 1_500L, clockMs = { now })
        val key = coordinator.buildKey(ScanInput(url = "https://example.com"))

        assertFalse(coordinator.isDebounced(key))
        now += 500L
        assertTrue(coordinator.isDebounced(key))
        now += 2_000L
        assertFalse(coordinator.isDebounced(key))
    }
}
