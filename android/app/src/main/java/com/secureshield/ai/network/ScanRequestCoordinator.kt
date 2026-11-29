package com.secureshield.ai.network

import kotlinx.coroutines.CompletableDeferred
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Coordinates scan request caching, in-flight deduplication, UI debouncing,
 * and Retry-After / exponential backoff cooldowns on HTTP 429.
 */
class ScanRequestCoordinator(
    private val cacheTtlMs: Long = 300_000L,
    private val debounceMs: Long = 1_500L,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private data class CacheEntry(val expiresAtMs: Long, val response: UnifiedScanResponse)

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val inflight = ConcurrentHashMap<String, CompletableDeferred<UnifiedScanResponse>>()
    private val lastTriggerMs = ConcurrentHashMap<String, Long>()
    private val cooldownUntilMs = AtomicLong(0L)
    private val consecutive429s = AtomicInteger(0)

    fun buildKey(input: ScanInput): String {
        val digest = MessageDigest.getInstance("SHA-256")
        listOf(
            input.url.orEmpty().trim().lowercase(),
            input.text.orEmpty().trim(),
            input.sender_id.orEmpty().trim().lowercase(),
            input.file_name.orEmpty().trim(),
            input.file_bytes.orEmpty(),
            input.image_bytes.orEmpty()
        ).forEach { part ->
            digest.update(part.toByteArray(Charsets.UTF_8))
            digest.update(0)
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun getCached(key: String): UnifiedScanResponse? {
        val entry = cache[key] ?: return null
        if (clockMs() >= entry.expiresAtMs) {
            cache.remove(key)
            return null
        }
        return entry.response
    }

    fun putCached(key: String, response: UnifiedScanResponse) {
        if (response.status == "full_backend_scan") {
            cache[key] = CacheEntry(clockMs() + cacheTtlMs, response)
        }
    }

    fun isDebounced(key: String): Boolean {
        val now = clockMs()
        val prev = lastTriggerMs.put(key, now) ?: return false
        return (now - prev) < debounceMs
    }

    fun remainingCooldownSeconds(): Int {
        val remMs = cooldownUntilMs.get() - clockMs()
        if (remMs <= 0L) return 0
        return ((remMs + 999L) / 1000L).toInt().coerceAtLeast(1)
    }

    fun recordRateLimit(retryAfterHeaderSeconds: Int?): Int {
        val count = consecutive429s.incrementAndGet()
        val expSec = (15 * (1 shl (count - 1).coerceAtMost(4))).coerceAtMost(300)
        val waitSec = maxOf(retryAfterHeaderSeconds ?: 0, expSec).coerceAtLeast(1)
        cooldownUntilMs.set(clockMs() + waitSec * 1000L)
        return waitSec
    }

    fun recordSuccess() {
        consecutive429s.set(0)
        cooldownUntilMs.set(0L)
    }

    suspend fun deduplicate(key: String, block: suspend () -> UnifiedScanResponse): UnifiedScanResponse {
        getCached(key)?.let { return it }

        val newDeferred = CompletableDeferred<UnifiedScanResponse>()
        val existing = inflight.putIfAbsent(key, newDeferred)
        if (existing != null) {
            return existing.await()
        }
        return try {
            val res = block()
            putCached(key, res)
            newDeferred.complete(res)
            res
        } catch (t: Throwable) {
            newDeferred.completeExceptionally(t)
            throw t
        } finally {
            inflight.remove(key, newDeferred)
        }
    }

    fun reset() {
        cache.clear()
        inflight.clear()
        lastTriggerMs.clear()
        cooldownUntilMs.set(0L)
        consecutive429s.set(0)
    }
}
