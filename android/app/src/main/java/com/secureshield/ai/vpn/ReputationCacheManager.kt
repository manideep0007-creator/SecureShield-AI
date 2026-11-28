package com.secureshield.ai.vpn

import android.util.LruCache

/**
 * Bounded two-tier (in-memory LRU + SQLite LocalReputationStore) cache manager.
 * Caches malicious, safe, and unknown verdicts separately with configurable TTLs
 * and never classifies unknown domains as safe.
 */
class ReputationCacheManager(
    private val store: LocalReputationStore?,
    maxMemoryEntries: Int = DEFAULT_MEMORY_CAPACITY,
    val maliciousTtlMillis: Long = DEFAULT_MALICIOUS_TTL_MILLIS,
    val safeTtlMillis: Long = DEFAULT_SAFE_TTL_MILLIS,
    val unknownTtlMillis: Long = DEFAULT_UNKNOWN_TTL_MILLIS
) {
    companion object {
        const val DEFAULT_MEMORY_CAPACITY = 2048
        const val DEFAULT_MALICIOUS_TTL_MILLIS = 6 * 60 * 60 * 1000L // 6 hours
        const val DEFAULT_SAFE_TTL_MILLIS = 60 * 60 * 1000L          // 1 hour
        const val DEFAULT_UNKNOWN_TTL_MILLIS = 5 * 60 * 1000L        // 5 minutes
    }

    private val memoryCache = LruCache<String, ReputationEntry>(maxMemoryEntries.coerceAtLeast(16))

    fun getCached(rawDomain: String, nowMillis: Long = System.currentTimeMillis()): ReputationEntry? {
        val normalized = DomainNormalizer.normalize(rawDomain) ?: return null

        // Check domain hierarchy (exact domain first, then parent domain boundary)
        // Note: user allowlist or malicious parent entries apply on dot boundaries only.
        for (candidate in DomainNormalizer.domainHierarchy(normalized)) {
            val memEntry = synchronized(memoryCache) { memoryCache.get(candidate) }
            if (memEntry != null) {
                if (!memEntry.isExpired(nowMillis)) {
                    // Only propagate ALLOW if userAllowlisted, or BLOCK if malicious;
                    // UNKNOWN/non-allowlisted ALLOW for parent doesn't blindly trust arbitrary subdomains unless exact.
                    if (candidate == normalized || memEntry.userAllowlisted || memEntry.verdict == ReputationVerdict.BLOCK) {
                        return memEntry
                    }
                } else {
                    synchronized(memoryCache) { memoryCache.remove(candidate) }
                }
            }

            val diskEntry = store?.get(candidate)
            if (diskEntry != null) {
                if (!diskEntry.isExpired(nowMillis)) {
                    if (candidate == normalized || diskEntry.userAllowlisted || diskEntry.verdict == ReputationVerdict.BLOCK) {
                        synchronized(memoryCache) { memoryCache.put(candidate, diskEntry) }
                        return diskEntry
                    }
                }
            }
        }
        return null
    }

    fun putVerdict(
        rawDomain: String,
        verdict: ReputationVerdict,
        riskScore: Float,
        source: String,
        reason: String,
        ttlSeconds: Long? = null,
        nowMillis: Long = System.currentTimeMillis()
    ): ReputationEntry? {
        val normalized = DomainNormalizer.normalize(rawDomain) ?: return null
        val existing = synchronized(memoryCache) { memoryCache.get(normalized) } ?: store?.get(normalized)
        if (existing?.userAllowlisted == true) {
            // Preserve user allowlist override
            return existing
        }

        val effectiveTtlMillis = when {
            ttlSeconds != null && ttlSeconds > 0 -> ttlSeconds * 1000L
            verdict == ReputationVerdict.BLOCK || verdict == ReputationVerdict.WARN -> maliciousTtlMillis
            verdict == ReputationVerdict.ALLOW -> safeTtlMillis
            else -> unknownTtlMillis
        }

        val entry = ReputationEntry(
            domain = normalized,
            verdict = verdict,
            riskScore = riskScore,
            source = source,
            reason = reason,
            updatedAtMillis = nowMillis,
            expiresAtMillis = nowMillis + effectiveTtlMillis,
            userAllowlisted = false
        )
        synchronized(memoryCache) { memoryCache.put(normalized, entry) }
        store?.put(entry)
        return entry
    }

    fun setUserAllowlisted(rawDomain: String, allowlisted: Boolean, nowMillis: Long = System.currentTimeMillis()) {
        val normalized = DomainNormalizer.normalize(rawDomain) ?: return
        if (allowlisted) {
            val entry = ReputationEntry(
                domain = normalized,
                verdict = ReputationVerdict.ALLOW,
                riskScore = 0f,
                source = "user_allowlist",
                reason = "Allowed by user",
                updatedAtMillis = nowMillis,
                expiresAtMillis = Long.MAX_VALUE,
                userAllowlisted = true
            )
            synchronized(memoryCache) { memoryCache.put(normalized, entry) }
        } else {
            synchronized(memoryCache) { memoryCache.remove(normalized) }
        }
        store?.setUserAllowlisted(normalized, allowlisted, nowMillis)
    }

    fun memorySize(): Int = synchronized(memoryCache) { memoryCache.size() }

    fun clear() {
        synchronized(memoryCache) { memoryCache.evictAll() }
        store?.clear()
    }
}

