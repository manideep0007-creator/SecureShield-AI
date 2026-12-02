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

    private val cacheLock = Any()
    private val memoryCache = LruCache<String, ReputationEntry>(maxMemoryEntries.coerceAtLeast(16))

    private val storeChangeListener: (String) -> Unit = { changedDomain ->
        invalidateDomain(changedDomain)
    }

    init {
        if (store != null) {
            LocalReputationStore.addDomainChangeListener(storeChangeListener)
        }
    }

    fun invalidateDomain(rawDomain: String) {
        val normalized = DomainNormalizer.normalize(rawDomain) ?: return
        synchronized(cacheLock) {
            memoryCache.remove(normalized)
            val snapshot = memoryCache.snapshot()
            for (key in snapshot.keys) {
                if (key == normalized || key.endsWith(".$normalized")) {
                    memoryCache.remove(key)
                }
            }
        }
    }

    fun getCached(rawDomain: String, nowMillis: Long = System.currentTimeMillis()): ReputationEntry? {
        val normalized = DomainNormalizer.normalize(rawDomain) ?: return null

        // Check domain hierarchy (exact domain first, then parent domain boundary)
        // Note: user allowlist or malicious parent entries apply on dot boundaries only.
        for (candidate in DomainNormalizer.domainHierarchy(normalized)) {
            var memEntry: ReputationEntry?
            synchronized(cacheLock) {
                memEntry = memoryCache.get(candidate)
                if (memEntry != null && memEntry!!.isExpired(nowMillis)) {
                    memoryCache.remove(candidate)
                    memEntry = null
                }
            }

            // If RAM holds a non-BLOCK, non-allowlisted entry (e.g. ALLOW or UNKNOWN),
            // verify SQLite hasn't received a newer BLOCK or updated decision.
            val diskEntry = store?.get(candidate)
            if (diskEntry != null && !diskEntry.isExpired(nowMillis)) {
                val diskSupersedesMem = memEntry == null ||
                    (diskEntry.verdict == ReputationVerdict.BLOCK && memEntry!!.verdict != ReputationVerdict.BLOCK) ||
                    diskEntry.updatedAtMillis > memEntry!!.updatedAtMillis
                if (diskSupersedesMem &&
                    (candidate == normalized || diskEntry.userAllowlisted || diskEntry.verdict == ReputationVerdict.BLOCK)
                ) {
                    synchronized(cacheLock) { memoryCache.put(candidate, diskEntry) }
                    return diskEntry
                }
            }

            if (memEntry != null) {
                if (candidate == normalized || memEntry!!.userAllowlisted || memEntry!!.verdict == ReputationVerdict.BLOCK) {
                    return memEntry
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
        synchronized(cacheLock) {
            val existing = memoryCache.get(normalized) ?: store?.get(normalized)
            if (existing?.userAllowlisted == true) {
                // Preserve user allowlist override
                return existing
            }
            if (existing != null &&
                !existing.isExpired(nowMillis) &&
                existing.verdict == ReputationVerdict.BLOCK &&
                verdict != ReputationVerdict.BLOCK
            ) {
                // Never let a stale or lower-priority ALLOW/UNKNOWN overwrite an active BLOCK
                memoryCache.put(normalized, existing)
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
            memoryCache.put(normalized, entry)
            store?.put(entry)
            return entry
        }
    }

    fun setUserAllowlisted(rawDomain: String, allowlisted: Boolean, nowMillis: Long = System.currentTimeMillis()) {
        val normalized = DomainNormalizer.normalize(rawDomain) ?: return
        synchronized(cacheLock) {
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
                memoryCache.put(normalized, entry)
            } else {
                memoryCache.remove(normalized)
            }
            store?.setUserAllowlisted(normalized, allowlisted, nowMillis)
        }
    }

    fun memorySize(): Int = synchronized(cacheLock) { memoryCache.size() }

    fun clear() {
        synchronized(cacheLock) { memoryCache.evictAll() }
        store?.clear()
    }
}

