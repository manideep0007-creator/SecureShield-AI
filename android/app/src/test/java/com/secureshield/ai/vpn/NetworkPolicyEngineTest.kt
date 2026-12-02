package com.secureshield.ai.vpn

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class NetworkPolicyEngineTest {

    private lateinit var store: LocalReputationStore
    private lateinit var cacheManager: ReputationCacheManager
    private lateinit var policyEngine: NetworkPolicyEngine

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        store = LocalReputationStore(context, dbName = "test_rep_${System.nanoTime()}.db", maxEntries = 5)
        cacheManager = ReputationCacheManager(
            store = store,
            maxMemoryEntries = 16,
            maliciousTtlMillis = 60_000L,
            safeTtlMillis = 30_000L,
            unknownTtlMillis = 10_000L
        )
        policyEngine = NetworkPolicyEngine(cacheManager)
    }

    @After
    fun tearDown() {
        store.clear()
        store.close()
    }

    @Test
    fun unknownDomain_isNeverClassifiedAsSafe() {
        val decision = policyEngine.evaluateDomain("unseen-domain-check.org", nowMillis = 1_000L)
        assertEquals(PolicyAction.ALLOW, decision.action)
        assertEquals(ReputationVerdict.UNKNOWN, decision.verdict)
        assertTrue(decision.needsBackendSync)
        assertFalse(decision.cacheHit)

        // Second lookup hits cache with UNKNOWN verdict and suppresses repeated backend sync
        val second = policyEngine.evaluateDomain("unseen-domain-check.org", nowMillis = 2_000L)
        assertTrue(second.cacheHit)
        assertEquals(ReputationVerdict.UNKNOWN, second.verdict)
        assertFalse(second.needsBackendSync)
    }

    @Test
    fun cacheExpiry_evictsExpiredEntries() {
        cacheManager.putVerdict(
            rawDomain = "temp-unknown.example",
            verdict = ReputationVerdict.UNKNOWN,
            riskScore = 0f,
            source = "backend",
            reason = "Not in feed",
            ttlSeconds = 5L,
            nowMillis = 10_000L
        )
        assertNotNull(cacheManager.getCached("temp-unknown.example", nowMillis = 14_999L))
        assertNull(cacheManager.getCached("temp-unknown.example", nowMillis = 15_000L))
    }

    @Test
    fun boundedStore_evictsOldestNonAllowlistedEntries() {
        for (i in 1..8) {
            cacheManager.putVerdict(
                rawDomain = "domain-$i.example",
                verdict = ReputationVerdict.UNKNOWN,
                riskScore = 0f,
                source = "test",
                reason = "test",
                nowMillis = i * 1000L
            )
        }
        assertTrue("Store count ${store.count()} exceeded bound 5", store.count() <= 5)
    }

    @Test
    fun userAllowlist_overridesMaliciousVerdictAndPersists() {
        // Cyrillic homograph 'а' in paypal
        val spoofed = "p\u0430ypal-security.xyz"
        val blocked = policyEngine.evaluateDomain(spoofed)
        assertEquals(PolicyAction.BLOCK, blocked.action)
        assertEquals(ReputationVerdict.BLOCK, blocked.verdict)

        cacheManager.setUserAllowlisted(spoofed, allowlisted = true)
        val allowed = policyEngine.evaluateDomain(spoofed)
        assertEquals(PolicyAction.ALLOW, allowed.action)
        assertEquals(ReputationVerdict.ALLOW, allowed.verdict)
        assertTrue(allowed.cacheHit)
    }

    @Test
    fun subdomainBoundary_blocksMaliciousSubdomainWithoutAffectingSibling() {
        cacheManager.putVerdict(
            rawDomain = "evil.example.com",
            verdict = ReputationVerdict.BLOCK,
            riskScore = 95f,
            source = "threat_feed",
            reason = "Known phishing host"
        )
        assertEquals(PolicyAction.BLOCK, policyEngine.evaluateDomain("sub.evil.example.com").action)
        assertEquals(ReputationVerdict.UNKNOWN, policyEngine.evaluateDomain("badevil.example.com").verdict)
    }

    @Test
    fun cachedVerdictLatency_isUnder10msP95() {
        cacheManager.putVerdict(
            rawDomain = "fast-lookup.example.com",
            verdict = ReputationVerdict.ALLOW,
            riskScore = 0f,
            source = "backend",
            reason = "Verified safe"
        )
        val latenciesNs = LongArray(100)
        for (i in latenciesNs.indices) {
            val t0 = System.nanoTime()
            val res = policyEngine.evaluateDomain("fast-lookup.example.com")
            latenciesNs[i] = System.nanoTime() - t0
            assertTrue(res.cacheHit)
        }
        latenciesNs.sort()
        val p95Ms = latenciesNs[94] / 1_000_000.0
        assertTrue("Expected cached verdict p95 < 10ms, got ${p95Ms}ms", p95Ms < 10.0)
    }

    @Test
    fun cachedAllowAndUnknown_cannotOverrideNewerDiskBlock() {
        val now = 1_000_000L
        // 1. Seed RAM cache with ALLOW
        cacheManager.putVerdict(
            rawDomain = "override-allow.example.com",
            verdict = ReputationVerdict.ALLOW,
            riskScore = 0f,
            source = "backend",
            reason = "Previously clean",
            nowMillis = now
        )
        assertEquals(PolicyAction.ALLOW, policyEngine.evaluateDomain("override-allow.example.com", now + 1000L).action)

        // 2. Simulate GuardianInterceptActivity writing BLOCK directly to SQLite
        store.put(
            ReputationEntry(
                domain = "override-allow.example.com",
                verdict = ReputationVerdict.BLOCK,
                riskScore = 90f,
                source = "guardian_keep_safe",
                reason = "Blocked by user",
                updatedAtMillis = now + 2000L,
                expiresAtMillis = now + 2000L + 24L * 60L * 60L * 1000L,
                userAllowlisted = false
            )
        )
        assertEquals(PolicyAction.BLOCK, policyEngine.evaluateDomain("override-allow.example.com", now + 3000L).action)

        // 3. Seed RAM cache with UNKNOWN and verify newer BLOCK wins
        cacheManager.putVerdict(
            rawDomain = "override-unknown.example.com",
            verdict = ReputationVerdict.UNKNOWN,
            riskScore = 0f,
            source = "local",
            reason = "Unverified",
            nowMillis = now
        )
        assertEquals(ReputationVerdict.UNKNOWN, policyEngine.evaluateDomain("override-unknown.example.com", now + 1000L).verdict)

        store.put(
            ReputationEntry(
                domain = "override-unknown.example.com",
                verdict = ReputationVerdict.BLOCK,
                riskScore = 85f,
                source = "guardian_keep_safe",
                reason = "Blocked by user",
                updatedAtMillis = now + 2000L,
                expiresAtMillis = now + 2000L + 24L * 60L * 60L * 1000L,
                userAllowlisted = false
            )
        )
        assertEquals(PolicyAction.BLOCK, policyEngine.evaluateDomain("override-unknown.example.com", now + 3000L).action)

        // 4. Stale putVerdict(ALLOW) cannot overwrite active BLOCK
        cacheManager.putVerdict(
            rawDomain = "override-unknown.example.com",
            verdict = ReputationVerdict.ALLOW,
            riskScore = 0f,
            source = "stale_batch",
            reason = "Stale allow",
            nowMillis = now + 4000L
        )
        assertEquals(PolicyAction.BLOCK, policyEngine.evaluateDomain("override-unknown.example.com", now + 5000L).action)
    }

    @Test
    fun blockEntry_expiresAfter24HourTtl() {
        val now = 10_000_000L
        val ttl24h = 24L * 60L * 60L * 1000L
        store.put(
            ReputationEntry(
                domain = "ttl-block.example.com",
                verdict = ReputationVerdict.BLOCK,
                riskScore = 80f,
                source = "guardian_keep_safe",
                reason = "Blocked for 24h",
                updatedAtMillis = now,
                expiresAtMillis = now + ttl24h,
                userAllowlisted = false
            )
        )

        assertEquals(PolicyAction.BLOCK, policyEngine.evaluateDomain("ttl-block.example.com", now + ttl24h - 1L).action)
        val afterExpiry = policyEngine.evaluateDomain("ttl-block.example.com", now + ttl24h + 1L)
        assertFalse("Expired 24h BLOCK must not remain cached as permanent block", afterExpiry.action == PolicyAction.BLOCK)
    }
}

