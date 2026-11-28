package com.secureshield.ai.vpn

import com.secureshield.ai.engine.OnDeviceHeuristicEngine
import com.secureshield.ai.network.ScanInput

enum class PolicyAction {
    ALLOW,
    WARN,
    BLOCK
}

data class NetworkPolicyDecision(
    val domain: String,
    val action: PolicyAction,
    val verdict: ReputationVerdict,
    val riskScore: Float,
    val source: String,
    val reason: String,
    val cacheHit: Boolean,
    val needsBackendSync: Boolean
)

/**
 * Local-first network policy engine.
 * Combines ReputationCacheManager + OnDeviceHeuristicEngine URL heuristics (no OCR/WHOIS/cloud wait)
 * to produce fast ALLOW / WARN / BLOCK decisions. Never classifies unknown domains as safe.
 */
class NetworkPolicyEngine(
    private val cacheManager: ReputationCacheManager,
    private val blockThreshold: Float = DEFAULT_BLOCK_THRESHOLD,
    private val warnThreshold: Float = DEFAULT_WARN_THRESHOLD
) {
    companion object {
        const val DEFAULT_BLOCK_THRESHOLD = 75.0f
        const val DEFAULT_WARN_THRESHOLD = 45.0f
    }

    fun evaluateDomain(rawDomain: String, nowMillis: Long = System.currentTimeMillis()): NetworkPolicyDecision {
        val normalized = DomainNormalizer.normalize(rawDomain)
            ?: return NetworkPolicyDecision(
                domain = rawDomain,
                action = PolicyAction.ALLOW,
                verdict = ReputationVerdict.UNKNOWN,
                riskScore = 0f,
                source = "invalid_domain",
                reason = "Malformed hostname ignored",
                cacheHit = false,
                needsBackendSync = false
            )

        // 1. Fast local cache lookup (memory LRU -> SQLite)
        val cached = cacheManager.getCached(normalized, nowMillis)
        if (cached != null) {
            val action = when (cached.verdict) {
                ReputationVerdict.BLOCK -> PolicyAction.BLOCK
                ReputationVerdict.WARN -> PolicyAction.WARN
                ReputationVerdict.ALLOW, ReputationVerdict.UNKNOWN -> PolicyAction.ALLOW
            }
            return NetworkPolicyDecision(
                domain = normalized,
                action = action,
                verdict = cached.verdict,
                riskScore = cached.riskScore,
                source = cached.source,
                reason = cached.reason,
                cacheHit = true,
                needsBackendSync = false
            )
        }

        // 2. Fast on-device heuristic check (no network, no OCR, no WHOIS)
        val unicodeDomain = DomainNormalizer.toUnicode(normalized) ?: normalized
        val heuristic = OnDeviceHeuristicEngine.scan(
            ScanInput(
                url = "https://$unicodeDomain/",
                source_channel = "vpn_dns"
            )
        )
        val score = heuristic.risk_score
        val flags = heuristic.risk_assessment.flags

        if (score >= blockThreshold || flags.any { it.contains("homograph", ignoreCase = true) }) {
            val reason = heuristic.risk_assessment.reasons.firstOrNull()
                ?: "High-confidence phishing or homograph domain indicators"
            cacheManager.putVerdict(
                rawDomain = normalized,
                verdict = ReputationVerdict.BLOCK,
                riskScore = score,
                source = "on_device_heuristic",
                reason = reason,
                nowMillis = nowMillis
            )
            return NetworkPolicyDecision(
                domain = normalized,
                action = PolicyAction.BLOCK,
                verdict = ReputationVerdict.BLOCK,
                riskScore = score,
                source = "on_device_heuristic",
                reason = reason,
                cacheHit = false,
                needsBackendSync = false
            )
        }

        if (score >= warnThreshold) {
            val reason = heuristic.risk_assessment.reasons.firstOrNull()
                ?: "Suspicious domain indicators detected locally"
            cacheManager.putVerdict(
                rawDomain = normalized,
                verdict = ReputationVerdict.WARN,
                riskScore = score,
                source = "on_device_heuristic",
                reason = reason,
                nowMillis = nowMillis
            )
            return NetworkPolicyDecision(
                domain = normalized,
                action = PolicyAction.WARN,
                verdict = ReputationVerdict.WARN,
                riskScore = score,
                source = "on_device_heuristic",
                reason = reason,
                cacheHit = false,
                needsBackendSync = true
            )
        }

        // 3. Unknown locally: allow DNS resolution without blocking, but mark UNKNOWN (not SAFE)
        // and queue for asynchronous backend batch reputation sync.
        cacheManager.putVerdict(
            rawDomain = normalized,
            verdict = ReputationVerdict.UNKNOWN,
            riskScore = score,
            source = "local_unknown",
            reason = "Pending cloud threat-feed reputation check",
            nowMillis = nowMillis
        )
        return NetworkPolicyDecision(
            domain = normalized,
            action = PolicyAction.ALLOW,
            verdict = ReputationVerdict.UNKNOWN,
            riskScore = score,
            source = "local_unknown",
            reason = "Pending cloud threat-feed reputation check",
            cacheHit = false,
            needsBackendSync = true
        )
    }
}

