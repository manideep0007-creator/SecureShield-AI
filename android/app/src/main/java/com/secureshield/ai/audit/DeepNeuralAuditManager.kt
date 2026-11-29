package com.secureshield.ai.audit

import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.SecureShieldApi
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.network.UnifiedScanResponseParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

sealed class DeepAuditOutcome {
    data class Success(
        val scanResponse: UnifiedScanResponse,
        val enginesSummary: String,
        val feedUrlsCount: Int,
        val backendReady: Boolean
    ) : DeepAuditOutcome()

    data class AuthRequired(
        val httpCode: Int,
        val message: String
    ) : DeepAuditOutcome()

    data class Failed(
        val httpCode: Int?,
        val message: String
    ) : DeepAuditOutcome()
}

/**
 * Executes a genuine, authenticated Deep Neural Audit against the SecureShield backend.
 * Never fabricates results, never uses demo phishing lures, and never increments metrics on failure.
 */
class DeepNeuralAuditManager(
    private val apiProvider: () -> SecureShieldApi,
    private val tokenProvider: () -> String?,
    private val clientIdProvider: () -> String?
) {
    companion object {
        private const val REQUEST_TIMEOUT_MS = 15_000L
        const val DEFAULT_AUDIT_PROBE_URL = "https://example.com"
    }

    suspend fun runAudit(targetInput: ScanInput? = null): DeepAuditOutcome = withContext(Dispatchers.IO) {
        val token = tokenProvider()?.trim()
        if (token.isNullOrEmpty()) {
            return@withContext DeepAuditOutcome.AuthRequired(
                httpCode = 401,
                message = "Authentication required. Please sign in to run a cloud audit."
            )
        }

        val api = apiProvider()
        try {
            // 1. Verify active session token against /api/auth/me
            val meResp = withTimeout(REQUEST_TIMEOUT_MS) { api.getCurrentUser() }
            if (meResp.code() == 401 || meResp.code() == 403) {
                return@withContext DeepAuditOutcome.AuthRequired(
                    httpCode = meResp.code(),
                    message = "Session expired or rejected (HTTP ${meResp.code()}). Please sign in again."
                )
            }
            if (!meResp.isSuccessful) {
                return@withContext DeepAuditOutcome.Failed(
                    httpCode = meResp.code(),
                    message = "Backend authentication check failed (HTTP ${meResp.code()})."
                )
            }

            // 2. Check backend readiness & threat-feed freshness
            val readyResp = runCatching { withTimeout(REQUEST_TIMEOUT_MS) { api.readinessCheck() } }.getOrNull()
            val backendReady = readyResp?.isSuccessful == true &&
                readyResp.body()?.get("status")?.asString != "not_ready"

            val feedResp = runCatching { withTimeout(REQUEST_TIMEOUT_MS) { api.threatIntelligenceStatus() } }.getOrNull()
            val feedUrlsCount = feedResp?.body()?.get("threat_urls_count")?.asInt ?: 0

            // 3. Invoke real backend multi-engine scan
            val scanInput = (targetInput ?: ScanInput(
                url = DEFAULT_AUDIT_PROBE_URL,
                source_channel = "deep_audit",
                metadata = mapOf("audit_mode" to "deep_neural_audit")
            )).let { base ->
                if (base.client_id.isNullOrBlank()) {
                    base.copy(client_id = clientIdProvider())
                } else {
                    base
                }
            }

            val scanResp = withTimeout(REQUEST_TIMEOUT_MS) { api.scan(scanInput) }
            val code = scanResp.code()
            if (code == 401 || code == 403) {
                return@withContext DeepAuditOutcome.AuthRequired(
                    httpCode = code,
                    message = "Session expired or rejected (HTTP $code). Please sign in again."
                )
            }
            if (!scanResp.isSuccessful || scanResp.body() == null) {
                return@withContext DeepAuditOutcome.Failed(
                    httpCode = code,
                    message = "Audit Failed (HTTP $code). Backend engines did not complete."
                )
            }

            val parsed = UnifiedScanResponseParser.parse(scanResp.body()!!)
            val status = if (parsed.skipped_engines > 0 || parsed.completed_engines < parsed.total_engines) {
                "partial_backend_scan"
            } else {
                "full_backend_scan"
            }
            val finalScan = parsed.copy(status = status)
            val completedNames = finalScan.results
                .filter { it.status == "success" }
                .joinToString(", ") { it.engine_name }
                .ifBlank { "${finalScan.completed_engines} engine(s)" }

            DeepAuditOutcome.Success(
                scanResponse = finalScan,
                enginesSummary = completedNames,
                feedUrlsCount = feedUrlsCount,
                backendReady = backendReady
            )
        } catch (e: Exception) {
            DeepAuditOutcome.Failed(
                httpCode = null,
                message = "Audit Failed: backend unavailable (${e.javaClass.simpleName})."
            )
        }
    }
}

