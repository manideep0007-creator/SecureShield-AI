package com.secureshield.ai.audit

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.google.gson.JsonParser
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.BatchReputationRequest
import com.secureshield.ai.network.BatchReputationResponse
import com.secureshield.ai.network.FeedbackRequest
import com.secureshield.ai.network.FeedbackSubmissionResponse
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.SecureShieldApi
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import retrofit2.Response
import java.io.IOException
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
class DeepNeuralAuditManagerTest {

    private lateinit var repo: ScanHistoryRepository

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        repo = ScanHistoryRepository(context, "test_audit_${System.nanoTime()}.db")
    }

    @After
    fun tearDown() {
        repo.close()
    }

    private fun scanJson(
        scanId: String = UUID.randomUUID().toString(),
        classification: String,
        riskScore: Float,
        engineName: String = "url_engine",
        flags: List<String> = emptyList()
    ): String {
        val flagsJson = flags.joinToString(",") { "\"$it\"" }
        return """
            {
              "scan_id": "$scanId",
              "status": "completed",
              "total_engines": 2,
              "completed_engines": 2,
              "skipped_engines": 0,
              "risk_score": $riskScore,
              "classification": "$classification",
              "results": [
                {
                  "engine_name": "$engineName",
                  "risk_score": $riskScore,
                  "confidence": 0.92,
                  "flags": [$flagsJson],
                  "evidence": [{"key": "check", "value": "evaluated", "description": "Engine evaluation"}],
                  "status": "success",
                  "error_message": null,
                  "metadata": {}
                }
              ],
              "risk_assessment": {
                "risk_score": $riskScore,
                "classification": "$classification",
                "confidence": 0.92,
                "contributing_engines": ["$engineName"],
                "ignored_engines": [],
                "flags": [$flagsJson],
                "evidence": [{"key": "check", "value": "evaluated", "description": "Engine evaluation"}],
                "reasons": ["$classification verdict from backend engine"],
                "recommended_action": "Follow standard security guidance."
              }
            }
        """.trimIndent()
    }

    private fun buildFakeApi(
        meResponse: () -> Response<com.google.gson.JsonObject>,
        scanResponse: (ScanInput) -> Response<com.google.gson.JsonObject>
    ): SecureShieldApi = object : SecureShieldApi {
        override suspend fun scan(request: ScanInput) = scanResponse(request)
        override suspend fun sendFeedback(request: FeedbackRequest): Response<FeedbackSubmissionResponse> =
            throw UnsupportedOperationException()
        override suspend fun register(request: com.secureshield.ai.auth.RegisterRequest) =
            throw UnsupportedOperationException()
        override suspend fun login(request: com.secureshield.ai.auth.LoginRequest) =
            throw UnsupportedOperationException()
        override suspend fun googleAuth(request: com.secureshield.ai.auth.GoogleAuthRequest) =
            throw UnsupportedOperationException()
        override suspend fun logout(token: String) = throw UnsupportedOperationException()
        override suspend fun healthCheck() = throw UnsupportedOperationException()
        override suspend fun readinessCheck() = Response.success(
            JsonParser.parseString("""{"status":"ready","initialized":true}""").asJsonObject
        )
        override suspend fun threatIntelligenceStatus() = Response.success(
            JsonParser.parseString("""{"threat_urls_count":42,"status":"ready"}""").asJsonObject
        )
        override suspend fun getCurrentUser() = meResponse()
        override suspend fun checkDomainReputationBatch(request: BatchReputationRequest): Response<BatchReputationResponse> =
            throw UnsupportedOperationException()
    }

    @Test
    fun scenario1_emptyClipboard_usesExampleComBackendProbe() = runBlocking {
        var capturedInput: ScanInput? = null
        val manager = DeepNeuralAuditManager(
            apiProvider = {
                buildFakeApi(
                    meResponse = { Response.success(JsonParser.parseString("""{"user_id":"usr_1"}""").asJsonObject) },
                    scanResponse = { req ->
                        capturedInput = req
                        Response.success(
                            JsonParser.parseString(
                                scanJson(classification = "Safe", riskScore = 0.0f)
                            ).asJsonObject
                        )
                    }
                )
            },
            tokenProvider = { "ss_token_valid_123" },
            clientIdProvider = { "client_1" }
        )

        val outcome = manager.runAudit(targetInput = null)
        assertTrue(outcome is DeepAuditOutcome.Success)
        assertEquals(DeepNeuralAuditManager.DEFAULT_AUDIT_PROBE_URL, capturedInput?.url)
        assertEquals("Safe", (outcome as DeepAuditOutcome.Success).scanResponse.classification)
    }

    @Test
    fun scenario2and3_benignAndMaliciousFixtures_updateRealCounters() = runBlocking {
        val manager = DeepNeuralAuditManager(
            apiProvider = {
                buildFakeApi(
                    meResponse = { Response.success(JsonParser.parseString("""{"user_id":"usr_1"}""").asJsonObject) },
                    scanResponse = { req ->
                        val isMalicious = req.url?.contains("secure-login-verify.xyz") == true
                        val json = if (isMalicious) {
                            scanJson(classification = "Phishing", riskScore = 88.0f, flags = listOf("suspicious_tld", "ip_based_host"))
                        } else {
                            scanJson(classification = "Safe", riskScore = 5.0f, engineName = "nlp_engine")
                        }
                        Response.success(JsonParser.parseString(json).asJsonObject)
                    }
                )
            },
            tokenProvider = { "ss_token_valid_123" },
            clientIdProvider = { "client_1" }
        )

        val benign = manager.runAudit(ScanInput(text = "Hello, meeting at 3pm")) as DeepAuditOutcome.Success
        assertEquals("Safe", benign.scanResponse.classification)
        assertTrue(repo.saveCompletedScan(benign.scanResponse, "manual"))
        assertEquals(1, repo.getStats().totalScans)
        assertEquals(0, repo.getStats().threatScans)

        val malicious = manager.runAudit(
            ScanInput(url = "http://192.168.1.1@secure-login-verify.xyz/account")
        ) as DeepAuditOutcome.Success
        assertEquals("Phishing", malicious.scanResponse.classification)
        assertTrue(repo.saveCompletedScan(malicious.scanResponse, "manual"))
        assertEquals(2, repo.getStats().totalScans)
        assertEquals(1, repo.getStats().threatScans)
    }

    @Test
    fun scenario4_http401_returnsAuthRequiredWithoutCounterIncrement() = runBlocking {
        val manager = DeepNeuralAuditManager(
            apiProvider = {
                buildFakeApi(
                    meResponse = {
                        Response.error(401, """{"detail":"Invalid token"}""".toResponseBody("application/json".toMediaType()))
                    },
                    scanResponse = { throw AssertionError("scan must not be called when /me returns 401") }
                )
            },
            tokenProvider = { "expired_token" },
            clientIdProvider = { "client_1" }
        )

        val outcome = manager.runAudit()
        assertTrue(outcome is DeepAuditOutcome.AuthRequired)
        assertEquals(401, (outcome as DeepAuditOutcome.AuthRequired).httpCode)
        assertEquals(0, repo.getStats().totalScans)
        assertEquals(0, repo.getStats().threatScans)
    }

    @Test
    fun scenario5and6_http500AndUnavailable_returnFailedWithoutFabrication() = runBlocking {
        val manager500 = DeepNeuralAuditManager(
            apiProvider = {
                buildFakeApi(
                    meResponse = { Response.success(JsonParser.parseString("""{"user_id":"usr_1"}""").asJsonObject) },
                    scanResponse = {
                        Response.error(500, """{"detail":"Internal error"}""".toResponseBody("application/json".toMediaType()))
                    }
                )
            },
            tokenProvider = { "valid_token" },
            clientIdProvider = { "client_1" }
        )
        val outcome500 = manager500.runAudit()
        assertTrue(outcome500 is DeepAuditOutcome.Failed)
        assertEquals(500, (outcome500 as DeepAuditOutcome.Failed).httpCode)

        val managerOffline = DeepNeuralAuditManager(
            apiProvider = {
                buildFakeApi(
                    meResponse = { throw IOException("network unreachable") },
                    scanResponse = { throw IOException("network unreachable") }
                )
            },
            tokenProvider = { "valid_token" },
            clientIdProvider = { "client_1" }
        )
        val outcomeOffline = managerOffline.runAudit()
        assertTrue(outcomeOffline is DeepAuditOutcome.Failed)
        assertTrue((outcomeOffline as DeepAuditOutcome.Failed).message.contains("unavailable"))
        assertEquals(0, repo.getStats().totalScans)
        assertEquals(0, repo.getStats().threatScans)
    }

    @Test
    fun scenario7and8_repeatedAuditsAndAuthRecovery() = runBlocking {
        var currentToken: String? = "expired_token"
        val manager = DeepNeuralAuditManager(
            apiProvider = {
                buildFakeApi(
                    meResponse = {
                        if (currentToken == "valid_relogin_token") {
                            Response.success(JsonParser.parseString("""{"user_id":"usr_1"}""").asJsonObject)
                        } else {
                            Response.error(401, """{"detail":"Expired"}""".toResponseBody("application/json".toMediaType()))
                        }
                    },
                    scanResponse = {
                        Response.success(
                            JsonParser.parseString(
                                scanJson(classification = "Safe", riskScore = 2.0f)
                            ).asJsonObject
                        )
                    }
                )
            },
            tokenProvider = { currentToken },
            clientIdProvider = { "client_1" }
        )

        assertTrue(manager.runAudit() is DeepAuditOutcome.AuthRequired)
        assertEquals(0, repo.getStats().totalScans)

        currentToken = "valid_relogin_token"
        val first = manager.runAudit() as DeepAuditOutcome.Success
        assertTrue(repo.saveCompletedScan(first.scanResponse, "manual"))
        val second = manager.runAudit() as DeepAuditOutcome.Success
        assertTrue(repo.saveCompletedScan(second.scanResponse, "manual"))
        assertEquals(2, repo.getStats().totalScans)
        assertEquals(0, repo.getStats().threatScans)
    }

    @Test
    fun securityStatusPolicy_neverClaimsFullyProtectedWithoutAuthBackendAndModules() {
        val unauth = SecurityStatusPolicy.evaluate(
            SecurityStatusInput(
                isAuthenticated = false,
                authRejected = false,
                auditState = AuditExecutionState.IDLE,
                latestThreatDetected = false,
                backendReachable = true,
                guardianActive = true,
                guardianSetupRequired = false,
                vpnActive = false
            )
        )
        assertEquals("AUTHENTICATION REQUIRED", unauth.title)

        val failedAudit = SecurityStatusPolicy.evaluate(
            SecurityStatusInput(
                isAuthenticated = true,
                authRejected = false,
                auditState = AuditExecutionState.FAILED,
                latestThreatDetected = false,
                backendReachable = false,
                guardianActive = true,
                guardianSetupRequired = false,
                vpnActive = false
            )
        )
        assertEquals("AUDIT FAILED", failedAudit.title)

        val protectedStatus = SecurityStatusPolicy.evaluate(
            SecurityStatusInput(
                isAuthenticated = true,
                authRejected = false,
                auditState = AuditExecutionState.COMPLETED,
                latestThreatDetected = false,
                backendReachable = true,
                guardianActive = true,
                guardianSetupRequired = false,
                vpnActive = true
            )
        )
        assertEquals("PROTECTED", protectedStatus.title)
    }
}
