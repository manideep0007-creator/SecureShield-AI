package com.secureshield.ai.network

import com.secureshield.ai.BuildConfig
import com.secureshield.ai.engine.OnDeviceHeuristicEngine
import com.google.gson.Gson
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.POST
import okhttp3.OkHttpClient
import okio.ByteString.Companion.toByteString
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

data class ScanInput(
    val text: String? = null,
    val url: String? = null,
    val sender_id: String? = null,
    val source_channel: String? = null,
    val file_name: String? = null,
    val file_bytes: String? = null,
    val image_bytes: String? = null,
    val metadata: Map<String, Any> = emptyMap(),
    val classification_profile: String? = null,
    val client_id: String? = null
)

data class EvidenceItem(
    val key: String,
    val value: Any?,
    val description: String?
)

data class RiskAssessment(
    val risk_score: Float,
    val classification: String,
    val confidence: Float,
    val contributing_engines: List<String>,
    val ignored_engines: List<String>,
    val flags: List<String>,
    val evidence: List<EvidenceItem>,
    val reasons: List<String>,
    val recommended_action: String
)

data class EngineResult(
    val engine_name: String,
    val risk_score: Float,
    val confidence: Float,
    val flags: List<String>,
    val evidence: List<EvidenceItem>,
    val status: String,
    val error_message: String?,
    val metadata: Map<String, Any>
)

data class UnifiedScanResponse(
    val scan_id: String,
    val status: String,
    val results: List<EngineResult>,
    val total_engines: Int,
    val completed_engines: Int,
    val skipped_engines: Int,
    val risk_assessment: RiskAssessment,
    val risk_score: Float,
    val classification: String,
    val warnings: List<String> = emptyList()
)

data class FeedbackRequest(
    val scan_id: String,
    val user_feedback: String,
    val classification_at_scan_time: String,
    val risk_score_at_scan_time: Float,
    val confidence_at_scan_time: Float,
    val source_type: String
)

data class FeedbackSubmissionResponse(
    val status: String?,
    val scan_id: String?,
    val timestamp: String?
)

data class BatchReputationRequest(
    val domains: List<String>,
    val client_version: String? = null
)

data class DomainReputationItem(
    val domain: String,
    val verdict: String,
    val risk_score: Float,
    val cache_ttl_seconds: Int,
    val source: String,
    val matched_domain: String? = null
)

data class BatchReputationResponse(
    val results: List<DomainReputationItem>,
    val generated_at: String,
    val feed_freshness: Map<String, Any> = emptyMap(),
    val degraded: Boolean = false
)

data class GmailPushStatusResponse(
    val pubsub_configured: Boolean = false,
    val fcm_configured: Boolean = false,
    val push_ready: Boolean = false,
    val topic_name: String? = null,
    val required_setup: List<String> = emptyList()
)

data class GmailPushRegisterRequest(
    val google_id_token: String,
    val gmail_profile_email: String,
    val fcm_token: String,
    val previous_fcm_token: String? = null,
    val watch_expiration_ms: Long = 0L,
    val history_id: String? = null
)

data class GmailPushRegisterResponse(
    val status: String? = null,
    val account_id: String? = null,
    val push_ready: Boolean = false
)

data class GmailPushUnregisterRequest(
    val account_id: String? = null,
    val fcm_token: String? = null
)

interface SecureShieldApi {
    @POST("/api/scan")
    suspend fun scan(@Body request: ScanInput): Response<JsonObject>

    @POST("/api/feedback")
    suspend fun sendFeedback(@Body request: FeedbackRequest): Response<FeedbackSubmissionResponse>

    @POST("/api/auth/register")
    suspend fun register(@Body request: com.secureshield.ai.auth.RegisterRequest): Response<com.secureshield.ai.auth.AuthResponse>

    @POST("/api/auth/login")
    suspend fun login(@Body request: com.secureshield.ai.auth.LoginRequest): Response<com.secureshield.ai.auth.AuthResponse>

    @POST("/api/auth/google")
    suspend fun googleAuth(@Body request: com.secureshield.ai.auth.GoogleAuthRequest): Response<com.secureshield.ai.auth.AuthResponse>

    @POST("/api/auth/logout")
    suspend fun logout(@retrofit2.http.Header("Authorization") token: String): Response<JsonObject>

    @retrofit2.http.GET("/health")
    suspend fun healthCheck(): Response<JsonObject>

    @retrofit2.http.GET("/api/ready")
    suspend fun readinessCheck(): Response<JsonObject>

    @retrofit2.http.GET("/api/threat-intelligence/status")
    suspend fun threatIntelligenceStatus(): Response<JsonObject>

    @retrofit2.http.GET("/api/auth/me")
    suspend fun getCurrentUser(): Response<JsonObject>

    @retrofit2.http.GET("/api/app/version")
    suspend fun getLatestAppVersion(): Response<JsonObject>

    @POST("/api/network/reputation/batch")
    suspend fun checkDomainReputationBatch(@Body request: BatchReputationRequest): Response<BatchReputationResponse>

    @retrofit2.http.GET("/api/gmail/push/status")
    suspend fun getGmailPushStatus(): Response<GmailPushStatusResponse>

    @POST("/api/gmail/push/register")
    suspend fun registerGmailPushDevice(@Body request: GmailPushRegisterRequest): Response<GmailPushRegisterResponse>

    @POST("/api/gmail/push/unregister")
    suspend fun unregisterGmailPushDevice(@Body request: GmailPushUnregisterRequest): Response<JsonObject>
}

class MalformedScanResponseException(message: String) : RuntimeException(message)

object UnifiedScanResponseParser {
    private val gson = Gson()

    fun parse(json: JsonObject): UnifiedScanResponse {
        requireString(json, "scan_id")
        requireString(json, "status")
        requireNumber(json, "total_engines")
        requireNumber(json, "completed_engines")
        requireNumber(json, "skipped_engines")
        requireNumber(json, "risk_score")
        requireString(json, "classification")

        val assessment = requireObject(json, "risk_assessment")
        requireNumber(assessment, "risk_score")
        requireString(assessment, "classification")
        requireNumber(assessment, "confidence")
        requireStringArray(assessment, "contributing_engines")
        requireStringArray(assessment, "ignored_engines")
        requireStringArray(assessment, "flags")
        requireEvidenceArray(assessment, "evidence")
        requireStringArray(assessment, "reasons")
        requireString(assessment, "recommended_action")

        requireArray(json, "results").forEach { resultElement ->
            val result = requireObject(resultElement, "result")
            requireString(result, "engine_name")
            requireNumber(result, "risk_score")
            requireNumber(result, "confidence")
            requireStringArray(result, "flags")
            requireEvidenceArray(result, "evidence")
            requireString(result, "status")
            if (result.has("error_message") && !result.get("error_message").isJsonNull) {
                requireString(result, "error_message")
            }
            requireObject(result, "metadata")
        }

        if (json.has("warnings") && !json.get("warnings").isJsonNull) {
            requireStringArray(json, "warnings")
        }

        return try {
            gson.fromJson(json, UnifiedScanResponse::class.java).let { parsed ->
                val warnings = if (json.has("warnings") && json.get("warnings").isJsonArray) {
                    json.getAsJsonArray("warnings").map { it.asString }
                } else {
                    emptyList()
                }
                parsed.copy(warnings = warnings)
            }
        } catch (error: JsonParseException) {
            throw MalformedScanResponseException("Response fields do not match the scan contract.")
        }
    }

    private fun requireObject(parent: JsonObject, name: String): JsonObject =
        requireElement(parent, name).takeIf(JsonElement::isJsonObject)?.asJsonObject
            ?: malformed("'$name' must be an object.")

    private fun requireObject(element: JsonElement, name: String): JsonObject =
        element.takeIf(JsonElement::isJsonObject)?.asJsonObject
            ?: malformed("$name must be an object.")

    private fun requireArray(parent: JsonObject, name: String): JsonArray =
        requireElement(parent, name).takeIf(JsonElement::isJsonArray)?.asJsonArray
            ?: malformed("'$name' must be an array.")

    private fun requireString(parent: JsonObject, name: String) {
        val value = requireElement(parent, name)
        if (!value.isJsonPrimitive || !value.asJsonPrimitive.isString) malformed("'$name' must be a string.")
    }

    private fun requireNumber(parent: JsonObject, name: String) {
        val value = requireElement(parent, name)
        if (!value.isJsonPrimitive || !value.asJsonPrimitive.isNumber) malformed("'$name' must be a number.")
    }

    private fun requireStringArray(parent: JsonObject, name: String) {
        requireArray(parent, name).forEach { value ->
            if (!value.isJsonPrimitive || !value.asJsonPrimitive.isString) malformed("'$name' must contain strings.")
        }
    }

    private fun requireEvidenceArray(parent: JsonObject, name: String) {
        requireArray(parent, name).forEach { item ->
            val evidence = requireObject(item, "evidence item")
            requireString(evidence, "key")
            requireString(evidence, "description")
            if (!evidence.has("value")) malformed("Evidence items must include 'value'.")
        }
    }

    private fun requireElement(parent: JsonObject, name: String): JsonElement =
        parent.get(name)?.takeUnless(JsonElement::isJsonNull)
            ?: malformed("Missing or null required field '$name'.")

    private fun malformed(message: String): Nothing = throw MalformedScanResponseException(message)
}

/**
 * Encodes a file payload for the scan API.
 *
 * JSON cannot carry raw bytes and the backend `file_bytes` field decodes strings as
 * base64, so every payload — text or binary — is base64-encoded here. Encoding the
 * bytes verbatim instead would corrupt any non-UTF-8 file (PE, PDF, ZIP, images) and
 * invalidate the SHA-256 the Malware engine sends to VirusTotal.
 *
 * okio's ByteString produces standard padded base64 with no line wrapping, so the
 * value stays a single JSON string token.
 */
fun fileBytesAsBackendJsonValue(bytes: ByteArray): String = bytes.toByteString().base64()

object ApiClient {
    @Volatile
    private var customBaseUrl: String? = null

    @Volatile
    var isServerAwake: Boolean = false

    @Volatile
    var authTokenProvider: (() -> String?)? = null

    val scanCoordinator = ScanRequestCoordinator()

    val baseUrl: String
        get() = customBaseUrl ?: BuildConfig.BASE_URL

    private val okHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val request = chain.request()
                val builder = request.newBuilder()
                val authToken = authTokenProvider?.invoke()
                if (!authToken.isNullOrBlank() && request.header("Authorization") == null) {
                    builder.header("Authorization", formatBearerHeader(authToken))
                }
                chain.proceed(builder.build())
            }
            .connectTimeout(60, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }

    @Volatile
    private var currentApi: SecureShieldApi? = null

    val api: SecureShieldApi
        get() = currentApi ?: synchronized(this) {
            currentApi ?: Retrofit.Builder()
                .baseUrl(baseUrl)
                .client(okHttpClient)
                .addConverterFactory(GsonConverterFactory.create())
                .build()
                .create(SecureShieldApi::class.java).also { currentApi = it }
        }

    fun setBaseUrl(url: String) {
        val trimmed = url.trim()
        val sanitized = if (!trimmed.endsWith("/")) "$trimmed/" else trimmed
        synchronized(this) {
            customBaseUrl = sanitized
            currentApi = null
            isServerAwake = false
        }
    }

    fun resetBaseUrl() {
        synchronized(this) {
            customBaseUrl = null
            currentApi = null
            isServerAwake = false
            scanCoordinator.reset()
        }
    }

    fun normalizeBaseUrl(url: String): String {
        val trimmed = url.trim()
        return if (!trimmed.endsWith("/")) "$trimmed/" else trimmed
    }

    internal const val COLD_START_TIMEOUT_MS = 60_000L
    internal const val WARM_HEALTH_TIMEOUT_MS = 10_000L
    internal const val WARM_SCAN_TIMEOUT_MS = 15_000L

    fun formatBearerHeader(token: String): String {
        val trimmed = token.trim()
        return if (trimmed.startsWith("Bearer ", ignoreCase = true)) {
            "Bearer ${trimmed.substring(7).trim()}"
        } else {
            "Bearer $trimmed"
        }
    }

    fun effectiveHealthTimeoutMs(): Long =
        if (isServerAwake) WARM_HEALTH_TIMEOUT_MS else COLD_START_TIMEOUT_MS

    fun effectiveScanTimeoutMs(): Long =
        if (isServerAwake) WARM_SCAN_TIMEOUT_MS else COLD_START_TIMEOUT_MS

    /**
     * Performs a lightweight backend availability check using the configured [baseUrl].
     */
    suspend fun checkHealth(): Boolean = withContext(Dispatchers.IO) {
        try {
            val response = withTimeout(effectiveHealthTimeoutMs()) {
                api.healthCheck()
            }
            val healthy = response.isSuccessful
            if (healthy) {
                isServerAwake = true
            }
            healthy
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Performs a resilient scan against the backend with explicit fallback handling (Phase 5).
     *
     * Clearly distinguishes:
     * - Full backend scan ("full_backend_scan")
     * - Partial backend scan ("partial_backend_scan")
     * - Local heuristic scan ("local_heuristic_scan" with degraded protection warning)
     * - Throws explicit ScanAuthException, ScanRateLimitException, ScanInvalidInputException on 401/403/429/422.
     */
    suspend fun scanWithFallback(input: ScanInput): UnifiedScanResponse = withContext(Dispatchers.IO) {
        val scanKey = scanCoordinator.buildKey(input)
        val cooldownSec = scanCoordinator.remainingCooldownSeconds()
        if (cooldownSec > 0) {
            throw ScanRateLimitException(
                "Cloud scanning temporarily limited. Retry available in $cooldownSec seconds.",
                cooldownSec
            )
        }
        try {
            scanCoordinator.deduplicate(scanKey) {
                val response = withTimeout(effectiveScanTimeoutMs()) {
                    api.scan(input)
                }
                val code = response.code()
                when {
                    response.isSuccessful && response.body() != null -> {
                        isServerAwake = true
                        scanCoordinator.recordSuccess()
                        val parsed = UnifiedScanResponseParser.parse(response.body()!!)
                        val determinedStatus = if (parsed.skipped_engines > 0 || parsed.completed_engines < parsed.total_engines) {
                            "partial_backend_scan"
                        } else {
                            "full_backend_scan"
                        }
                        parsed.copy(status = determinedStatus)
                    }
                    code == 401 || code == 403 -> {
                        throw ScanAuthException("Defense server rejected authorization credentials (HTTP $code).")
                    }
                    code == 429 -> {
                        val headerRetry = response.headers()["Retry-After"]?.toIntOrNull()
                        val waitSec = scanCoordinator.recordRateLimit(headerRetry)
                        throw ScanRateLimitException(
                            "Cloud scanning temporarily limited. Retry available in $waitSec seconds.",
                            waitSec
                        )
                    }
                    code == 400 || code == 422 -> {
                        throw ScanInvalidInputException("Defense server rejected scan payload as invalid (HTTP $code).")
                    }
                    else -> {
                        // Cloud 5xx or server gateway error -> degraded fallback
                        val fallback = OnDeviceHeuristicEngine.scan(input)
                        val warnings = fallback.warnings + listOf(
                            "[Degraded Protection] Some scanning engines could not complete verification. Offline protection remains active (HTTP $code)."
                        )
                        fallback.copy(
                            status = "local_heuristic_scan",
                            warnings = warnings
                        )
                    }
                }
            }
        } catch (e: ScanException) {
            throw e
        } catch (e: Exception) {
            // Network timeout / ConnectException / offline -> fallback with degraded protection
            val fallback = OnDeviceHeuristicEngine.scan(input)
            val warningMsg = if (e is kotlinx.coroutines.TimeoutCancellationException) {
                "[Degraded Protection] Connection to cloud defense backend timed out. Completed using on-device heuristics."
            } else {
                "[Degraded Protection] Cloud backend offline or unreachable. Completed using on-device heuristics."
            }
            return@withContext fallback.copy(
                status = "local_heuristic_scan",
                warnings = fallback.warnings + listOf(warningMsg)
            )
        }
    }

    /**
     * Pings /health if server hasn't been confirmed awake, displaying a waking state callback.
     */
    suspend fun wakeServerIfNeeded(onWaking: (() -> Unit)? = null): Boolean = withContext(Dispatchers.IO) {
        if (isServerAwake) return@withContext true
        try {
            onWaking?.invoke()
        } catch (_: Exception) {
        }
        checkHealth()
    }

    /**
     * Probes connectivity against a candidate URL without affecting the active [baseUrl].
     */
    suspend fun testConnection(candidateUrl: String): ProbeResult = withContext(Dispatchers.IO) {
        if (!ServerSettings.isValidServerUrl(candidateUrl)) {
            return@withContext ProbeResult.Failure("Invalid URL format. Must start with http:// or https://")
        }
        if (!ServerSettings.isEmulator() && ServerSettings.isEmulatorLoopbackUrl(candidateUrl)) {
            return@withContext ProbeResult.Failure("10.0.2.2 only works inside Android Emulator. On a physical phone, tap '☁️ Use Cloud Backend' or use your Wi-Fi LAN IP.")
        }
        val start = System.currentTimeMillis()
        try {
            val probeApi = createProbeApi(candidateUrl)
            val response = withTimeout(20000L) {
                probeApi.healthCheck()
            }
            val elapsed = System.currentTimeMillis() - start
            if (response.isSuccessful) {
                ProbeResult.Success(elapsed)
            } else {
                ProbeResult.Failure("Server responded with HTTP ${response.code()}")
            }
        } catch (e: Exception) {
            ProbeResult.Failure(e.localizedMessage ?: "Could not connect to server.")
        }
    }

    /**
     * Builds a throwaway API client for [url] without touching the shared instance.
     * Connectivity tests must not repoint live scans at an unverified server.
     */
    fun createProbeApi(url: String): SecureShieldApi = Retrofit.Builder()
        .baseUrl(normalizeBaseUrl(url))
        .client(probeOkHttpClient)
        .addConverterFactory(GsonConverterFactory.create())
        .build()
        .create(SecureShieldApi::class.java)

    private val probeOkHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .addInterceptor { chain ->
                val request = chain.request()
                val builder = request.newBuilder()
                val authToken = authTokenProvider?.invoke()
                if (!authToken.isNullOrBlank() && request.header("Authorization") == null) {
                    builder.header("Authorization", formatBearerHeader(authToken))
                }
                chain.proceed(builder.build())
            }
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .build()
    }
}

sealed class ProbeResult {
    data class Success(val latencyMs: Long) : ProbeResult()
    data class Failure(val message: String) : ProbeResult()
}

open class ScanException(message: String, val statusCode: Int? = null) : Exception(message)
class ScanAuthException(message: String = "Authentication or authorization failure.") : ScanException(message, 401)
class ScanRateLimitException(message: String = "Rate limit exceeded. Please retry later.", val retryAfterSeconds: Int = 60) : ScanException(message, 429)
class ScanInvalidInputException(message: String = "Invalid scan input payload.") : ScanException(message, 422)
