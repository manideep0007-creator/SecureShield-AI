package com.secureshield.ai.accessibility

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import com.secureshield.ai.background.ProcessedMessageStore
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.ClientIdProvider
import com.secureshield.ai.network.ServerSettings
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.engine.OnDeviceHeuristicEngine
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.network.UnifiedScanResponseParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Universal, app-agnostic link threat detector AccessibilityService.
 * Listens to on-screen window changes across ANY app on the device without per-app special casing.
 */
class UniversalLinkGuardService : AccessibilityService() {

    internal var serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val lastWindowContentHashes = ConcurrentHashMap<Int, Int>()
    private val inFlightUrls = ConcurrentHashMap.newKeySet<String>()
    internal var rateLimiter = ScanRateLimiter(maxScansPerMinute = 10)
    internal var retryDelayMillis: Long = 3000L
    internal var apiOverride: com.secureshield.ai.network.SecureShieldApi? = null

    companion object {
        const val NOTIFICATION_CHANNEL_ID = "SS_ALERTS"
        private const val MAX_TRACKED_WINDOWS = 32
        private val THREAT_CATEGORIES = setOf("Suspicious", "Deceptive", "Phishing", "Malware")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return

        // 1. Strictly restrict to TYPE_WINDOW_CONTENT_CHANGED and TYPE_WINDOW_STATE_CHANGED
        val eventType = event.eventType
        if (eventType != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED &&
            eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            return
        }

        // 2. Check if user enabled the protection toggle in SecureShield
        if (!UniversalLinkGuardManager.isUserPreferenceEnabled(applicationContext)) {
            return
        }

        // 3. Skip events from SecureShield itself to avoid scan loops when showing alerts/history
        val sourcePackage = event.packageName?.toString() ?: "unknown"
        if (sourcePackage == packageName) {
            return
        }

        // 4. Retrieve active window root node (completely app-agnostic)
        val rootNode = rootInActiveWindow ?: event.source ?: return

        // 5. Walk tree and extract visible text (must run on the event thread;
        //    node trees are only valid during the callback).
        val visibleText = UniversalLinkExtractor.extractAllVisibleText(rootNode)
        if (visibleText.isBlank()) return

        // 6. Content-hash debounce: skip if text in this window is unchanged
        val contentHash = visibleText.hashCode()
        val windowId = event.windowId
        if (lastWindowContentHashes[windowId] == contentHash) {
            return
        }
        // Bound growth: window ids are recycled by the system and would otherwise
        // accumulate without limit. Clearing is safe; the URL cache still dedupes.
        if (lastWindowContentHashes.size >= MAX_TRACKED_WINDOWS && !lastWindowContentHashes.containsKey(windowId)) {
            lastWindowContentHashes.clear()
        }
        lastWindowContentHashes[windowId] = contentHash

        // 7. Regex extraction and every SharedPreferences read/write happen on the
        //    IO dispatcher below — this callback runs on the main thread and the
        //    store re-serializes up to 500 entries per mark, which risks ANRs.
        serviceScope.launch {
            processVisibleText(visibleText, sourcePackage)
        }
    }

    internal suspend fun processVisibleText(visibleText: String, sourcePackage: String) {
        val urls = UniversalLinkExtractor.extractUrlsFromText(visibleText)
        if (urls.isNotEmpty()) {
            android.util.Log.d("GuardianService", "Detected ${urls.size} URL(s) in active window of package: $sourcePackage")
            for (url in urls) {
                if (!inFlightUrls.add(url)) continue
                try {
                    // Short-TTL cache: skip if seen within ~10 minutes
                    if (ProcessedMessageStore.isUrlProcessed(applicationContext, url)) {
                        continue
                    }

                    // Hard rate-limit: drop excess scans rather than queuing
                    if (!rateLimiter.tryAcquire()) {
                        android.util.Log.w("GuardianService", "Rate limit exceeded. Dropping URL: $url")
                        continue
                    }

                    // Mark before scanning to prevent retry storms on failures
                    ProcessedMessageStore.markUrlProcessed(applicationContext, url)

                    android.util.Log.i("GuardianService", "Dispatching URL scan for: $url (Source: $sourcePackage)")
                    val input = ScanInput(
                        url = url,
                        source_channel = "guardian",
                        metadata = mapOf(
                            "source_package" to sourcePackage,
                            "detector" to "SecureShieldGuardianService"
                        )
                    )

                    // Check local reputation cache first so user-blocked or allowlisted domains
                    // are handled without unnecessary cloud scans.
                    val repStore = com.secureshield.ai.vpn.LocalReputationStore(applicationContext)
                    val cachedDomainRep = try {
                        com.secureshield.ai.vpn.DomainNormalizer.normalize(url)?.let { host ->
                            com.secureshield.ai.vpn.ReputationCacheManager(repStore).getCached(host)
                        }
                    } finally {
                        repStore.close()
                    }
                    val normalizedHost = com.secureshield.ai.vpn.DomainNormalizer.normalize(url)
                    if (normalizedHost != null && com.secureshield.ai.engine.OnDeviceHeuristicEngine.isTrustedDomain(normalizedHost)) {
                        if (cachedDomainRep != null && cachedDomainRep.source == "guardian_keep_safe") {
                            val cleanupStore = com.secureshield.ai.vpn.LocalReputationStore(applicationContext)
                            try {
                                cleanupStore.setUserAllowlisted(normalizedHost, true)
                            } finally {
                                cleanupStore.close()
                            }
                        }
                        continue
                    }
                    if (cachedDomainRep != null && cachedDomainRep.verdict == com.secureshield.ai.vpn.ReputationVerdict.BLOCK) {
                        val blockedVerdict = buildBlockedDomainVerdict(url, cachedDomainRep)
                        handleScanVerdict(blockedVerdict, sourcePackage, targetDisplay = url)
                        continue
                    }
                    if (cachedDomainRep != null &&
                        cachedDomainRep.verdict == com.secureshield.ai.vpn.ReputationVerdict.ALLOW &&
                        cachedDomainRep.userAllowlisted
                    ) {
                        continue
                    }

                    // Zero-delay pre-flight check: evaluate on-device immediately (<2ms)
                    val instantVerdict = OnDeviceHeuristicEngine.scan(input)
                    handleScanVerdict(instantVerdict, sourcePackage, targetDisplay = url)

                    val success = try {
                        scanAndReport(input, sourcePackage, targetDisplay = url)
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        android.util.Log.e("GuardianService", "Unhandled error during scan: ${e.message}", e)
                        false
                    }

                    if (!success) {
                        android.util.Log.w("GuardianService", "Scan failed for URL: $url. Unmarking to allow future scans.")
                        ProcessedMessageStore.unmarkUrl(applicationContext, url)
                    }
                } finally {
                    inFlightUrls.remove(url)
                }
            }
        } else {
            // Optional short suspicious text analysis when no URL is present
            val snippet = UniversalLinkExtractor.extractSuspiciousTextSnippet(visibleText)
            if (snippet != null) {
                // 1. Redact sensitive values (OTPs/long digits, passwords, tokens, phone numbers, emails)
                val sanitizedSnippet = UniversalLinkExtractor.sanitizeSnippet(snippet)

                // 2. If redaction removes more than half the snippet, skip the scan
                if (UniversalLinkExtractor.isMostlyRedacted(snippet, sanitizedSnippet)) {
                    android.util.Log.d("GuardianService", "Snippet mostly redacted (${snippet.length} chars). Skipping scan for privacy.")
                    return
                }

                val textKey = "text:${sanitizedSnippet.hashCode()}"
                if (!inFlightUrls.add(textKey)) return
                try {
                    if (ProcessedMessageStore.isUrlProcessed(applicationContext, textKey)) {
                        return
                    }
                    if (!rateLimiter.tryAcquire()) {
                        return
                    }
                    ProcessedMessageStore.markUrlProcessed(applicationContext, textKey)

                    android.util.Log.i("GuardianService", "Dispatching redacted text scan for snippet (Source: $sourcePackage)")
                    val input = ScanInput(
                        text = sanitizedSnippet,
                        source_channel = "guardian",
                        metadata = mapOf(
                            "source_package" to sourcePackage,
                            "detector" to "SecureShieldGuardianService"
                        )
                    )

                    // Zero-delay pre-flight check: evaluate on-device immediately (<2ms)
                    val instantVerdict = OnDeviceHeuristicEngine.scan(input)
                    handleScanVerdict(instantVerdict, sourcePackage, targetDisplay = sanitizedSnippet)

                    val success = try {
                        scanAndReport(input, sourcePackage, targetDisplay = sanitizedSnippet)
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        android.util.Log.e("GuardianService", "Unhandled error during scan: ${e.message}", e)
                        false
                    }

                    if (!success) {
                        android.util.Log.w("GuardianService", "Scan failed for textKey: $textKey. Unmarking to allow future scans.")
                        ProcessedMessageStore.unmarkUrl(applicationContext, textKey)
                    }
                } finally {
                    inFlightUrls.remove(textKey)
                }
            }
        }
    }

    override fun onInterrupt() {
        // Accessibility service interrupted by system
    }

    override fun onDestroy() {
        serviceScope.cancel()
        lastWindowContentHashes.clear()
        inFlightUrls.clear()
        super.onDestroy()
    }

    internal suspend fun scanAndReport(
        scanInput: ScanInput,
        sourcePackage: String,
        targetDisplay: String
    ): Boolean {
        try {
            ServerSettings.init(applicationContext)
        } catch (_: Exception) {
            // Best effort settings init
        }

        val api = apiOverride ?: ApiClient.api
        val resolvedInput = if (scanInput.client_id.isNullOrBlank()) {
            scanInput.copy(client_id = ClientIdProvider.getClientId(applicationContext))
        } else {
            scanInput
        }

        // 1. Initial attempt
        val firstOutcome = executeSingleScan(api, resolvedInput, sourcePackage, targetDisplay)
        if (firstOutcome is ScanAttemptOutcome.Success) {
            return true
        }

        // Do not retry on 4xx client errors or non-retryable failures
        if (firstOutcome is ScanAttemptOutcome.NonRetryableFailure) {
            android.util.Log.w("GuardianService", "Scan failed non-retryably for $targetDisplay: ${firstOutcome.reason}")
            return false
        }

        // 2. Retryable failure (5xx or connection/timeout) - backoff before retry
        val retryReason = (firstOutcome as? ScanAttemptOutcome.RetryableFailure)?.reason ?: "unknown"
        android.util.Log.w("GuardianService", "Scan attempt 1 failed ($retryReason) for $targetDisplay. Backing off for ${retryDelayMillis}ms before retry...")

        if (retryDelayMillis > 0) {
            delay(retryDelayMillis)
        }

        // Keep existing rate limiter in force across retries
        if (!rateLimiter.tryAcquire()) {
            android.util.Log.w("GuardianService", "Rate limiter blocked retry scan for $targetDisplay")
            return false
        }

        // 3. Retry attempt
        val retryOutcome = executeSingleScan(api, resolvedInput, sourcePackage, targetDisplay)
        return if (retryOutcome is ScanAttemptOutcome.Success) {
            android.util.Log.i("GuardianService", "Retry scan succeeded for: $targetDisplay")
            true
        } else {
            val failureReason = when (retryOutcome) {
                is ScanAttemptOutcome.RetryableFailure -> retryOutcome.reason
                is ScanAttemptOutcome.NonRetryableFailure -> retryOutcome.reason
                else -> "unknown"
            }
            android.util.Log.w("GuardianService", "Retry scan failed for $targetDisplay: $failureReason")
            false
        }
    }

    private suspend fun persistAndNotifyVerdict(
        scanResult: UnifiedScanResponse,
        sourcePackage: String,
        targetDisplay: String
    ) {
        try {
            val repo = ScanHistoryRepository(applicationContext)
            repo.saveCompletedScan(scanResult, "accessibility_guard")
            repo.close()
            sendBroadcast(Intent("com.secureshield.ai.ACTION_TELEMETRY_UPDATED").setPackage(packageName))
        } catch (e: Exception) {
            android.util.Log.e("GuardianService", "Failed to save scan history: ${e.message}")
        }
        try {
            handleScanVerdict(scanResult, sourcePackage, targetDisplay)
        } catch (e: Exception) {
            android.util.Log.e("GuardianService", "Failed to handle scan verdict: ${e.message}")
        }
    }

    private suspend fun executeSingleScan(
        api: com.secureshield.ai.network.SecureShieldApi,
        scanInput: ScanInput,
        sourcePackage: String,
        targetDisplay: String
    ): ScanAttemptOutcome {
        return try {
            val response = api.scan(scanInput)
            if (response.isSuccessful) {
                val body = response.body()
                if (body == null) {
                    ScanAttemptOutcome.NonRetryableFailure("Null response body")
                } else {
                    try {
                        val scanResult = UnifiedScanResponseParser.parse(body)
                        persistAndNotifyVerdict(scanResult, sourcePackage, targetDisplay)
                        ScanAttemptOutcome.Success
                    } catch (e: Exception) {
                        ScanAttemptOutcome.NonRetryableFailure("Malformed scan response: ${e.message}")
                    }
                }
            } else {
                val code = response.code()
                if (code in 400..499) {
                    ScanAttemptOutcome.NonRetryableFailure("HTTP $code")
                } else {
                    ScanAttemptOutcome.RetryableFailure("HTTP $code")
                }
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            ScanAttemptOutcome.RetryableFailure("Connection failure: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private sealed class ScanAttemptOutcome {
        object Success : ScanAttemptOutcome()
        data class RetryableFailure(val reason: String?) : ScanAttemptOutcome()
        data class NonRetryableFailure(val reason: String?) : ScanAttemptOutcome()
    }

    private fun buildBlockedDomainVerdict(
        url: String,
        entry: com.secureshield.ai.vpn.ReputationEntry
    ): UnifiedScanResponse {
        val isUserBlocked = entry.source == "guardian_keep_safe"
        val classification = if (isUserBlocked) "Blocked" else "Deceptive"
        val effectiveScore = if (entry.riskScore in 0f..100f) {
            entry.riskScore
        } else if (isUserBlocked) {
            0f
        } else {
            75f
        }
        val flags = if (isUserBlocked) listOf("user_blocked_domain") else listOf("cached_block_entry")
        val reason = entry.reason.ifBlank {
            if (isUserBlocked) {
                "Domain (${entry.domain}) was previously blocked via Guardian Keep Safe."
            } else {
                "Domain (${entry.domain}) is blocked by local threat reputation."
            }
        }
        val assessment = com.secureshield.ai.network.RiskAssessment(
            risk_score = effectiveScore,
            classification = classification,
            confidence = 0.90f,
            contributing_engines = listOf("local_reputation_store"),
            ignored_engines = emptyList(),
            flags = flags,
            evidence = emptyList(),
            reasons = listOf(reason),
            recommended_action = "Avoid opening $url. Domain is currently blocked by SecureShield."
        )
        return UnifiedScanResponse(
            scan_id = "local-block-${java.util.UUID.randomUUID()}",
            status = "local_reputation_block",
            results = emptyList(),
            total_engines = 1,
            completed_engines = 1,
            skipped_engines = 0,
            risk_assessment = assessment,
            risk_score = effectiveScore,
            classification = classification,
            warnings = emptyList()
        )
    }

    private fun handleScanVerdict(result: UnifiedScanResponse, sourcePackage: String, targetDisplay: String) {
        android.util.Log.i(
            "GuardianService",
            "Evaluating smart alert policy for: ${result.classification} (Score: ${result.risk_score})"
        )

        // Delegate to centralized SmartNotificationManager for policy evaluation,
        // persistent deduplication, and alert cooldown enforcement.
        com.secureshield.ai.notification.SmartNotificationManager.handleScanVerdict(
            applicationContext,
            result,
            sourcePackage,
            targetDisplay
        )
    }
}

