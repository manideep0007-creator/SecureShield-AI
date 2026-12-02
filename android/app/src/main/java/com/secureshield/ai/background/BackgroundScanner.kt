package com.secureshield.ai.background

import com.secureshield.ai.GmailFetchResult
import com.secureshield.ai.history.ScanHistoryRecord
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.UnifiedScanResponse

interface BackgroundDependencies {
    val isEnabled: Boolean
    val accountActive: Boolean
    fun updateLastCheck()
    suspend fun fetchUnreadMessages(): GmailFetchResult
    fun isProcessed(messageId: String): Boolean
    fun markProcessed(messageId: String)
    suspend fun scan(input: ScanInput): UnifiedScanResponse?
    suspend fun saveHistory(result: UnifiedScanResponse, source: String)
    fun notifyThreat(classification: String, score: Float, action: String, scanId: String)
    fun notifyScanResult(result: UnifiedScanResponse, target: String) {
        if (result.classification == "Phishing" || result.classification == "Malware") {
            notifyThreat(result.classification, result.risk_score, result.risk_assessment.recommended_action, result.scan_id)
        }
    }
}

object BackgroundScanner {
    suspend fun execute(deps: BackgroundDependencies): Boolean {
        if (!deps.isEnabled) return true
        deps.updateLastCheck()
        
        if (!deps.accountActive) return true
        
        val fetchResult = try {
            deps.fetchUnreadMessages()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            return false // Retry
        }

        if (fetchResult !is GmailFetchResult.Messages) {
            return true
        }

        for (email in fetchResult.emails) {
            if (deps.isProcessed(email.messageId)) continue
            
            try {
                val input = email.toScanInput()
                val result = deps.scan(input)
                val isIncompleteOrFailed = result == null ||
                    result.status == "failed_scan" ||
                    result.status == "local_heuristic_scan"
                if (!isIncompleteOrFailed && result != null) {
                    deps.saveHistory(result, "gmail")
                    deps.notifyScanResult(result, email.subject?.ifBlank { email.messageId } ?: email.messageId)
                    deps.markProcessed(email.messageId)
                }
                // null, failed, or offline-fallback result: do NOT mark processed or save as Safe — eligible for retry
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Scan/network failure: do NOT mark processed — eligible for retry
            }
        }
        return true
    }
}