package com.secureshield.ai.background

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.android.gms.common.api.Scope
import com.google.api.services.gmail.GmailScopes
import com.secureshield.ai.GmailFetchResult
import com.secureshield.ai.GmailScanner
import com.secureshield.ai.MainActivity
import com.secureshield.ai.R
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.ClientIdProvider
import com.secureshield.ai.network.ServerSettings
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.network.UnifiedScanResponseParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class ThreatAlertWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        ServerSettings.init(applicationContext)
        val success = BackgroundScanner.execute(object : BackgroundDependencies {
            override val isEnabled: Boolean
                get() = BackgroundProtectionManager.isEnabled(applicationContext)
            
            override val accountActive: Boolean
                get() {
                    val account = GoogleSignIn.getLastSignedInAccount(applicationContext)
                    return account != null && GoogleSignIn.hasPermissions(account, Scope(GmailScopes.GMAIL_READONLY))
                }

            override fun updateLastCheck() {
                BackgroundProtectionManager.updateLastCheck(applicationContext)
            }

            override suspend fun fetchUnreadMessages(): GmailFetchResult {
                val account = GoogleSignIn.getLastSignedInAccount(applicationContext) ?: throw Exception("No account")
                return GmailScanner(applicationContext, account).fetchUnreadMessages()
            }

            override fun isProcessed(messageId: String): Boolean =
                ProcessedMessageStore.isProcessed(applicationContext, messageId)

            override fun markProcessed(messageId: String) {
                ProcessedMessageStore.markProcessed(applicationContext, messageId)
            }

            override suspend fun scan(input: ScanInput): UnifiedScanResponse? {
                val resolvedInput = if (input.client_id.isNullOrBlank()) {
                    input.copy(client_id = ClientIdProvider.getClientId(applicationContext))
                } else {
                    input
                }
                return ApiClient.scanWithFallback(resolvedInput)
            }

            override suspend fun saveHistory(result: UnifiedScanResponse, source: String) {
                val repo = ScanHistoryRepository(applicationContext)
                repo.saveCompletedScan(result, source)
                repo.close()
            }

            override fun notifyThreat(classification: String, score: Float, action: String, scanId: String) {
                val syntheticResponse = UnifiedScanResponse(
                    scan_id = scanId,
                    status = "completed",
                    results = emptyList(),
                    total_engines = 1,
                    completed_engines = 1,
                    skipped_engines = 0,
                    risk_assessment = com.secureshield.ai.network.RiskAssessment(
                        risk_score = score,
                        classification = classification,
                        confidence = 0.85f,
                        contributing_engines = listOf("gmail_background_scanner"),
                        ignored_engines = emptyList(),
                        flags = listOf("background_threat_alert"),
                        evidence = emptyList(),
                        reasons = listOf(action),
                        recommended_action = action
                    ),
                    risk_score = score,
                    classification = classification,
                    warnings = emptyList()
                )
                com.secureshield.ai.notification.SmartNotificationManager.handleScanVerdict(
                    applicationContext,
                    syntheticResponse,
                    "com.google.android.gm",
                    scanId
                )
            }

            override fun notifyScanResult(result: UnifiedScanResponse, target: String) {
                com.secureshield.ai.notification.SmartNotificationManager.handleScanVerdict(
                    applicationContext,
                    result,
                    "com.google.android.gm",
                    target
                )
            }
        })

        if (success) Result.success() else Result.retry()
    }
}