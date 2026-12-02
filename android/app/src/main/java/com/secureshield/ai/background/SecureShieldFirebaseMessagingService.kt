package com.secureshield.ai.background

import android.content.Context
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.secureshield.ai.GmailPushConfig
import com.secureshield.ai.GmailScanner
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.GmailPushRegisterRequest
import com.secureshield.ai.network.ServerSettings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Receives data-only FCM wake-up events triggered by verified Gmail Cloud Pub/Sub
 * notifications. Never expects email subjects, bodies, or credentials in push payloads.
 */
class SecureShieldFirebaseMessagingService : FirebaseMessagingService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    override fun onNewToken(token: String) {
        super.onNewToken(token)
        val previousToken = GmailSyncStateStore.rotateFcmToken(applicationContext, token)
        val account = GoogleSignIn.getLastSignedInAccount(applicationContext)
        val email = account?.email
        val idToken = account?.idToken
        if (!email.isNullOrBlank() &&
            !idToken.isNullOrBlank() &&
            !GmailSyncStateStore.isAccountDisconnected(applicationContext, email) &&
            GmailPushConfig.isPubSubPushConfigured(applicationContext)
        ) {
            serviceScope.launch {
                runCatching {
                    ServerSettings.init(applicationContext)
                    val profileEmail = GmailScanner(applicationContext, account).getProfileEmail() ?: email
                    val resp = ApiClient.api.registerGmailPushDevice(
                        GmailPushRegisterRequest(
                            google_id_token = idToken,
                            gmail_profile_email = profileEmail,
                            fcm_token = token,
                            previous_fcm_token = previousToken,
                            watch_expiration_ms = GmailSyncStateStore.getWatchExpirationMillis(applicationContext, email),
                            history_id = GmailSyncStateStore.getHistoryId(applicationContext, email)?.toString()
                        )
                    )
                    resp.body()?.account_id?.let { serverAccountId ->
                        GmailSyncStateStore.setServerAccountId(applicationContext, email, serverAccountId)
                    }
                }
            }
        }
    }

    override fun onMessageReceived(remoteMessage: RemoteMessage) {
        super.onMessageReceived(remoteMessage)
        handleDataPayload(applicationContext, remoteMessage.data)
    }

    companion object {
        internal fun handleDataPayload(context: Context, data: Map<String, String>): Boolean {
            if (data["type"] != "gmail_history_sync") return false
            val accountId = (data["account_id"] ?: data["account_hash"])?.trim()?.lowercase().orEmpty()
            val eventId = data["event_id"]?.trim().orEmpty()
            val historyId = data["history_id"]?.trim()
            if (accountId.isBlank() || eventId.isBlank()) return false

            val connectedEmail = GmailSyncStateStore.getConnectedAccount(context)
                ?: GoogleSignIn.getLastSignedInAccount(context)?.email
            if (connectedEmail.isNullOrBlank() || GmailSyncStateStore.isAccountDisconnected(context, connectedEmail)) {
                return false
            }
            val expectedServerId = GmailSyncStateStore.getServerAccountId(context, connectedEmail)
            if (expectedServerId.isNullOrBlank() || expectedServerId != accountId) {
                return false
            }

            GmailSyncStateStore.savePendingPushEvent(context, expectedServerId, eventId, historyId)
            BackgroundProtectionManager.triggerImmediateGmailSync(context)
            return true
        }
    }
}
