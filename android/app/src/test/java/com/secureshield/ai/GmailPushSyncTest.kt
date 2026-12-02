package com.secureshield.ai

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.WorkManagerTestInitHelper
import com.google.api.services.gmail.model.Message
import com.secureshield.ai.background.BackgroundProtectionManager
import com.secureshield.ai.background.GmailSyncStateStore
import com.secureshield.ai.background.SecureShieldFirebaseMessagingService
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.math.BigInteger

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class GmailPushSyncTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        val config = Configuration.Builder().build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
    }

    @Test
    fun watchRegistration_andDailyRenewal_andDisconnectStopWork() = runTest {
        val email = "watch-user@gmail.com"
        GmailSyncStateStore.setConnectedAccount(context, email)
        GmailSyncStateStore.setServerAccountId(context, email, "a".repeat(64))

        var watchCalls = 0
        var stopCalls = 0
        val fakeApi = object : GmailMessageApi {
            override fun listUnreadMessageIds(maxResults: Int) = emptyList<String>()
            override fun getMessage(messageId: String): Message? = null
            override fun getProfileEmail(): String = email
            override fun watchInbox(topicName: String): GmailWatchResult {
                watchCalls++
                assertEquals("projects/p/topics/gmail", topicName)
                return GmailWatchResult(
                    historyId = BigInteger.valueOf(9001L),
                    expirationMillis = System.currentTimeMillis() + 7L * 24L * 60L * 60L * 1000L
                )
            }
            override fun stopWatch(): Boolean {
                stopCalls++
                return true
            }
        }

        val scanner = GmailScanner(fakeApi)
        assertEquals(email, scanner.getProfileEmail())

        // 1. Initial registration saves historyId & expiration without triggering historical scan
        val first = scanner.ensureInboxWatch(context, email, "projects/p/topics/gmail")
        assertNotNull(first)
        assertEquals(1, watchCalls)
        assertEquals(BigInteger.valueOf(9001L), GmailSyncStateStore.getHistoryId(context, email))
        assertFalse(GmailSyncStateStore.needsWatchRenewal(context, email))

        // 2. Immediate second call skips renewal (already renewed < 24h ago)
        scanner.ensureInboxWatch(context, email, "projects/p/topics/gmail")
        assertEquals(1, watchCalls)

        // 3. After 24h, renewal is required
        val futureNow = System.currentTimeMillis() + GmailSyncStateStore.WATCH_RENEWAL_INTERVAL_MILLIS + 1000L
        assertTrue(GmailSyncStateStore.needsWatchRenewal(context, email, futureNow))

        // 4. Disconnection calls stopWatch and clears watch/pending/server-id state
        assertTrue(scanner.stopInboxWatch())
        assertEquals(1, stopCalls)
        GmailSyncStateStore.disconnectAccount(context, email)
        assertTrue(GmailSyncStateStore.isAccountDisconnected(context, email))
        assertEquals(0L, GmailSyncStateStore.getWatchExpirationMillis(context, email))
        assertNull(GmailSyncStateStore.getServerAccountId(context, email))
    }

    @Test
    fun fcmDataMessage_matchesOpaqueServerAccountId_andTokenRotationTracksPrevious() {
        val email = "fcm-user@gmail.com"
        val opaqueServerAccountId = "b".repeat(64)
        GmailSyncStateStore.setConnectedAccount(context, email)
        GmailSyncStateStore.setServerAccountId(context, email, opaqueServerAccountId)

        // Token rotation tracks previous token
        assertNull(GmailSyncStateStore.rotateFcmToken(context, "tok-1"))
        assertEquals("tok-1", GmailSyncStateStore.rotateFcmToken(context, "tok-2"))
        assertEquals("tok-2", GmailSyncStateStore.getFcmToken(context))

        val accepted = SecureShieldFirebaseMessagingService.handleDataPayload(
            context,
            mapOf(
                "type" to "gmail_history_sync",
                "event_id" to "evt-100",
                "account_id" to opaqueServerAccountId,
                "history_id" to "54321"
            )
        )
        assertTrue(accepted)
        assertTrue(GmailSyncStateStore.hasPendingPushEvent(context, email))

        val workInfos = WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork("ThreatAlertImmediateSync")
            .get()
        assertEquals(1, workInfos.size)
        assertTrue(workInfos[0].state == WorkInfo.State.ENQUEUED || workInfos[0].state == WorkInfo.State.RUNNING)

        // Mismatched opaque account_id must be ignored
        val rejected = SecureShieldFirebaseMessagingService.handleDataPayload(
            context,
            mapOf(
                "type" to "gmail_history_sync",
                "event_id" to "evt-101",
                "account_id" to "0".repeat(64),
                "history_id" to "54322"
            )
        )
        assertFalse(rejected)
    }

    @Test
    fun workManagerPeriodicFallback_andHonestUiStatus_continueToFunction() {
        BackgroundProtectionManager.setEnabled(context, true)
        val periodic = WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork("ThreatAlertWorker")
            .get()
        assertEquals(1, periodic.size)
        assertTrue(periodic[0].state == WorkInfo.State.ENQUEUED || periodic[0].state == WorkInfo.State.RUNNING)

        GmailPushConfig.updateFromBackendStatus(context, pushReady = false, topicName = null)
        assertFalse(GmailPushConfig.isPubSubPushConfigured(context))
        assertEquals(
            listOf(
                "Gmail Push: Not configured",
                "Fallback synchronization: Every 15 minutes"
            ),
            GmailPushConfig.uiStatusLines(context)
        )
    }
}
