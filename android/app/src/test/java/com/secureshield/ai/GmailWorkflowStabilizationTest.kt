package com.secureshield.ai

import android.app.Application
import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.google.api.services.gmail.model.Message
import com.google.api.services.gmail.model.MessagePart
import com.google.api.services.gmail.model.MessagePartBody
import com.google.api.services.gmail.model.MessagePartHeader
import com.secureshield.ai.background.BackgroundDependencies
import com.secureshield.ai.background.BackgroundScanner
import com.secureshield.ai.background.GmailSyncStateStore
import com.secureshield.ai.history.ScanHistoryDatabase
import com.secureshield.ai.history.ScanHistoryFilter
import com.secureshield.ai.history.ScanHistoryRecord
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.EvidenceItem
import com.secureshield.ai.network.RiskAssessment
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.notification.SmartNotificationManager
import com.secureshield.ai.ui.UserScanExplanationFormatter
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.IOException
import java.math.BigInteger
import java.util.Base64
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class GmailWorkflowStabilizationTest {

    private lateinit var context: Context
    private lateinit var dbName: String
    private lateinit var repo: ScanHistoryRepository

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        dbName = "t.db"
        context.getDatabasePath(dbName).parentFile?.mkdirs()
        repo = ScanHistoryRepository(context, dbName)
        SmartNotificationManager.resetCooldownState(context)
        val app = context as Application
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancelAll()
    }

    @After
    fun tearDown() {
        repo.close()
        context.deleteDatabase(dbName)
        SmartNotificationManager.resetCooldownState(context)
    }

    private fun buildMessage(
        id: String,
        sender: String = "alert@example.org",
        subject: String = "Account Update",
        body: String = "Review https://verify.example.org/login",
        labels: List<String> = listOf("INBOX"),
        internalDate: Long = 1764680000000L
    ): Message = Message()
        .setId(id)
        .setLabelIds(labels)
        .setInternalDate(internalDate)
        .setPayload(
            MessagePart()
                .setMimeType("text/plain")
                .setHeaders(
                    listOf(
                        MessagePartHeader().setName("From").setValue(sender),
                        MessagePartHeader().setName("Subject").setValue(subject)
                    )
                )
                .setBody(MessagePartBody().setData(Base64.getUrlEncoder().withoutPadding().encodeToString(body.toByteArray())))
        )

    private fun buildScanResponse(
        scanId: String = UUID.randomUUID().toString(),
        classification: String,
        score: Float,
        status: String = "completed",
        reasons: List<String> = listOf("Suspicious link detected")
    ): UnifiedScanResponse = UnifiedScanResponse(
        scan_id = scanId,
        status = status,
        results = emptyList(),
        total_engines = 4,
        completed_engines = 4,
        skipped_engines = 0,
        risk_assessment = RiskAssessment(
            risk_score = score,
            classification = classification,
            confidence = 0.88f,
            contributing_engines = listOf("url_engine", "nlp_engine"),
            ignored_engines = emptyList(),
            flags = listOf("suspicious_url"),
            evidence = listOf(EvidenceItem("url", "https://verify.example.org", "Suspicious domain")),
            reasons = reasons,
            recommended_action = "Do not click the link or provide personal information."
        ),
        risk_score = score,
        classification = classification,
        warnings = emptyList()
    )

    @Test
    fun incrementalSync_scansNewInboxMessagesAndSkipsHistoricalAndSent() = runTest {
        val accountEmail = "user@gmail.com"
        GmailSyncStateStore.setConnectedAccount(context, accountEmail)

        val baselineMsg = buildMessage("hist-1", subject = "Old welcome")
        val newInboxMsg = buildMessage("new-2", subject = "New alert")
        val sentMsg = buildMessage("sent-3", subject = "My sent mail", labels = listOf("SENT"))

        val fakeApi = object : GmailMessageApi {
            var historyCalled = false
            override fun listUnreadMessageIds(maxResults: Int) = listOf("hist-1")
            override fun listInboxMessageIds(maxResults: Int) = listOf("hist-1")
            override fun getProfileHistoryId() = BigInteger.valueOf(100L)
            override fun listHistoryAddedInboxMessageIds(startHistoryId: BigInteger): GmailHistorySyncResult {
                historyCalled = true
                return if (startHistoryId == BigInteger.valueOf(100L)) {
                    GmailHistorySyncResult(
                        addedMessageIds = listOf("new-2", "sent-3"),
                        latestHistoryId = BigInteger.valueOf(125L)
                    )
                } else {
                    GmailHistorySyncResult(
                        addedMessageIds = emptyList(),
                        latestHistoryId = startHistoryId
                    )
                }
            }
            override fun getMessage(messageId: String): Message? = when (messageId) {
                "hist-1" -> baselineMsg
                "new-2" -> newInboxMsg
                "sent-3" -> sentMsg
                else -> null
            }
        }

        val scanner = GmailScanner(fakeApi)

        // 1. Initial baseline sync
        val first = scanner.fetchNewInboxMessages(context, accountEmail) as GmailFetchResult.Messages
        assertEquals(listOf("hist-1"), first.emails.map { it.messageId })
        assertFalse(fakeApi.historyCalled)
        GmailSyncStateStore.markMessageProcessed(context, accountEmail, "hist-1")

        // 2. Subsequent incremental sync via history.list skips historical & SENT messages
        val second = scanner.fetchNewInboxMessages(context, accountEmail) as GmailFetchResult.Messages
        assertTrue(fakeApi.historyCalled)
        assertEquals(listOf("new-2"), second.emails.map { it.messageId })
        // Cursor must remain at 100L until "new-2" is marked processed
        assertEquals(BigInteger.valueOf(100L), GmailSyncStateStore.getHistoryId(context, accountEmail))
        GmailSyncStateStore.markMessageProcessed(context, accountEmail, "new-2")
        assertEquals(BigInteger.valueOf(125L), GmailSyncStateStore.getHistoryId(context, accountEmail))

        // 3. Duplicate message IDs are not returned again
        val third = scanner.fetchNewInboxMessages(context, accountEmail)
        assertEquals(GmailFetchResult.NoUnreadMessages, third)
    }

    @Test
    fun safeEmail_producesNoNotificationAndNoThreatCounterIncrease() = runTest {
        val safeResult = buildScanResponse(classification = "Safe", score = 5f)
        assertTrue(repo.saveCompletedScan(safeResult, "gmail"))

        val posted = SmartNotificationManager.handleGmailScanVerdict(
            context, safeResult, subject = "Weekly newsletter", messageId = "safe-msg-1"
        )
        assertFalse("Safe email must never post notification", posted)

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        assertEquals(0, shadowOf(nm).allNotifications.size)

        val stats = repo.getStats()
        assertEquals(1, stats.totalScans)
        assertEquals(0, stats.threatScans)
    }

    @Test
    fun threatClassifications_produceOneNotificationEachAndDeduplicateByMessageId() = runTest {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val shadowNm = shadowOf(nm)

        listOf("Suspicious", "Deceptive", "Phishing", "Malware").forEachIndexed { idx, cls ->
            val msgId = "gmail-threat-$idx"
            val result = buildScanResponse(classification = cls, score = 70f + idx * 5f)
            assertTrue(repo.saveCompletedScan(result, "gmail"))
            assertTrue("Expected notification for $cls", SmartNotificationManager.handleGmailScanVerdict(context, result, "Alert $cls", msgId))
            // Duplicate message ID must not post a second notification
            assertFalse("Duplicate $msgId must be suppressed", SmartNotificationManager.handleGmailScanVerdict(context, result, "Alert $cls", msgId))
        }

        assertEquals(4, shadowNm.allNotifications.size)
        val stats = repo.getStats()
        assertEquals(4, stats.totalScans)
        assertEquals(4, stats.threatScans)
    }

    @Test
    fun demoRecords_areExcludedFromStatsAndPurgedByDeleteDemoRecords() = runTest {
        val db = ScanHistoryDatabase(context, dbName)
        db.insert(
            ScanHistoryRecord(
                scanId = "demo-${UUID.randomUUID()}",
                timestampMillis = 1000L,
                sourceType = "demo",
                classification = "Phishing",
                riskScore = 95f,
                confidence = 0.9f,
                recommendedAction = "Demo",
                reasons = listOf("Demo lure"),
                flags = emptyList(),
                evidenceKeys = emptyList()
            )
        )
        db.close()
        val genuine = buildScanResponse(classification = "Suspicious", score = 55f)
        repo.saveCompletedScan(genuine, "gmail")

        // Even before purge, demo records must not appear in getPage or inflate getStats
        assertEquals(1, repo.getStats().totalScans)
        assertEquals(1, repo.getStats().threatScans)
        assertTrue(repo.getPage(filter = ScanHistoryFilter()).none { it.sourceType == "demo" })

        val deleted = repo.deleteDemoRecords()
        assertEquals(1, deleted)
        assertEquals(1, repo.getStats().totalScans)
    }

    @Test
    fun networkFailureAndOfflineFallback_neverProduceSafeOrMarkMessageProcessed() = runTest {
        val processed = mutableSetOf<String>()
        val saved = mutableListOf<UnifiedScanResponse>()
        val deps = object : BackgroundDependencies {
            override val isEnabled = true
            override val accountActive = true
            override fun updateLastCheck() {}
            override suspend fun fetchUnreadMessages() = GmailFetchResult.Messages(
                listOf(GmailEmail("msg-net-1", "a@b.com", null, "Verify", "Click here", emptyList())),
                0
            )
            override fun isProcessed(messageId: String) = messageId in processed
            override fun markProcessed(messageId: String) { processed += messageId }
            override suspend fun scan(input: ScanInput): UnifiedScanResponse =
                buildScanResponse(classification = "Safe", score = 0f, status = "local_heuristic_scan")
            override suspend fun saveHistory(result: UnifiedScanResponse, source: String) { saved += result }
            override fun notifyThreat(classification: String, score: Float, action: String, scanId: String) {}
        }

        assertTrue(BackgroundScanner.execute(deps))
        assertTrue("Offline fallback must not mark message processed", processed.isEmpty())
        assertTrue("Offline fallback must not persist as Safe history", saved.isEmpty())
    }

    @Test
    fun explanationFormatter_limitsToThreeConciseReasonsAndShowsEmailMetadata() {
        val email = GmailEmail(
            messageId = "msg-ui-1",
            sender = "support@spoof-bank.example",
            recipient = "user@gmail.com",
            subject = "Action required",
            bodyText = "Click link",
            embeddedUrls = listOf("https://spoof-bank.example/login"),
            receivedAtMillis = 1764680000000L
        )
        val response = buildScanResponse(
            classification = "Phishing",
            score = 91f,
            reasons = listOf(
                "Sender address does not match the claimed organisation.",
                "Contains a suspicious website link.",
                "Sender address does not match the claimed organisation.", // duplicate
                "Requests sensitive account credentials.",
                "Fourth extra reason that should be omitted."
            )
        )

        val formatted = UserScanExplanationFormatter.format(response, displayedTarget = null, gmailEmail = email)
        assertEquals("PHISHING EMAIL", formatted.titleBadge)
        assertEquals(3, formatted.reasons.size)
        assertTrue(formatted.targetSummary.contains("Source: Gmail inbox"))
        assertTrue(formatted.targetSummary.contains("Sender: support@spoof-bank.example"))
        assertTrue(formatted.targetSummary.contains("Subject: Action required"))
        assertTrue(formatted.targetSummary.contains("Received:"))
        assertFalse(formatted.reasons.any { it.contains("Fourth extra") })
    }

    @Test
    fun gmailDisconnection_stopsFurtherMonitoringAndClearsSyncState() = runTest {
        val accountEmail = "disconnect-me@gmail.com"
        GmailSyncStateStore.setConnectedAccount(context, accountEmail)
        GmailSyncStateStore.setHistoryId(context, accountEmail, BigInteger.valueOf(500L))
        GmailSyncStateStore.markMessageProcessed(context, accountEmail, "old-msg")

        GmailSyncStateStore.disconnectAccount(context, accountEmail)

        assertTrue(GmailSyncStateStore.isAccountDisconnected(context, accountEmail))
        assertEquals(null, GmailSyncStateStore.getHistoryId(context, accountEmail))

        val scanner = GmailScanner(object : GmailMessageApi {
            override fun listUnreadMessageIds(maxResults: Int) = throw AssertionError("Should not query Gmail after disconnect")
            override fun getMessage(messageId: String) = throw AssertionError("Should not fetch message after disconnect")
        })
        assertEquals(GmailFetchResult.NoUnreadMessages, scanner.fetchNewInboxMessages(context, accountEmail))
    }

    @Test
    fun oauthCancellationAndPubSubHonesty_areVerified() {
        assertEquals(
            GmailOAuthOutcome.CANCELLED,
            GmailOAuthOutcomeMapper.classify(hasAccount = false, statusCode = 12501, cancellationStatusCode = 12501)
        )
        assertFalse("Pub/Sub push must not be reported as configured without GCP setup", GmailPushConfig.isPubSubPushConfigured())
        assertTrue(GmailPushConfig.syncModeLabel().contains("Gmail Push: Not configured"))
        assertTrue(GmailPushConfig.requiredGoogleCloudSetup().any { it.contains("Pub/Sub") })
    }

    @Test
    fun failedOrInterruptedScan_retriesEmailOnNextSync_savesOnce_andDoesNotDuplicate() = runTest {
        val accountEmail = "retry-user@gmail.com"
        GmailSyncStateStore.setConnectedAccount(context, accountEmail)
        GmailSyncStateStore.setHistoryId(context, accountEmail, BigInteger.valueOf(100L))

        val phishMsg = buildMessage("phish-105am", subject = "Urgent password reset")
        val fakeApi = object : GmailMessageApi {
            override fun listUnreadMessageIds(maxResults: Int) = emptyList<String>()
            override fun listInboxMessageIds(maxResults: Int) = listOf("phish-105am")
            override fun getProfileHistoryId() = BigInteger.valueOf(125L)
            override fun listHistoryAddedInboxMessageIds(startHistoryId: BigInteger): GmailHistorySyncResult {
                return if (startHistoryId == BigInteger.valueOf(100L)) {
                    GmailHistorySyncResult(
                        addedMessageIds = listOf("phish-105am"),
                        latestHistoryId = BigInteger.valueOf(125L)
                    )
                } else {
                    GmailHistorySyncResult(
                        addedMessageIds = emptyList(),
                        latestHistoryId = startHistoryId
                    )
                }
            }
            override fun getMessage(messageId: String): Message? =
                if (messageId == "phish-105am") phishMsg else null
        }

        val scanner = GmailScanner(fakeApi)
        val savedScans = mutableListOf<UnifiedScanResponse>()
        var shouldFailScan = true

        fun buildDeps() = object : BackgroundDependencies {
            override val isEnabled = true
            override val accountActive = true
            override fun updateLastCheck() {}
            override suspend fun fetchUnreadMessages() = scanner.fetchNewInboxMessages(context, accountEmail)
            override fun isProcessed(messageId: String) = GmailSyncStateStore.isMessageProcessed(context, accountEmail, messageId)
            override fun markProcessed(messageId: String) = GmailSyncStateStore.markMessageProcessed(context, accountEmail, messageId)
            override suspend fun scan(input: ScanInput): UnifiedScanResponse {
                if (shouldFailScan) {
                    return buildScanResponse(classification = "Safe", score = 0f, status = "local_heuristic_scan")
                }
                return buildScanResponse(classification = "Phishing", score = 92f, status = "full_backend_scan")
            }
            override suspend fun saveHistory(result: UnifiedScanResponse, source: String) {
                savedScans += result
                repo.saveCompletedScan(result, source)
            }
            override fun notifyThreat(classification: String, score: Float, action: String, scanId: String) {}
        }

        // 1. First sync fetches phish-105am, but scan falls back to offline/fails
        assertTrue(BackgroundScanner.execute(buildDeps()))
        assertEquals("Failed/offline scan must not save history", 0, savedScans.size)
        assertFalse("Failed/offline scan must not mark message processed", GmailSyncStateStore.isMessageProcessed(context, accountEmail, "phish-105am"))
        assertEquals(listOf("phish-105am"), GmailSyncStateStore.getPendingMessageIds(context, accountEmail))
        assertEquals("History cursor must not advance while scan is incomplete", BigInteger.valueOf(100L), GmailSyncStateStore.getHistoryId(context, accountEmail))

        // 2. Next sync retries the same email and succeeds
        shouldFailScan = false
        assertTrue(BackgroundScanner.execute(buildDeps()))
        assertEquals("Successful retry must save scan exactly once", 1, savedScans.size)
        assertEquals("Phishing", savedScans.single().classification)
        assertTrue(GmailSyncStateStore.isMessageProcessed(context, accountEmail, "phish-105am"))
        assertTrue(GmailSyncStateStore.getPendingMessageIds(context, accountEmail).isEmpty())
        assertEquals(BigInteger.valueOf(125L), GmailSyncStateStore.getHistoryId(context, accountEmail))

        // 3. Subsequent sync must not duplicate the result
        assertEquals(GmailFetchResult.NoUnreadMessages, scanner.fetchNewInboxMessages(context, accountEmail))
        assertEquals(1, savedScans.size)
        assertEquals(1, repo.getStats().totalScans)
    }

    @Test
    fun partialBatchFailure_retriesOnlyFailedMessage_andDefersHistoryCursorUntilAllSucceed() = runTest {
        val accountEmail = "batch-user@gmail.com"
        GmailSyncStateStore.setConnectedAccount(context, accountEmail)
        GmailSyncStateStore.setHistoryId(context, accountEmail, BigInteger.valueOf(100L))

        val messages = mapOf(
            "msg-a" to buildMessage("msg-a", subject = "Clean A"),
            "msg-b" to buildMessage("msg-b", subject = "Phish B"),
            "msg-c" to buildMessage("msg-c", subject = "Clean C")
        )
        val fakeApi = object : GmailMessageApi {
            override fun listUnreadMessageIds(maxResults: Int) = emptyList<String>()
            override fun listInboxMessageIds(maxResults: Int) = messages.keys.toList()
            override fun getProfileHistoryId() = BigInteger.valueOf(200L)
            override fun listHistoryAddedInboxMessageIds(startHistoryId: BigInteger): GmailHistorySyncResult {
                return if (startHistoryId == BigInteger.valueOf(100L)) {
                    GmailHistorySyncResult(
                        addedMessageIds = listOf("msg-a", "msg-b", "msg-c"),
                        latestHistoryId = BigInteger.valueOf(200L)
                    )
                } else {
                    GmailHistorySyncResult(addedMessageIds = emptyList(), latestHistoryId = startHistoryId)
                }
            }
            override fun getMessage(messageId: String): Message? = messages[messageId]
        }

        val scanner = GmailScanner(fakeApi)
        val scannedSubjects = mutableListOf<String>()
        var failMsgB = true

        fun buildDeps() = object : BackgroundDependencies {
            override val isEnabled = true
            override val accountActive = true
            override fun updateLastCheck() {}
            override suspend fun fetchUnreadMessages() = scanner.fetchNewInboxMessages(context, accountEmail)
            override fun isProcessed(messageId: String) = GmailSyncStateStore.isMessageProcessed(context, accountEmail, messageId)
            override fun markProcessed(messageId: String) = GmailSyncStateStore.markMessageProcessed(context, accountEmail, messageId)
            override suspend fun scan(input: ScanInput): UnifiedScanResponse? {
                val text = input.text.orEmpty()
                if (failMsgB && text.contains("Phish B")) {
                    throw IOException("Simulated transient scan interruption")
                }
                scannedSubjects += text
                return buildScanResponse(
                    classification = if (text.contains("Phish B")) "Phishing" else "Safe",
                    score = if (text.contains("Phish B")) 90f else 5f,
                    status = "full_backend_scan"
                )
            }
            override suspend fun saveHistory(result: UnifiedScanResponse, source: String) {
                repo.saveCompletedScan(result, source)
            }
            override fun notifyThreat(classification: String, score: Float, action: String, scanId: String) {}
        }

        // 1. Batch sync: msg-a and msg-c succeed; msg-b fails
        assertTrue(BackgroundScanner.execute(buildDeps()))
        assertEquals(2, scannedSubjects.size)
        assertTrue(GmailSyncStateStore.isMessageProcessed(context, accountEmail, "msg-a"))
        assertFalse(GmailSyncStateStore.isMessageProcessed(context, accountEmail, "msg-b"))
        assertTrue(GmailSyncStateStore.isMessageProcessed(context, accountEmail, "msg-c"))
        assertEquals(listOf("msg-b"), GmailSyncStateStore.getPendingMessageIds(context, accountEmail))
        assertEquals(BigInteger.valueOf(100L), GmailSyncStateStore.getHistoryId(context, accountEmail))

        // 2. Retry sync: only msg-b is scanned, history cursor advances to 200L
        failMsgB = false
        assertTrue(BackgroundScanner.execute(buildDeps()))
        assertEquals(3, scannedSubjects.size)
        assertTrue(GmailSyncStateStore.isMessageProcessed(context, accountEmail, "msg-b"))
        assertTrue(GmailSyncStateStore.getPendingMessageIds(context, accountEmail).isEmpty())
        assertEquals(BigInteger.valueOf(200L), GmailSyncStateStore.getHistoryId(context, accountEmail))
        assertEquals(3, repo.getStats().totalScans)

        // 3. Subsequent sync: no duplicates
        assertEquals(GmailFetchResult.NoUnreadMessages, scanner.fetchNewInboxMessages(context, accountEmail))
        assertEquals(3, repo.getStats().totalScans)
    }
}
