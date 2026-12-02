package com.secureshield.ai

import android.content.Context
import com.google.android.gms.auth.api.signin.GoogleSignInAccount
import com.google.api.client.googleapis.extensions.android.gms.auth.GoogleAccountCredential
import com.google.api.client.googleapis.extensions.android.gms.auth.UserRecoverableAuthIOException
import com.google.api.client.googleapis.json.GoogleJsonResponseException
import com.google.api.client.http.HttpRequestInitializer
import com.google.api.client.http.javanet.NetHttpTransport
import com.google.api.client.json.gson.GsonFactory
import com.google.api.services.gmail.Gmail
import com.google.api.services.gmail.GmailScopes
import com.google.api.services.gmail.model.Message
import com.google.api.services.gmail.model.WatchRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.math.BigInteger
import java.net.SocketTimeoutException

data class GmailHistorySyncResult(
    val addedMessageIds: List<String>,
    val latestHistoryId: BigInteger?,
    val historyExpired: Boolean = false
)

data class GmailWatchResult(
    val historyId: BigInteger,
    val expirationMillis: Long
)

interface GmailMessageApi {
    fun listUnreadMessageIds(maxResults: Int): List<String?>?
    fun getMessage(messageId: String): Message?
    fun listInboxMessageIds(maxResults: Int): List<String?>? = listUnreadMessageIds(maxResults)
    fun getProfileHistoryId(): BigInteger? = null
    fun getProfileEmail(): String? = null
    fun listHistoryAddedInboxMessageIds(startHistoryId: BigInteger): GmailHistorySyncResult? = null
    fun watchInbox(topicName: String): GmailWatchResult? = null
    fun stopWatch(): Boolean = true
}

enum class GmailFailureKind {
    AUTHENTICATION_REQUIRED,
    PERMISSION_DENIED,
    TIMEOUT,
    NETWORK,
    API,
    MALFORMED_RESPONSE
}

class GmailApiFailure(val kind: GmailFailureKind, message: String) : IOException(message)

sealed class GmailFetchResult {
    data class Messages(val emails: List<GmailEmail>, val skippedMessages: Int) : GmailFetchResult()
    object NoUnreadMessages : GmailFetchResult()
    data class NoReadableMessages(val skippedMessages: Int) : GmailFetchResult()
    data class Failure(val kind: GmailFailureKind) : GmailFetchResult()
}

class GmailScanner(private val api: GmailMessageApi) {
    constructor(context: Context, account: GoogleSignInAccount) : this(GoogleGmailMessageApi(context, account))

    suspend fun fetchUnreadMessages(maxResults: Int = DEFAULT_MAX_MESSAGES): GmailFetchResult = withContext(Dispatchers.IO) {
        try {
            val messageIds = api.listUnreadMessageIds(maxResults.coerceIn(1, DEFAULT_MAX_MESSAGES)).orEmpty()
            if (messageIds.isEmpty()) return@withContext GmailFetchResult.NoUnreadMessages

            val emails = mutableListOf<GmailEmail>()
            var skippedMessages = 0
            for (messageId in messageIds.distinct()) {
                if (messageId.isNullOrBlank()) {
                    skippedMessages++
                    continue
                }
                when (val extraction = GmailMessageExtractor.extract(api.getMessage(messageId))) {
                    is GmailMessageExtraction.Extracted -> emails += extraction.email
                    GmailMessageExtraction.Malformed,
                    GmailMessageExtraction.MissingBody -> skippedMessages++
                }
            }

            when {
                emails.isNotEmpty() -> GmailFetchResult.Messages(emails, skippedMessages)
                skippedMessages > 0 -> GmailFetchResult.NoReadableMessages(skippedMessages)
                else -> GmailFetchResult.NoUnreadMessages
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: UserRecoverableAuthIOException) {
            GmailFetchResult.Failure(GmailFailureKind.AUTHENTICATION_REQUIRED)
        } catch (error: GmailApiFailure) {
            GmailFetchResult.Failure(error.kind)
        } catch (error: SocketTimeoutException) {
            GmailFetchResult.Failure(GmailFailureKind.TIMEOUT)
        } catch (error: IOException) {
            GmailFetchResult.Failure(GmailFailureKind.NETWORK)
        } catch (error: Exception) {
            GmailFetchResult.Failure(GmailFailureKind.MALFORMED_RESPONSE)
        }
    }

    /**
     * Performs incremental INBOX synchronization using Gmail history.list after
     * an initial baseline. Never scans SENT messages or mutates mailbox state.
     */
    suspend fun fetchNewInboxMessages(
        context: Context,
        accountEmail: String,
        maxResults: Int = DEFAULT_MAX_MESSAGES
    ): GmailFetchResult = withContext(Dispatchers.IO) {
        if (com.secureshield.ai.background.GmailSyncStateStore.isAccountDisconnected(context, accountEmail)) {
            return@withContext GmailFetchResult.NoUnreadMessages
        }
        try {
            var nextHistoryId: BigInteger? = null
            var candidateIds: List<String?>? = null
            val savedHistoryId = com.secureshield.ai.background.GmailSyncStateStore.getHistoryId(context, accountEmail)

            if (savedHistoryId != null) {
                val historyResult = api.listHistoryAddedInboxMessageIds(savedHistoryId)
                if (historyResult != null && !historyResult.historyExpired) {
                    candidateIds = historyResult.addedMessageIds
                    nextHistoryId = historyResult.latestHistoryId ?: savedHistoryId
                } else if (historyResult?.historyExpired == true) {
                    com.secureshield.ai.background.GmailSyncStateStore.setHistoryId(context, accountEmail, null)
                    com.secureshield.ai.background.GmailSyncStateStore.clearPendingHistoryId(context, accountEmail)
                }
            }

            if (candidateIds == null) {
                nextHistoryId = api.getProfileHistoryId()
                candidateIds = api.listInboxMessageIds(maxResults.coerceIn(1, DEFAULT_MAX_MESSAGES)).orEmpty()
            }

            val pendingIds = com.secureshield.ai.background.GmailSyncStateStore
                .getPendingMessageIds(context, accountEmail)

            val unseenIds = (candidateIds + pendingIds)
                .filterNotNull()
                .filter(String::isNotBlank)
                .distinct()
                .filterNot { com.secureshield.ai.background.GmailSyncStateStore.isMessageProcessed(context, accountEmail, it) }

            if (unseenIds.isEmpty()) {
                com.secureshield.ai.background.GmailSyncStateStore.updatePendingBatch(
                    context = context,
                    accountEmail = accountEmail,
                    pendingMessageIds = emptyList(),
                    pendingHistoryId = nextHistoryId
                )
                return@withContext GmailFetchResult.NoUnreadMessages
            }

            val emails = mutableListOf<GmailEmail>()
            val nonRetryableIds = mutableListOf<String>()
            var skippedMessages = 0
            for (messageId in unseenIds) {
                val msg = api.getMessage(messageId)
                if (msg == null) {
                    skippedMessages++
                    nonRetryableIds += messageId
                    continue
                }
                val labels = msg.labelIds.orEmpty()
                if (labels.contains("SENT") && !labels.contains("INBOX")) {
                    nonRetryableIds += messageId
                    continue
                }
                when (val extraction = GmailMessageExtractor.extract(msg)) {
                    is GmailMessageExtraction.Extracted -> emails += extraction.email
                    GmailMessageExtraction.Malformed,
                    GmailMessageExtraction.MissingBody -> {
                        skippedMessages++
                        nonRetryableIds += messageId
                    }
                }
            }

            com.secureshield.ai.background.GmailSyncStateStore.updatePendingBatch(
                context = context,
                accountEmail = accountEmail,
                pendingMessageIds = emails.map { it.messageId },
                removeMessageIds = nonRetryableIds,
                pendingHistoryId = nextHistoryId
            )

            when {
                emails.isNotEmpty() -> GmailFetchResult.Messages(emails, skippedMessages)
                skippedMessages > 0 -> GmailFetchResult.NoReadableMessages(skippedMessages)
                else -> GmailFetchResult.NoUnreadMessages
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: UserRecoverableAuthIOException) {
            GmailFetchResult.Failure(GmailFailureKind.AUTHENTICATION_REQUIRED)
        } catch (error: GmailApiFailure) {
            GmailFetchResult.Failure(error.kind)
        } catch (error: SocketTimeoutException) {
            GmailFetchResult.Failure(GmailFailureKind.TIMEOUT)
        } catch (error: IOException) {
            GmailFetchResult.Failure(GmailFailureKind.NETWORK)
        } catch (error: Exception) {
            GmailFetchResult.Failure(GmailFailureKind.MALFORMED_RESPONSE)
        }
    }

    /**
     * Registers or renews Gmail users.watch on INBOX only. Saves expiration and
     * sets initial historyId only if none is recorded yet so historical mail is not rescanned.
     */
    suspend fun ensureInboxWatch(
        context: Context,
        accountEmail: String,
        topicName: String
    ): GmailWatchResult? = withContext(Dispatchers.IO) {
        if (topicName.isBlank()) return@withContext null
        if (com.secureshield.ai.background.GmailSyncStateStore.isAccountDisconnected(context, accountEmail)) {
            return@withContext null
        }
        if (!com.secureshield.ai.background.GmailSyncStateStore.needsWatchRenewal(context, accountEmail)) {
            return@withContext null
        }
        try {
            val watch = api.watchInbox(topicName) ?: return@withContext null
            com.secureshield.ai.background.GmailSyncStateStore.setWatchState(
                context,
                accountEmail,
                watch.expirationMillis
            )
            if (com.secureshield.ai.background.GmailSyncStateStore.getHistoryId(context, accountEmail) == null) {
                com.secureshield.ai.background.GmailSyncStateStore.setHistoryId(
                    context,
                    accountEmail,
                    watch.historyId
                )
            }
            watch
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
    }

    suspend fun getProfileEmail(): String? = withContext(Dispatchers.IO) {
        try {
            api.getProfileEmail()?.trim()?.takeIf(String::isNotBlank)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
    }

    suspend fun stopInboxWatch(): Boolean = withContext(Dispatchers.IO) {
        try {
            api.stopWatch()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    private class GoogleGmailMessageApi(context: Context, account: GoogleSignInAccount) : GmailMessageApi {
        private val service: Gmail by lazy {
            val credential = GoogleAccountCredential.usingOAuth2(context, listOf(GmailScopes.GMAIL_READONLY)).apply {
                selectedAccount = account.account
            }
            Gmail.Builder(NetHttpTransport(), GsonFactory.getDefaultInstance(), HttpRequestInitializer { request ->
                credential.initialize(request)
                request.connectTimeout = 15_000
                request.readTimeout = 20_000
            }).setApplicationName("SecureShield AI").build()
        }

        override fun listUnreadMessageIds(maxResults: Int): List<String?>? = withGmailErrors {
            service.users().messages().list("me")
                .setLabelIds(listOf("INBOX"))
                .setQ("is:unread -in:sent")
                .setMaxResults(maxResults.toLong())
                .execute()
                .messages
                ?.map { it.id }
        }

        override fun listInboxMessageIds(maxResults: Int): List<String?>? = withGmailErrors {
            service.users().messages().list("me")
                .setLabelIds(listOf("INBOX"))
                .setQ("-in:sent")
                .setMaxResults(maxResults.toLong())
                .execute()
                .messages
                ?.map { it.id }
        }

        override fun getProfileHistoryId(): BigInteger? = withGmailErrors {
            service.users().getProfile("me").execute().historyId
        }

        override fun getProfileEmail(): String? = withGmailErrors {
            service.users().getProfile("me").execute().emailAddress
        }

        override fun listHistoryAddedInboxMessageIds(startHistoryId: BigInteger): GmailHistorySyncResult = withGmailErrors {
            val addedIds = mutableListOf<String>()
            var pageToken: String? = null
            var latestHistoryId: BigInteger? = startHistoryId
            try {
                do {
                    val response = service.users().history().list("me")
                        .setStartHistoryId(startHistoryId)
                        .setLabelId("INBOX")
                        .setHistoryTypes(listOf("messageAdded"))
                        .apply { if (pageToken != null) setPageToken(pageToken) }
                        .execute()
                    response.historyId?.let { latestHistoryId = it }
                    response.history.orEmpty().forEach { record ->
                        record.messagesAdded.orEmpty().forEach { added ->
                            val msg = added.message
                            val labels = msg?.labelIds.orEmpty()
                            val id = msg?.id
                            if (!id.isNullOrBlank() && (!labels.contains("SENT") || labels.contains("INBOX"))) {
                                addedIds += id
                            }
                        }
                    }
                    pageToken = response.nextPageToken
                } while (!pageToken.isNullOrBlank())
                GmailHistorySyncResult(addedIds.distinct(), latestHistoryId, historyExpired = false)
            } catch (error: GoogleJsonResponseException) {
                if (error.statusCode == 404) {
                    GmailHistorySyncResult(emptyList(), null, historyExpired = true)
                } else {
                    throw error
                }
            }
        }

        override fun getMessage(messageId: String): Message? = withGmailErrors {
            try {
                service.users().messages().get("me", messageId).setFormat("full").execute()
            } catch (error: GoogleJsonResponseException) {
                if (error.statusCode == 404) null else throw error
            }
        }

        override fun watchInbox(topicName: String): GmailWatchResult? = withGmailErrors {
            val req = WatchRequest()
                .setTopicName(topicName)
                .setLabelIds(listOf("INBOX"))
            val res = service.users().watch("me", req).execute()
            val hist = res.historyId ?: return@withGmailErrors null
            val exp = res.expiration ?: 0L
            GmailWatchResult(historyId = hist, expirationMillis = exp)
        }

        override fun stopWatch(): Boolean = withGmailErrors {
            service.users().stop("me").execute()
            true
        }

        private inline fun <T> withGmailErrors(request: () -> T): T = try {
            request()
        } catch (error: GoogleJsonResponseException) {
            val kind = when (error.statusCode) {
                401 -> GmailFailureKind.AUTHENTICATION_REQUIRED
                403 -> GmailFailureKind.PERMISSION_DENIED
                else -> GmailFailureKind.API
            }
            throw GmailApiFailure(kind, "Gmail API request failed (${error.statusCode}).")
        }
    }

    companion object {
        const val DEFAULT_MAX_MESSAGES = 20
    }
}