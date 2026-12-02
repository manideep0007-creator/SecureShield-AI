package com.secureshield.ai.background

import android.content.Context
import org.json.JSONArray
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Locale

/**
 * Tracks per-account Gmail incremental synchronization state (historyId,
 * processed message IDs, and explicit disconnect state) so duplicate
 * notifications or account switches never leak or re-scan historical mail.
 */
object GmailSyncStateStore {
    private const val PREFS_NAME = "gmail_sync_state_prefs"
    private const val KEY_CONNECTED_EMAIL = "connected_email"
    private const val KEY_FCM_TOKEN = "fcm_token"
    private const val KEY_PREFIX_HISTORY = "history_id_"
    private const val KEY_PREFIX_PENDING_HISTORY = "pending_history_id_"
    private const val KEY_PREFIX_PENDING_IDS = "pending_ids_"
    private const val KEY_PREFIX_PROCESSED = "processed_ids_"
    private const val KEY_PREFIX_DISCONNECTED = "disconnected_"
    private const val KEY_PREFIX_WATCH_EXP = "watch_exp_"
    private const val KEY_PREFIX_WATCH_RENEWED = "watch_renewed_"
    private const val KEY_PREFIX_SERVER_ACCOUNT_ID = "server_account_id_"
    private const val KEY_PREFIX_PENDING_EVENT = "pending_push_event_"
    private const val KEY_PREFIX_PENDING_HIST = "pending_push_hist_"
    private const val MAX_TRACKED_IDS_PER_ACCOUNT = 1000
    const val WATCH_RENEWAL_INTERVAL_MILLIS = 24L * 60L * 60L * 1000L

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun accountHash(accountEmail: String): String {
        val normalized = accountEmail.trim().lowercase(Locale.ROOT)
        val digest = MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun accountKey(accountEmail: String): String = accountHash(accountEmail).take(16)

    fun setConnectedAccount(context: Context, accountEmail: String) {
        val normalized = accountEmail.trim().lowercase(Locale.ROOT)
        val key = accountKey(normalized)
        prefs(context).edit()
            .putString(KEY_CONNECTED_EMAIL, normalized)
            .putBoolean("$KEY_PREFIX_DISCONNECTED$key", false)
            .apply()
    }

    fun getConnectedAccount(context: Context): String? =
        prefs(context).getString(KEY_CONNECTED_EMAIL, null)?.takeIf(String::isNotBlank)

    fun isAccountDisconnected(context: Context, accountEmail: String): Boolean {
        val key = accountKey(accountEmail)
        return prefs(context).getBoolean("$KEY_PREFIX_DISCONNECTED$key", false)
    }

    fun disconnectAccount(context: Context, accountEmail: String? = null) {
        val target = accountEmail?.trim()?.lowercase(Locale.ROOT)?.takeIf(String::isNotBlank)
            ?: getConnectedAccount(context)
        val editor = prefs(context).edit().remove(KEY_CONNECTED_EMAIL)
        if (target != null) {
            val key = accountKey(target)
            val serverId = getServerAccountId(context, target)
            editor.putBoolean("$KEY_PREFIX_DISCONNECTED$key", true)
            editor.remove("$KEY_PREFIX_HISTORY$key")
            editor.remove("$KEY_PREFIX_PENDING_HISTORY$key")
            editor.remove("$KEY_PREFIX_PENDING_IDS$key")
            editor.remove("$KEY_PREFIX_PROCESSED$key")
            editor.remove("$KEY_PREFIX_WATCH_EXP$key")
            editor.remove("$KEY_PREFIX_WATCH_RENEWED$key")
            editor.remove("$KEY_PREFIX_SERVER_ACCOUNT_ID$key")
            if (!serverId.isNullOrBlank()) {
                editor.remove("$KEY_PREFIX_PENDING_EVENT$serverId")
                editor.remove("$KEY_PREFIX_PENDING_HIST$serverId")
            }
        }
        editor.apply()
    }

    fun setServerAccountId(context: Context, accountEmail: String, serverAccountId: String) {
        val cleanId = serverAccountId.trim().lowercase(Locale.ROOT)
        if (cleanId.isBlank()) return
        prefs(context).edit()
            .putString("$KEY_PREFIX_SERVER_ACCOUNT_ID${accountKey(accountEmail)}", cleanId)
            .apply()
    }

    fun getServerAccountId(context: Context, accountEmail: String): String? =
        prefs(context).getString("$KEY_PREFIX_SERVER_ACCOUNT_ID${accountKey(accountEmail)}", null)
            ?.takeIf(String::isNotBlank)

    fun saveFcmToken(context: Context, token: String?) {
        val editor = prefs(context).edit()
        if (token.isNullOrBlank()) editor.remove(KEY_FCM_TOKEN) else editor.putString(KEY_FCM_TOKEN, token.trim())
        editor.apply()
    }

    /**
     * Stores [newToken] and returns the previous token if it rotated.
     */
    fun rotateFcmToken(context: Context, newToken: String): String? {
        val clean = newToken.trim()
        val prev = getFcmToken(context)
        saveFcmToken(context, clean)
        return if (!prev.isNullOrBlank() && prev != clean) prev else null
    }

    fun getFcmToken(context: Context): String? =
        prefs(context).getString(KEY_FCM_TOKEN, null)?.takeIf(String::isNotBlank)

    fun setWatchState(
        context: Context,
        accountEmail: String,
        expirationMillis: Long,
        renewedAtMillis: Long = System.currentTimeMillis()
    ) {
        val key = accountKey(accountEmail)
        prefs(context).edit()
            .putLong("$KEY_PREFIX_WATCH_EXP$key", expirationMillis)
            .putLong("$KEY_PREFIX_WATCH_RENEWED$key", renewedAtMillis)
            .apply()
    }

    fun getWatchExpirationMillis(context: Context, accountEmail: String): Long =
        prefs(context).getLong("$KEY_PREFIX_WATCH_EXP${accountKey(accountEmail)}", 0L)

    fun getWatchRenewedAtMillis(context: Context, accountEmail: String): Long =
        prefs(context).getLong("$KEY_PREFIX_WATCH_RENEWED${accountKey(accountEmail)}", 0L)

    fun needsWatchRenewal(
        context: Context,
        accountEmail: String,
        nowMillis: Long = System.currentTimeMillis()
    ): Boolean {
        val exp = getWatchExpirationMillis(context, accountEmail)
        val renewed = getWatchRenewedAtMillis(context, accountEmail)
        if (exp <= 0L || renewed <= 0L) return true
        if (nowMillis >= exp - WATCH_RENEWAL_INTERVAL_MILLIS) return true
        return (nowMillis - renewed) >= WATCH_RENEWAL_INTERVAL_MILLIS
    }

    fun savePendingPushEvent(context: Context, serverAccountId: String, eventId: String, historyId: String?) {
        val normId = serverAccountId.trim().lowercase(Locale.ROOT)
        prefs(context).edit()
            .putString("$KEY_PREFIX_PENDING_EVENT$normId", eventId)
            .putString("$KEY_PREFIX_PENDING_HIST$normId", historyId ?: "")
            .apply()
    }

    fun hasPendingPushEvent(context: Context, accountEmail: String): Boolean {
        val serverId = getServerAccountId(context, accountEmail) ?: return false
        return !prefs(context).getString("$KEY_PREFIX_PENDING_EVENT$serverId", null).isNullOrBlank()
    }

    fun clearPendingPushEvent(context: Context, accountEmail: String) {
        val serverId = getServerAccountId(context, accountEmail) ?: return
        prefs(context).edit()
            .remove("$KEY_PREFIX_PENDING_EVENT$serverId")
            .remove("$KEY_PREFIX_PENDING_HIST$serverId")
            .apply()
    }

    fun getHistoryId(context: Context, accountEmail: String): BigInteger? {
        val raw = prefs(context).getString("$KEY_PREFIX_HISTORY${accountKey(accountEmail)}", null)
            ?: return null
        return runCatching { BigInteger(raw) }.getOrNull()
    }

    fun setHistoryId(context: Context, accountEmail: String, historyId: BigInteger?) {
        val prefKey = "$KEY_PREFIX_HISTORY${accountKey(accountEmail)}"
        val editor = prefs(context).edit()
        if (historyId == null) {
            editor.remove(prefKey)
        } else {
            editor.putString(prefKey, historyId.toString())
        }
        editor.apply()
    }

    @Synchronized
    fun getPendingMessageIds(context: Context, accountEmail: String): List<String> {
        val encoded = prefs(context).getString("$KEY_PREFIX_PENDING_IDS${accountKey(accountEmail)}", null)
            ?: return emptyList()
        return try {
            val array = JSONArray(encoded)
            List(array.length()) { array.getString(it) }
        } catch (_: Exception) {
            emptyList()
        }
    }

    @Synchronized
    fun updatePendingBatch(
        context: Context,
        accountEmail: String,
        pendingMessageIds: List<String>,
        removeMessageIds: List<String> = emptyList(),
        pendingHistoryId: BigInteger? = null
    ) {
        val key = accountKey(accountEmail)
        val removeSet = removeMessageIds.filter(String::isNotBlank).toSet()
        val updated = getPendingMessageIds(context, accountEmail)
            .filterNot { it in removeSet || isMessageProcessed(context, accountEmail, it) }
            .toMutableList()
        for (id in pendingMessageIds) {
            if (id.isNotBlank() && id !in removeSet && !updated.contains(id) && !isMessageProcessed(context, accountEmail, id)) {
                updated.add(id)
            }
        }
        while (updated.size > MAX_TRACKED_IDS_PER_ACCOUNT) {
            updated.removeAt(0)
        }

        val editor = prefs(context).edit()
        if (updated.isEmpty()) {
            editor.remove("$KEY_PREFIX_PENDING_IDS$key")
        } else {
            editor.putString("$KEY_PREFIX_PENDING_IDS$key", JSONArray(updated).toString())
        }

        val effectivePendingHistory = maxBigInteger(getPendingHistoryId(context, accountEmail), pendingHistoryId)
        if (updated.isEmpty()) {
            val currentHistory = getHistoryId(context, accountEmail)
            val nextCommitted = maxBigInteger(currentHistory, effectivePendingHistory)
            if (nextCommitted != null) {
                editor.putString("$KEY_PREFIX_HISTORY$key", nextCommitted.toString())
            }
            editor.remove("$KEY_PREFIX_PENDING_HISTORY$key")
        } else if (effectivePendingHistory != null) {
            editor.putString("$KEY_PREFIX_PENDING_HISTORY$key", effectivePendingHistory.toString())
        }
        editor.apply()
    }

    @Synchronized
    fun clearPendingHistoryId(context: Context, accountEmail: String) {
        prefs(context).edit()
            .remove("$KEY_PREFIX_PENDING_HISTORY${accountKey(accountEmail)}")
            .apply()
    }

    private fun getPendingHistoryId(context: Context, accountEmail: String): BigInteger? {
        val raw = prefs(context).getString("$KEY_PREFIX_PENDING_HISTORY${accountKey(accountEmail)}", null)
            ?: return null
        return runCatching { BigInteger(raw) }.getOrNull()
    }

    private fun maxBigInteger(a: BigInteger?, b: BigInteger?): BigInteger? = when {
        a == null -> b
        b == null -> a
        else -> if (a >= b) a else b
    }

    @Synchronized
    fun isMessageProcessed(context: Context, accountEmail: String, messageId: String): Boolean {
        if (messageId.isBlank()) return true
        return getProcessedIds(context, accountEmail).contains(messageId) ||
            ProcessedMessageStore.isProcessed(context, messageId)
    }

    @Synchronized
    fun markMessageProcessed(context: Context, accountEmail: String, messageId: String) {
        if (messageId.isBlank()) return
        val key = accountKey(accountEmail)
        val prefKey = "$KEY_PREFIX_PROCESSED$key"
        val ids = getProcessedIds(context, accountEmail).toMutableList()
        val editor = prefs(context).edit()
        if (!ids.contains(messageId)) {
            ids.add(messageId)
            while (ids.size > MAX_TRACKED_IDS_PER_ACCOUNT) {
                ids.removeAt(0)
            }
            editor.putString(prefKey, JSONArray(ids).toString())
        }
        ProcessedMessageStore.markProcessed(context, messageId)

        val remainingPending = getPendingMessageIds(context, accountEmail)
            .filterNot { it == messageId || ids.contains(it) || ProcessedMessageStore.isProcessed(context, it) }
        if (remainingPending.isEmpty()) {
            editor.remove("$KEY_PREFIX_PENDING_IDS$key")
            val pendingHistory = getPendingHistoryId(context, accountEmail)
            if (pendingHistory != null) {
                val currentHistory = getHistoryId(context, accountEmail)
                val nextCommitted = maxBigInteger(currentHistory, pendingHistory)
                if (nextCommitted != null) {
                    editor.putString("$KEY_PREFIX_HISTORY$key", nextCommitted.toString())
                }
                editor.remove("$KEY_PREFIX_PENDING_HISTORY$key")
            }
        } else {
            editor.putString("$KEY_PREFIX_PENDING_IDS$key", JSONArray(remainingPending).toString())
        }
        editor.apply()
    }

    private fun getProcessedIds(context: Context, accountEmail: String): List<String> {
        val encoded = prefs(context).getString("$KEY_PREFIX_PROCESSED${accountKey(accountEmail)}", null)
            ?: return emptyList()
        return try {
            val array = JSONArray(encoded)
            List(array.length()) { array.getString(it) }
        } catch (_: Exception) {
            emptyList()
        }
    }
}
