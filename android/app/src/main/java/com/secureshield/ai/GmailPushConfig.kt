package com.secureshield.ai

import android.content.Context
import com.google.firebase.FirebaseApp

/**
 * Reports the actual Gmail monitoring delivery mode without overclaiming
 * Google Cloud Pub/Sub or Firebase Cloud Messaging push support when unconfigured.
 */
object GmailPushConfig {
    private const val PREFS_NAME = "gmail_push_config_prefs"
    private const val KEY_PUSH_READY = "backend_push_ready"
    private const val KEY_TOPIC_NAME = "backend_topic_name"

    fun updateFromBackendStatus(context: Context, pushReady: Boolean, topicName: String?) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_PUSH_READY, pushReady)
            .putString(KEY_TOPIC_NAME, topicName ?: "")
            .apply()
    }

    fun isFirebaseInitialized(context: Context): Boolean =
        runCatching { FirebaseApp.getApps(context.applicationContext).isNotEmpty() }.getOrDefault(false)

    fun getConfiguredTopic(context: Context? = null): String? {
        if (context == null) return null
        return context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_TOPIC_NAME, null)
            ?.takeIf(String::isNotBlank)
    }

    fun isPubSubPushConfigured(context: Context? = null): Boolean {
        if (context == null) return false
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val backendReady = prefs.getBoolean(KEY_PUSH_READY, false)
        val hasTopic = !prefs.getString(KEY_TOPIC_NAME, null).isNullOrBlank()
        return backendReady && hasTopic && isFirebaseInitialized(context)
    }

    fun uiStatusLines(context: Context? = null): List<String> = if (isPubSubPushConfigured(context)) {
        listOf(
            "Gmail Push: Connected",
            "Near-real-time monitoring enabled (normal-priority FCM; Doze may delay)",
            "Backup synchronization: Every 15 minutes"
        )
    } else {
        listOf(
            "Gmail Push: Not configured",
            "Fallback synchronization: Every 15 minutes"
        )
    }

    fun syncModeLabel(context: Context? = null): String =
        uiStatusLines(context).joinToString("\n")

    fun requiredGoogleCloudSetup(): List<String> = listOf(
        "Google Cloud project with Gmail API and Cloud Pub/Sub API enabled",
        "Pub/Sub topic granting publisher role to gmail-api-push@system.gserviceaccount.com",
        "Authenticated Pub/Sub push subscription targeting /api/gmail/pubsub/push with OIDC",
        "Firebase project with android/app/google-services.json and FCM HTTP v1 service account"
    )
}
