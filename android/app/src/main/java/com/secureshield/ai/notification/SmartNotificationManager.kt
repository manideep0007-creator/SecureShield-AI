package com.secureshield.ai.notification

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.secureshield.ai.GuardianInterceptActivity
import com.secureshield.ai.network.UnifiedScanResponse
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Centralized Smart Threat Alert Decision & Notification System.
 *
 * Implements strict security notification policy:
 * - SAFE: Never sends a threat notification (distinguishes verified safe from incomplete offline scans).
 * - LOW RISK: Never sends a threat notification.
 * - MEDIUM RISK / UNCERTAIN FALLBACK: In-app warning only; no unsolicited push notification.
 * - HIGH RISK: Sends a security warning with corroborated threat evidence.
 * - CRITICAL / CONFIRMED MALICIOUS: Sends an immediate high-priority security notification.
 *
 * Prevents notification spam via persistent deduplication, SHA-256 threat fingerprinting,
 * target-level cross-classification deduplication, and 15-minute alert cooldown windows.
 * Cooldown timestamps are recorded ONLY after NotificationManagerCompat.notify() succeeds.
 */
object SmartNotificationManager {

    const val NOTIFICATION_CHANNEL_ID = "SS_ALERTS"
    const val PREFS_NAME = "smart_notification_state"
    private const val KEY_PREFIX_TIMESTAMP = "threat_ts_"
    private const val KEY_PREFIX_SEVERITY = "threat_sev_"
    private const val ALERT_COOLDOWN_MILLIS = 15 * 60 * 1000L // 15-minute cooldown for identical threat
    private const val MIN_CRITICAL_CONFIDENCE = 0.50f
    private const val MIN_FALLBACK_CRITICAL_CONFIDENCE = 0.75f
    private const val MIN_FALLBACK_WARNING_CONFIDENCE = 0.55f

    private val inMemoryCooldown = ConcurrentHashMap<String, Long>()
    private val inMemoryTier = ConcurrentHashMap<String, NotificationTier>()

    enum class NotificationTier {
        NONE,               // Suppress notification entirely
        IN_APP_ONLY,        // Visible in app HUD/banner, no push notification
        SECURITY_WARNING,   // High-risk alert with specific evidence
        CRITICAL_ALERT      // Immediate confirmed threat alert (Phishing, Malware)
    }

    data class NotificationDecision(
        val tier: NotificationTier,
        val shouldPostNotification: Boolean,
        val priority: Int,
        val title: String,
        val summary: String,
        val detailReason: String,
        val isFallbackScan: Boolean = false
    )

    /**
     * Centralized policy decision function: Evaluates classification, risk score, confidence,
     * scan completeness (cloud vs. on-device fallback), and corroborated threat evidence.
     */
    fun shouldSendThreatNotification(scanResult: UnifiedScanResponse): NotificationDecision {
        val classification = scanResult.classification.trim().lowercase()
        val score = scanResult.risk_score
        val confidence = scanResult.risk_assessment.confidence.coerceIn(0f, 1f)
        val flags = scanResult.risk_assessment.flags.map { it.lowercase() }
        val isFallback = scanResult.warnings.any {
            it.contains("offline", ignoreCase = true) ||
                it.contains("cloud engines were not used", ignoreCase = true) ||
                it.contains("fallback", ignoreCase = true)
        } || scanResult.risk_assessment.contributing_engines.any {
            it.contains("on_device", ignoreCase = true)
        }
        val isIncompleteScan = isFallback ||
            (scanResult.total_engines > 0 && scanResult.completed_engines < scanResult.total_engines)

        // 1. User-blocked domain (via Guardian Keep Safe) -> distinct warning, never mislabeled as confirmed phishing
        val isUserBlocked = classification == "blocked" || flags.any { it == "user_blocked_domain" }
        if (isUserBlocked) {
            val topReason = scanResult.risk_assessment.reasons.firstOrNull()
                ?: "Domain was previously blocked by you via Guardian Keep Safe."
            val summary = if (score > 0f) {
                "Blocked by your Guardian rule (Risk Score: ${score.toInt()}/100)"
            } else {
                "Blocked by your Guardian Keep Safe rule"
            }
            return NotificationDecision(
                tier = NotificationTier.SECURITY_WARNING,
                shouldPostNotification = true,
                priority = NotificationCompat.PRIORITY_HIGH,
                title = "🛡️ Blocked Domain Intercepted",
                summary = summary,
                detailReason = topReason,
                isFallbackScan = isFallback
            )
        }

        // 1b. SAFE or LOW RISK -> Strictly NO push notification
        // Never treat an incomplete/offline scan as proof that content is safe.
        if (classification == "safe" || score < 35.0f) {
            return NotificationDecision(
                tier = NotificationTier.NONE,
                shouldPostNotification = false,
                priority = NotificationCompat.PRIORITY_LOW,
                title = if (isIncompleteScan) "Preliminary Local Check" else "Safe",
                summary = if (isIncompleteScan) {
                    "Offline check found no local indicators; cloud scan pending"
                } else {
                    "Content is clean"
                },
                detailReason = if (isIncompleteScan) {
                    "Cloud engines were not used; treat as unverified until online scan completes."
                } else {
                    "No threats detected."
                },
                isFallbackScan = isFallback
            )
        }

        // 2. Independently confirmed threat-intelligence matches always trigger critical alerts
        val isKnownMaliciousFeed = flags.any {
            it.contains("known_malicious") || it.contains("malwarebazaar") || it.contains("urlhaus")
        }
        val isConfirmedMalware = classification == "malware" || flags.any {
            it.contains("malware_detected") || it.contains("vt_malicious")
        }
        val isConfirmedPhishing = classification == "phishing" && (
            score >= 80.0f ||
                isKnownMaliciousFeed ||
                flags.any { it.contains("brand_impersonation") && it.contains("credential_harvesting") }
            )
        val hasCorroboratedEvidence = flags.size >= 2 || flags.any {
            it.contains("homograph") ||
                it.contains("brand_impersonation") ||
                it.contains("double_extension") ||
                it.contains("known_malicious")
        }

        val wantsCritical = isConfirmedMalware || isConfirmedPhishing || score >= 85.0f || isKnownMaliciousFeed
        if (wantsCritical) {
            val hasSufficientConfidenceForCritical = when {
                isKnownMaliciousFeed -> true
                isFallback -> confidence >= MIN_FALLBACK_CRITICAL_CONFIDENCE && hasCorroboratedEvidence
                else -> confidence >= MIN_CRITICAL_CONFIDENCE
            }

            if (hasSufficientConfidenceForCritical) {
                val threatLabel = if (isConfirmedMalware) "Malware Threat" else "Phishing Threat"
                val topReason = scanResult.risk_assessment.reasons.firstOrNull()
                    ?: scanResult.risk_assessment.recommended_action.ifBlank { "Confirmed active security threat detected." }
                return NotificationDecision(
                    tier = NotificationTier.CRITICAL_ALERT,
                    shouldPostNotification = true,
                    priority = NotificationCompat.PRIORITY_MAX,
                    title = "🚨 Critical $threatLabel Intercepted",
                    summary = "${scanResult.classification} detected (Risk Score: ${score.toInt()}/100)",
                    detailReason = topReason,
                    isFallbackScan = isFallback
                )
            }
        }

        // 3. High Risk Security Warnings (Deceptive or score >= 70 with corroborated signals)
        if (classification == "deceptive" || (score >= 70.0f && hasCorroboratedEvidence) || wantsCritical) {
            val hasSufficientConfidenceForWarning = if (isFallback) {
                hasCorroboratedEvidence && confidence >= MIN_FALLBACK_WARNING_CONFIDENCE
            } else {
                hasCorroboratedEvidence || confidence >= MIN_CRITICAL_CONFIDENCE
            }

            if (hasSufficientConfidenceForWarning && (score >= 70.0f || classification == "deceptive" || wantsCritical)) {
                val topReason = scanResult.risk_assessment.reasons.firstOrNull()
                    ?: "Multiple deceptive indicators detected."
                return NotificationDecision(
                    tier = NotificationTier.SECURITY_WARNING,
                    shouldPostNotification = true,
                    priority = NotificationCompat.PRIORITY_HIGH,
                    title = "⚠️ Security Warning: Deceptive Activity",
                    summary = "Deceptive indicators detected (Risk Score: ${score.toInt()}/100)",
                    detailReason = topReason,
                    isFallbackScan = isFallback
                )
            }
        }

        // 4. Medium Risk / Suspicious / Uncertain Fallback -> In-App Warning only, NO unsolicited push notification
        val inAppReason = scanResult.risk_assessment.reasons.firstOrNull()
            ?: if (isFallback) {
                "Uncertain local heuristic indicators detected. Verify when online."
            } else {
                "Suspicious structural indicators detected. Exercise caution."
            }
        return NotificationDecision(
            tier = NotificationTier.IN_APP_ONLY,
            shouldPostNotification = false,
            priority = NotificationCompat.PRIORITY_DEFAULT,
            title = if (isFallback) "Caution: Unverified Local Finding" else "Caution: Unverified Content",
            summary = "Suspicious attributes detected (Score: ${score.toInt()}/100)",
            detailReason = inAppReason,
            isFallbackScan = isFallback
        )
    }

    /**
     * Computes a stable SHA-256 threat fingerprint to prevent duplicate notifications.
     */
    fun computeThreatFingerprint(target: String, classification: String): String {
        val normalized = target.trim().lowercase().removePrefix("https://").removePrefix("http://").removeSuffix("/")
        val input = "$normalized::$classification"
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(input.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }.take(16)
    }

    /**
     * Pure read-only check: returns true if this threat is within the 15-minute cooldown
     * at the same or higher severity tier. Does NOT mutate cooldown state.
     */
    @Synchronized
    fun shouldSuppressNotification(
        context: Context? = null,
        threatId: String,
        currentTier: NotificationTier,
        now: Long = System.currentTimeMillis()
    ): Boolean {
        val (lastTimestamp, lastTier) = readCooldownState(context, threatId)

        if (lastTimestamp <= 0L || lastTier == NotificationTier.NONE) {
            return false
        }

        // Severity escalation always bypasses cooldown
        if (currentTier.ordinal > lastTier.ordinal) {
            return false
        }

        return (now - lastTimestamp) < ALERT_COOLDOWN_MILLIS
    }

    /**
     * Legacy helper preserved for direct unit-test compatibility.
     * For production dispatch, use handleScanVerdict() which separates decision from delivery.
     */
    @Synchronized
    fun isDuplicateOrInCooldown(context: Context? = null, threatId: String, currentTier: NotificationTier): Boolean {
        val now = System.currentTimeMillis()
        if (shouldSuppressNotification(context, threatId, currentTier, now)) {
            return true
        }
        recordNotificationSent(context, threatId, currentTier, now)
        return false
    }

    private fun readCooldownState(context: Context?, threatId: String): Pair<Long, NotificationTier> {
        return if (context != null) {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val ts = prefs.getLong(KEY_PREFIX_TIMESTAMP + threatId, 0L)
            val sevName = prefs.getString(KEY_PREFIX_SEVERITY + threatId, null)
            val tier = try {
                if (sevName != null) NotificationTier.valueOf(sevName) else NotificationTier.NONE
            } catch (_: Exception) {
                NotificationTier.NONE
            }
            ts to tier
        } else {
            val ts = inMemoryCooldown[threatId] ?: 0L
            val tier = inMemoryTier[threatId] ?: NotificationTier.NONE
            ts to tier
        }
    }

    @Synchronized
    fun recordNotificationSent(
        context: Context? = null,
        threatId: String,
        tier: NotificationTier,
        timestamp: Long = System.currentTimeMillis()
    ) {
        inMemoryCooldown[threatId] = timestamp
        inMemoryTier[threatId] = tier
        if (context != null) {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit()
                .putLong(KEY_PREFIX_TIMESTAMP + threatId, timestamp)
                .putString(KEY_PREFIX_SEVERITY + threatId, tier.name)
                .apply()
        }
    }

    /**
     * Unified entry point for dispatching threat notifications from any service or worker.
     * Separates policy decision, cooldown check, notification delivery, and cooldown recording.
     * Returns true ONLY if the notification was actually delivered.
     */
    fun handleScanVerdict(
        context: Context,
        scanResult: UnifiedScanResponse,
        sourcePackage: String,
        targetDisplay: String
    ): Boolean {
        val decision = shouldSendThreatNotification(scanResult)
        if (!decision.shouldPostNotification) {
            android.util.Log.i("SmartNotification", "Policy suppressed alert: Tier=${decision.tier} for $targetDisplay")
            return false
        }

        val threatId = computeThreatFingerprint(targetDisplay, scanResult.classification)
        val targetCooldownId = computeThreatFingerprint(targetDisplay, "_target_")
        val now = System.currentTimeMillis()

        if (shouldSuppressNotification(context, threatId, decision.tier, now) ||
            shouldSuppressNotification(context, targetCooldownId, decision.tier, now)
        ) {
            android.util.Log.i("SmartNotification", "Deduplicator suppressed alert in cooldown: $threatId for $targetDisplay")
            return false
        }

        val delivered = postNotification(context, scanResult, sourcePackage, targetDisplay, decision, threatId)
        if (delivered) {
            val deliveredAt = System.currentTimeMillis()
            recordNotificationSent(context, threatId, decision.tier, deliveredAt)
            recordNotificationSent(context, targetCooldownId, decision.tier, deliveredAt)
        }
        return delivered
    }

    internal fun postNotification(
        context: Context,
        scanResult: UnifiedScanResponse,
        sourcePackage: String,
        targetDisplay: String,
        decision: NotificationDecision,
        threatId: String
    ): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                android.util.Log.w("SmartNotification", "POST_NOTIFICATIONS permission not granted; delivery skipped.")
                return false
            }
        }

        ensureNotificationChannel(context)

        val appLabel = try {
            val pm = context.packageManager
            val appInfo = pm.getApplicationInfo(sourcePackage, 0)
            pm.getApplicationLabel(appInfo).toString()
        } catch (_: Exception) {
            sourcePackage
        }

        val intent = Intent(context, GuardianInterceptActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("scan_id", scanResult.scan_id)
            putExtra("target_url", targetDisplay)
            putExtra("classification", scanResult.classification)
            putExtra("score", scanResult.risk_score.toInt())
            putExtra("source_app", appLabel)
            putExtra("threat_id", threatId)
        }

        val notificationId = threatId.hashCode()
        val pendingIntent = PendingIntent.getActivity(
            context,
            notificationId,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val bigMessage = buildString {
            appendLine("App: $appLabel")
            appendLine("Verdict: ${scanResult.classification} (Risk: ${scanResult.risk_score.toInt()}/100)")
            appendLine("Evidence: ${decision.detailReason}")
            append("Target: $targetDisplay")
        }

        val isCritical = decision.tier == NotificationTier.CRITICAL_ALERT

        val builder = NotificationCompat.Builder(context, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(decision.title)
            .setContentText(decision.summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigMessage))
            .setContentIntent(pendingIntent)
            .setPriority(decision.priority)
            .setCategory(if (isCritical) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_STATUS)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)

        if (isCritical) {
            builder.setVibrate(longArrayOf(0, 250, 150, 250))
            builder.setFullScreenIntent(pendingIntent, true)
            builder.setDefaults(NotificationCompat.DEFAULT_ALL)
        } else {
            builder.setVibrate(longArrayOf(0, 150, 100))
        }

        return try {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build())
            android.util.Log.i("SmartNotification", "Posted alert [ID=$notificationId]: ${decision.title} for $targetDisplay")
            true
        } catch (secEx: SecurityException) {
            android.util.Log.w("SmartNotification", "Notification delivery blocked by SecurityException: ${secEx.message}")
            false
        }
    }

    fun ensureNotificationChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "SecureShield Security Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "High-priority security alerts for intercepted malicious links and files"
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 250, 150, 250)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setShowBadge(true)
            }
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private val GMAIL_THREAT_CLASSIFICATIONS = setOf("Suspicious", "Deceptive", "Phishing", "Malware")

    /**
     * Evaluates and posts a privacy-safe notification for genuine Gmail threats
     * (Suspicious, Deceptive, Phishing, Malware). Safe or failed/unknown scans
     * never trigger notifications, and duplicate message IDs are suppressed.
     */
    fun handleGmailScanVerdict(
        context: Context,
        scanResult: UnifiedScanResponse,
        subject: String?,
        messageId: String?
    ): Boolean {
        if (scanResult.status == "failed_scan" || scanResult.status == "local_heuristic_scan") {
            return false
        }
        val matchedClass = GMAIL_THREAT_CLASSIFICATIONS.firstOrNull {
            it.equals(scanResult.classification, ignoreCase = true)
        } ?: return false

        val dedupeTarget = messageId?.takeIf(String::isNotBlank) ?: scanResult.scan_id
        val threatId = computeThreatFingerprint("gmail:$dedupeTarget", matchedClass)
        val tier = if (matchedClass == "Phishing" || matchedClass == "Malware") {
            NotificationTier.CRITICAL_ALERT
        } else {
            NotificationTier.SECURITY_WARNING
        }

        if (shouldSuppressNotification(context, threatId, tier)) {
            return false
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return false
        }

        ensureNotificationChannel(context)

        val safeSubject = subject
            ?.let { com.secureshield.ai.history.ScanHistorySanitizer.sanitizeDisplayText(it) }
            ?.takeIf(String::isNotBlank)
            ?.take(60)
            ?: "Suspicious email in your Gmail inbox"

        val briefReason = scanResult.risk_assessment.reasons
            .firstOrNull { it.isNotBlank() }
            ?.let { com.secureshield.ai.history.ScanHistorySanitizer.sanitizeDisplayText(it) }
            ?.take(120)
            ?: "Suspicious indicators detected in this email."

        val openResultIntent = Intent(context, com.secureshield.ai.ScanHistoryActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("scan_id", scanResult.scan_id)
        }
        val notificationId = threatId.hashCode()
        val pendingIntent = PendingIntent.getActivity(
            context,
            notificationId,
            openResultIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val title = "${matchedClass.uppercase()} Email Detected"
        val publicNotification = NotificationCompat.Builder(context, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("SecureShield AI Security Alert")
            .setContentText("$matchedClass email detected. Open SecureShield AI to review.")
            .build()

        val builder = NotificationCompat.Builder(context, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(safeSubject)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$safeSubject\n$briefReason"))
            .setContentIntent(pendingIntent)
            .addAction(0, "Review Result", pendingIntent)
            .setPriority(if (tier == NotificationTier.CRITICAL_ALERT) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification)
            .setAutoCancel(true)

        return try {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build())
            recordNotificationSent(context, threatId, tier)
            true
        } catch (_: SecurityException) {
            false
        }
    }

    /**
     * Resets notification history (used for unit tests and cache clearance).
     */
    @Synchronized
    fun resetCooldownState(context: Context? = null) {
        inMemoryCooldown.clear()
        inMemoryTier.clear()
        context?.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)?.edit()?.clear()?.apply()
    }
}
