package com.secureshield.ai

import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.Manifest
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.BadParcelableException
import android.provider.OpenableColumns
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import android.widget.EditText
import android.widget.ImageView
import androidx.appcompat.app.AlertDialog
import java.net.ConnectException
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.widget.SwitchCompat
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.android.gms.auth.api.signin.GoogleSignInOptions
import com.google.android.gms.auth.api.signin.GoogleSignInAccount
import com.google.android.gms.auth.api.signin.GoogleSignInStatusCodes
import com.google.android.gms.common.api.Scope
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.api.services.gmail.GmailScopes
import android.graphics.Color
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.engine.OnDeviceHeuristicEngine
import com.secureshield.ai.network.ClientIdProvider
import com.secureshield.ai.network.ServerSettings
import com.secureshield.ai.network.ProbeResult
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.network.FeedbackRequest
import com.secureshield.ai.network.MalformedScanResponseException
import com.secureshield.ai.network.UnifiedScanResponseParser
import com.secureshield.ai.network.fileBytesAsBackendJsonValue
import com.secureshield.ai.feedback.FeedbackSubmissionManager
import com.secureshield.ai.feedback.FeedbackSubmissionResult
import com.secureshield.ai.feedback.FeedbackSubmissionUiPolicy
import com.secureshield.ai.history.ScanHistoryRecord
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.background.BackgroundProtectionManager
import com.secureshield.ai.background.ProcessedMessageStore
import com.secureshield.ai.accessibility.UniversalLinkGuardManager
import com.secureshield.ai.share.ShareDispatchResult
import com.secureshield.ai.share.SharedFileReadResult
import com.secureshield.ai.share.SharedIntentPayload
import com.secureshield.ai.share.SharedIntentRouter
import com.secureshield.ai.share.SharedScanKind
import com.google.gson.JsonParseException
import com.google.gson.stream.MalformedJsonException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.text.DateFormat
import java.util.Date

class MainActivity : AppCompatActivity() {

    private lateinit var badgeCategory: TextView
    private lateinit var textTarget: TextView
    private lateinit var textScore: TextView
    private lateinit var textReasons: TextView
    private lateinit var textAction: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var btnScanGmail: View
    
    private lateinit var layoutFeedback: LinearLayout
    private lateinit var btnThumbUp: View
    private lateinit var btnThumbDown: View
    private lateinit var textFeedbackStatus: TextView

    private lateinit var switchUniversalGuard: SwitchCompat
    private lateinit var textUniversalGuardStatus: TextView
    private lateinit var btnAccessibilitySettings: View
    private lateinit var btnViewDetails: View

    private var switchNetworkProtection: SwitchCompat? = null
    private var textNetworkProtectionStatus: TextView? = null
    private var textNetworkProtectionMetrics: TextView? = null
    private var textNetworkBackendStatus: TextView? = null
    private var textNetworkConflictNotice: TextView? = null
    
    private var currentResult: UnifiedScanResponse? = null
    private var currentResultSourceType = "unknown"
    private var gmailScanInProgress = false
    private var gmailSessionInvalid = false
    private var currentAuditState = com.secureshield.ai.audit.AuditExecutionState.IDLE
    private var authSessionRejected = false
    private val scanCoordinator = com.secureshield.ai.network.ScanRequestCoordinator()
    private var lastRateLimitToastMs = 0L
    private val deepNeuralAuditManager by lazy {
        com.secureshield.ai.audit.DeepNeuralAuditManager(
            apiProvider = { ApiClient.api },
            tokenProvider = { com.secureshield.ai.auth.UserSessionManager.getAuthToken(applicationContext) },
            clientIdProvider = { ClientIdProvider.getClientId(applicationContext) }
        )
    }
    private val feedbackSubmissionManager by lazy {
        FeedbackSubmissionManager { request -> ApiClient.api.sendFeedback(request) }
    }
    private val scanHistoryRepositoryDelegate = lazy {
        val userDbName = com.secureshield.ai.auth.UserSessionManager.getUserDatabaseName(applicationContext)
        ScanHistoryRepository(applicationContext, userDbName)
    }
    private val scanHistoryRepository by scanHistoryRepositoryDelegate

    private var latestUpdateResult: com.secureshield.ai.update.UpdateCheckResult? = null
    private var dismissedUpdateVersionCode: Int? = null
    private val appUpdateCoordinator by lazy {
        com.secureshield.ai.update.AppUpdateCoordinator(apiProvider = { ApiClient.api })
    }

    private val playUpdateLauncher =
        registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
            if (result.resultCode == RESULT_CANCELED) {
                findViewById<TextView>(R.id.text_app_update_status)?.text =
                    "Update cancelled. Your login, scan history, and settings remain intact."
                Toast.makeText(this, "Update cancelled.", Toast.LENGTH_SHORT).show()
            } else if (result.resultCode != RESULT_OK) {
                findViewById<TextView>(R.id.text_app_update_status)?.text =
                    "Play Store update did not complete. You can retry anytime."
            }
        }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                com.secureshield.ai.vpn.NetworkProtectionManager.startVpnService(this)
                Toast.makeText(this, "Network DNS Shield started.", Toast.LENGTH_SHORT).show()
            } else {
                com.secureshield.ai.vpn.NetworkProtectionManager.setUserEnabled(this, false)
                Toast.makeText(
                    this,
                    "VPN permission declined. Network DNS Shield remains off.",
                    Toast.LENGTH_LONG
                ).show()
            }
            updateNetworkProtectionUi()
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) {
                Toast.makeText(
                    this,
                    "Notifications are off. Threat alerts will not appear until you enable them in system settings.",
                    Toast.LENGTH_LONG
                ).show()
            }
        }

    private val filePickerLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) {
            processSelectedFile(uri)
        }
    }

    private val googleSignInLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        var account: GoogleSignInAccount? = null
        var statusCode: Int? = null
        try {
            account = GoogleSignIn.getSignedInAccountFromIntent(result.data)
                .getResult(com.google.android.gms.common.api.ApiException::class.java)
        } catch (error: com.google.android.gms.common.api.ApiException) {
            statusCode = error.statusCode
        } catch (_: Exception) {
            statusCode = if (result.resultCode != RESULT_OK) GoogleSignInStatusCodes.SIGN_IN_CANCELLED else null
        }

        when (GmailOAuthOutcomeMapper.classify(account != null, statusCode, GoogleSignInStatusCodes.SIGN_IN_CANCELLED)) {
            GmailOAuthOutcome.AUTHORIZED -> processUnreadMessages(account!!)
            GmailOAuthOutcome.CANCELLED, GmailOAuthOutcome.FAILED -> {
                scanDemoGmailMessage("DEMO MESSAGE - not from your inbox")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Session check: If user is not authenticated, redirect to LoginActivity
        if (!com.secureshield.ai.auth.UserSessionManager.isLoggedIn(this)) {
            val loginIntent = Intent(this, LoginActivity::class.java)
            loginIntent.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            startActivity(loginIntent)
            finish()
            return
        }

        setContentView(R.layout.activity_main)
        
        badgeCategory = findViewById(R.id.badge_category)
        textTarget = findViewById(R.id.text_target)
        textScore = findViewById(R.id.text_score)
        textReasons = findViewById(R.id.text_reasons)
        textAction = findViewById(R.id.text_action)
        progressBar = findViewById(R.id.progress_bar)
        btnScanGmail = findViewById(R.id.btn_scan_gmail)
        btnViewDetails = findViewById(R.id.btn_view_details)
        
        layoutFeedback = findViewById(R.id.layout_feedback)
        btnThumbUp = findViewById(R.id.btn_thumb_up)
        btnThumbDown = findViewById(R.id.btn_thumb_down)
        textFeedbackStatus = findViewById(R.id.text_feedback_status)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel("SS_ALERTS", "SecureShield Alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "High-priority instant alerts for detected security threats"
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 250, 150, 250)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setShowBadge(true)
                setBypassDnd(true)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }

        ensureNotificationPermission()

        btnThumbUp.setOnClickListener { submitFeedback("up") }
        btnThumbDown.setOnClickListener { submitFeedback("down") }

        val switchBackgroundProtection = findViewById<SwitchCompat>(R.id.switch_background_protection)
        val textBackgroundStatus = findViewById<TextView>(R.id.text_background_status)

        switchBackgroundProtection.isChecked = BackgroundProtectionManager.isEnabled(this)
        updateBackgroundStatusText(textBackgroundStatus)

        switchBackgroundProtection.setOnCheckedChangeListener { _, isChecked ->
            if (BackgroundProtectionManager.isEnabled(this) != isChecked) {
                BackgroundProtectionManager.setEnabled(this, isChecked)
                updateBackgroundStatusText(textBackgroundStatus)
                findViewById<SwitchCompat>(R.id.switch_inbox_tab_protection)?.isChecked = isChecked
                if (isChecked) {
                    Toast.makeText(this, "Periodic background checks enabled.", Toast.LENGTH_SHORT).show()
                }
            }
        }

        switchUniversalGuard = findViewById(R.id.switch_universal_guard)
        textUniversalGuardStatus = findViewById(R.id.text_universal_guard_status)
        btnAccessibilitySettings = findViewById(R.id.btn_accessibility_settings)

        switchNetworkProtection = findViewById(R.id.switch_network_protection)
        textNetworkProtectionStatus = findViewById(R.id.text_network_protection_status)
        textNetworkProtectionMetrics = findViewById(R.id.text_network_protection_metrics)
        textNetworkBackendStatus = findViewById(R.id.text_network_backend_status)
        textNetworkConflictNotice = findViewById(R.id.text_network_conflict_notice)

        updateUniversalGuardUi()
        updateNetworkProtectionUi()

        switchNetworkProtection?.setOnClickListener {
            val wantEnable = switchNetworkProtection?.isChecked == true
            if (!wantEnable) {
                com.secureshield.ai.vpn.NetworkProtectionManager.stopVpnService(this)
                updateNetworkProtectionUi()
                Toast.makeText(this, "Network DNS Shield stopped.", Toast.LENGTH_SHORT).show()
            } else {
                if (com.secureshield.ai.vpn.NetworkProtectionManager.isAnotherVpnActive(this)) {
                    switchNetworkProtection?.isChecked = false
                    updateNetworkProtectionUi()
                    AlertDialog.Builder(this)
                        .setTitle("Another VPN Is Active")
                        .setMessage("Android allows only one active VPN at a time. Disconnect your current VPN before enabling SecureShield Network DNS Shield.")
                        .setPositiveButton("OK", null)
                        .show()
                    return@setOnClickListener
                }
                val prepareIntent = com.secureshield.ai.vpn.NetworkProtectionManager.prepareVpn(this)
                if (prepareIntent != null) {
                    switchNetworkProtection?.isChecked = false
                    vpnPermissionLauncher.launch(prepareIntent)
                } else {
                    com.secureshield.ai.vpn.NetworkProtectionManager.startVpnService(this)
                    updateNetworkProtectionUi()
                }
            }
        }

        btnAccessibilitySettings.setOnClickListener {
            promptAndOpenAccessibilitySettings()
        }

        switchUniversalGuard.setOnClickListener {
            val isServiceOn = UniversalLinkGuardManager.isServiceEnabledInSettings(this)
            if (!isServiceOn) {
                switchUniversalGuard.isChecked = false
                promptAndOpenAccessibilitySettings()
            } else {
                val isNowChecked = switchUniversalGuard.isChecked
                UniversalLinkGuardManager.setUserPreferenceEnabled(this, isNowChecked)
                updateUniversalGuardUi()
                val msg = if (isNowChecked) "Guardian Mode active across all apps." else "Guardian Mode paused."
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            }
        }

        btnScanGmail.setOnClickListener {
            beginGmailScan()
        }
        btnScanGmail.setOnLongClickListener {
            scanDemoGmailMessage()
            true
        }

        findViewById<View>(R.id.btn_quick_scan_text)?.setOnClickListener {
            showCustomInputScanDialog()
        }

        findViewById<View>(R.id.btn_quick_scan_file)?.setOnClickListener {
            filePickerLauncher.launch("*/*")
        }

        findViewById<View>(R.id.btn_deep_audit)?.setOnClickListener {
            runDeepNeuralAudit()
        }

        btnViewDetails.setOnClickListener {
            currentResult?.let { showScanDetailDialog(it) }
        }

        ServerSettings.init(this)

        findViewById<TextView>(R.id.text_app_title)?.setOnLongClickListener {
            showServerConfigDialog()
            true
        }

        findViewById<Button>(R.id.btn_scan_history)?.setOnClickListener {
            startActivity(Intent(this, ScanHistoryActivity::class.java))
        }

        setupBottomNavigation()
        setupInboxTab()
        setupSettingsTab()
        checkForAppUpdatesOnStartup()
        startAnimations()
        refreshSystemTelemetry()
        setupSplashScreenTransition()

        handleIntent(intent)
    }

    private fun setupSplashScreenTransition() {
        val splashOverlay = findViewById<View>(R.id.layout_splash_overlay) ?: return
        val splashLogo = findViewById<ImageView>(R.id.splash_logo_image)
        val splashGlowRing = findViewById<View>(R.id.splash_glow_ring)
        val splashStatusText = findViewById<TextView>(R.id.splash_status_text)
        val mainDashboard = findViewById<View>(R.id.layout_main_dashboard)

        splashOverlay.visibility = View.VISIBLE
        splashOverlay.alpha = 1.0f
        mainDashboard?.alpha = 0.0f
        mainDashboard?.scaleX = 0.96f
        mainDashboard?.scaleY = 0.96f

        splashLogo?.apply {
            scaleX = 0.82f
            scaleY = 0.82f
            alpha = 0.0f
            animate()
                .scaleX(1.0f)
                .scaleY(1.0f)
                .alpha(1.0f)
                .setDuration(600)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }

        splashGlowRing?.let { ring ->
            val pulseX = ObjectAnimator.ofFloat(ring, View.SCALE_X, 0.95f, 1.18f, 0.95f)
            val pulseY = ObjectAnimator.ofFloat(ring, View.SCALE_Y, 0.95f, 1.18f, 0.95f)
            val pulseAlpha = ObjectAnimator.ofFloat(ring, View.ALPHA, 0.35f, 0.8f, 0.35f)
            pulseX.repeatCount = ObjectAnimator.INFINITE
            pulseY.repeatCount = ObjectAnimator.INFINITE
            pulseAlpha.repeatCount = ObjectAnimator.INFINITE
            pulseX.duration = 1600
            pulseY.duration = 1600
            pulseAlpha.duration = 1600
            AnimatorSet().apply {
                playTogether(pulseX, pulseY, pulseAlpha)
                start()
            }
        }

        splashOverlay.postDelayed({
            if (isFinishing || isDestroyed) return@postDelayed
            splashStatusText?.text = "AEGIS DEFENSE ARMED"

            splashOverlay.animate()
                .alpha(0.0f)
                .scaleX(1.06f)
                .scaleY(1.06f)
                .setDuration(450)
                .setInterpolator(AccelerateDecelerateInterpolator())
                .withEndAction {
                    splashOverlay.visibility = View.GONE
                }
                .start()

            mainDashboard?.animate()
                ?.alpha(1.0f)
                ?.scaleX(1.0f)
                ?.scaleY(1.0f)
                ?.setDuration(450)
                ?.setInterpolator(DecelerateInterpolator())
                ?.start()
        }, 1100)
    }

    private fun setupBottomNavigation() {
        val bottomNav = findViewById<BottomNavigationView>(R.id.bottom_navigation)
        val homeTab = findViewById<View>(R.id.layout_home_tab)
        val inboxTab = findViewById<View>(R.id.layout_inbox_tab)
        val historyTab = findViewById<View>(R.id.layout_history_tab)
        val settingsTab = findViewById<View>(R.id.layout_settings_tab)

        bottomNav?.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_home -> {
                    homeTab?.visibility = View.VISIBLE
                    inboxTab?.visibility = View.GONE
                    historyTab?.visibility = View.GONE
                    settingsTab?.visibility = View.GONE
                    true
                }
                R.id.nav_inbox -> {
                    homeTab?.visibility = View.GONE
                    inboxTab?.visibility = View.VISIBLE
                    historyTab?.visibility = View.GONE
                    settingsTab?.visibility = View.GONE
                    updateInboxTab()
                    true
                }
                R.id.nav_history -> {
                    homeTab?.visibility = View.GONE
                    inboxTab?.visibility = View.GONE
                    historyTab?.visibility = View.VISIBLE
                    settingsTab?.visibility = View.GONE
                    loadHistoryTab()
                    true
                }
                R.id.nav_settings -> {
                    homeTab?.visibility = View.GONE
                    inboxTab?.visibility = View.GONE
                    historyTab?.visibility = View.GONE
                    settingsTab?.visibility = View.VISIBLE
                    updateSettingsTab()
                    true
                }
                else -> false
            }
        }

        findViewById<View>(R.id.btn_top_settings)?.setOnClickListener {
            bottomNav?.selectedItemId = R.id.nav_settings
        }

        findViewById<View>(R.id.btn_clear_history_tab)?.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Clear Scan Log?")
                .setMessage("This will remove all local history entries.")
                .setPositiveButton("Clear") { _, _ ->
                    lifecycleScope.launch {
                        scanHistoryRepository.deleteAll()
                        loadHistoryTab()
                        refreshTelemetryMetrics()
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        refreshTelemetryMetrics()
    }

    private fun loadHistoryTab() {
        val container = findViewById<LinearLayout>(R.id.container_history_items) ?: return
        val emptyCard = findViewById<View>(R.id.card_history_empty)
        container.removeAllViews()

        lifecycleScope.launch {
            val records = scanHistoryRepository.getPage(limit = 30, offset = 0)
            if (records.isEmpty()) {
                emptyCard?.visibility = View.VISIBLE
                container.visibility = View.GONE
            } else {
                emptyCard?.visibility = View.GONE
                container.visibility = View.VISIBLE
                records.forEach { record ->
                    container.addView(createHistoryRow(record))
                }
            }
        }
    }

    private fun createHistoryRow(record: ScanHistoryRecord): View {
        val row = layoutInflater.inflate(R.layout.item_history_card, null, false)
        val textSourceDate = row.findViewById<TextView>(R.id.history_item_source_and_date)
        val badge = row.findViewById<TextView>(R.id.history_item_badge)
        val textSummary = row.findViewById<TextView>(R.id.history_item_summary)
        val btnDetails = row.findViewById<View>(R.id.history_item_btn_details)
        val btnDelete = row.findViewById<View>(R.id.history_item_btn_delete)

        textSourceDate.text = "${record.sourceType.uppercase()} • ${formatTimestamp(record.timestampMillis)}"
        badge.text = record.classification.uppercase()

        when (record.classification.lowercase()) {
            "safe" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_safe)
                badge.setTextColor(0xFF10B981.toInt())
            }
            "suspicious", "deceptive" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_warning)
                badge.setTextColor(0xFFF59E0B.toInt())
            }
            "phishing", "malware" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_threat)
                badge.setTextColor(0xFFEF4444.toInt())
            }
            else -> {
                badge.setBackgroundResource(R.drawable.bg_badge_neutral)
                badge.setTextColor(0xFFFFFFFF.toInt())
            }
        }

        textSummary.text = "Risk: ${formatScore(record.riskScore)}/100 • Conf: ${(record.confidence * 100).toInt()}%"
        btnDetails.setOnClickListener { showRecordDetails(record) }
        btnDelete.setOnClickListener {
            lifecycleScope.launch {
                scanHistoryRepository.delete(record.scanId)
                loadHistoryTab()
            }
        }
        row.setOnClickListener { showRecordDetails(record) }
        return row
    }

    private fun showRecordDetails(record: ScanHistoryRecord) {
        val details = buildString {
            appendLine("Classification: ${record.classification}")
            appendLine("Risk score: ${formatScore(record.riskScore)} / 100")
            appendLine("Confidence: ${(record.confidence * 100).toInt()}%")
            appendLine("Source: ${record.sourceType}")
            appendLine("Scanned: ${formatTimestamp(record.timestampMillis)}")
            appendLine("Feedback: ${record.feedbackState ?: "Not submitted locally"}")
            appendLine()
            appendLine("Reasons:")
            if (record.reasons.isEmpty()) appendLine("None") else record.reasons.forEach { appendLine("• $it") }
            appendLine()
            appendLine("Recommended action:")
            appendLine(record.recommendedAction.ifBlank { "None" })
            appendLine()
            appendLine("Flags:")
            appendLine(record.flags.takeIf(List<String>::isNotEmpty)?.joinToString() ?: "None")
        }
        AlertDialog.Builder(this)
            .setTitle("${record.classification} scan")
            .setMessage(details)
            .setPositiveButton("Close", null)
            .show()
    }

    private fun setupInboxTab() {
        val switchInboxTabProtection = findViewById<SwitchCompat>(R.id.switch_inbox_tab_protection)
        val switchBackgroundProtection = findViewById<SwitchCompat>(R.id.switch_background_protection)
        val textBackgroundStatus = findViewById<TextView>(R.id.text_background_status)

        switchInboxTabProtection?.isChecked = BackgroundProtectionManager.isEnabled(this)

        switchInboxTabProtection?.setOnCheckedChangeListener { _, isChecked ->
            if (BackgroundProtectionManager.isEnabled(this) != isChecked) {
                BackgroundProtectionManager.setEnabled(this, isChecked)
                switchBackgroundProtection?.isChecked = isChecked
                updateBackgroundStatusText(textBackgroundStatus)
                val msg = if (isChecked) "WorkManager background loop active (every 15 min)." else "Inbox background loop paused."
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            }
        }

        findViewById<View>(R.id.btn_inbox_sync_now)?.setOnClickListener {
            beginGmailScan()
        }

        findViewById<View>(R.id.btn_inbox_card_scan_demo)?.setOnClickListener {
            scanDemoGmailMessage("Triaging sample phishing lure...")
        }

        updateInboxTab()
    }

    private fun updateInboxTab() {
        val switchInboxTabProtection = findViewById<SwitchCompat>(R.id.switch_inbox_tab_protection)
        switchInboxTabProtection?.isChecked = BackgroundProtectionManager.isEnabled(this)
        val accountText = findViewById<TextView>(R.id.text_inbox_account)
        val account = GoogleSignIn.getLastSignedInAccount(this)
        if (account?.email != null) {
            accountText?.text = "Connected: ${account.email}"
        } else {
            accountText?.text = "Zero-Knowledge In-Memory Audit"
        }

        lifecycleScope.launch {
            val records = scanHistoryRepository.getPage(limit = 100, offset = 0)
            val emailRecords = records.filter { it.sourceType == "gmail" || it.sourceType == "demo" }
            val auditedCount = emailRecords.size
            val threatCount = emailRecords.count { it.classification != "Safe" }

            findViewById<TextView>(R.id.text_inbox_audited_count)?.text = "$auditedCount"
            val threatsView = findViewById<TextView>(R.id.text_inbox_threats_count)
            threatsView?.text = "$threatCount"
            threatsView?.setTextColor(
                ContextCompat.getColor(
                    this@MainActivity,
                    if (threatCount > 0) R.color.threat_critical else R.color.threat_safe
                )
            )
            val integrityScore = if (auditedCount == 0) 100 else maxOf(0, 100 - (threatCount * 25))
            findViewById<TextView>(R.id.text_inbox_stored_count)?.text = "$integrityScore%"

            val streamContainer = findViewById<LinearLayout>(R.id.container_inbox_triaged_stream)
            val cleanCard = findViewById<View>(R.id.card_inbox_clean_status)
            val badgeView = findViewById<TextView>(R.id.text_inbox_detection_badge)

            if (emailRecords.isEmpty()) {
                cleanCard?.visibility = View.VISIBLE
                streamContainer?.visibility = View.GONE
                badgeView?.text = "ALL CLEAR"
                badgeView?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_safe))
                badgeView?.setBackgroundResource(R.drawable.bg_status_pill_online)
            } else {
                cleanCard?.visibility = View.GONE
                streamContainer?.visibility = View.VISIBLE
                streamContainer?.removeAllViews()
                emailRecords.take(5).forEach { record ->
                    streamContainer?.addView(createHistoryRow(record))
                }
                if (threatCount > 0) {
                    badgeView?.text = "$threatCount THREAT${if (threatCount > 1) "S" else ""}"
                    badgeView?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_critical))
                    badgeView?.setBackgroundResource(R.drawable.bg_badge_threat)
                } else {
                    badgeView?.text = "ALL CLEAR"
                    badgeView?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_safe))
                    badgeView?.setBackgroundResource(R.drawable.bg_status_pill_online)
                }
            }
        }
    }

    private fun setupSettingsTab() {
        findViewById<View>(R.id.row_setting_accessibility)?.setOnClickListener {
            promptAndOpenAccessibilitySettings()
        }
        findViewById<View>(R.id.row_setting_notifications)?.setOnClickListener {
            ensureNotificationPermission()
        }
        findViewById<View>(R.id.row_setting_server)?.setOnClickListener {
            showServerConfigDialog()
        }
        findViewById<View>(R.id.btn_app_update)?.setOnClickListener {
            handleAppUpdateAction()
        }
        findViewById<View>(R.id.btn_auth_sign_out)?.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Log Out of Shield?")
                .setMessage("Your current session and local vault will be secured.")
                .setPositiveButton("Log Out") { _, _ ->
                    val token = com.secureshield.ai.auth.UserSessionManager.getAuthToken(this)
                    if (!token.isNullOrBlank()) {
                        lifecycleScope.launch(Dispatchers.IO) {
                            runCatching { ApiClient.api.logout(token) }
                        }
                    }
                    com.secureshield.ai.auth.UserSessionManager.clearSession(this)
                    val loginIntent = Intent(this, LoginActivity::class.java)
                    loginIntent.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
                    startActivity(loginIntent)
                    finish()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
        updateSettingsTab()
    }

    private fun updateSettingsTab() {
        val serverText = findViewById<TextView>(R.id.text_setting_current_server)
        serverText?.text = "Configured: ${ServerSettings.getServerUrl(this)}"

        val userNameText = findViewById<TextView>(R.id.text_auth_user_name)
        val userEmailText = findViewById<TextView>(R.id.text_auth_user_email)
        val userDbText = findViewById<TextView>(R.id.text_auth_user_db)

        userNameText?.text = com.secureshield.ai.auth.UserSessionManager.getUserFullName(this)
        userEmailText?.text = com.secureshield.ai.auth.UserSessionManager.getUserEmail(this)
        userDbText?.text = "Vault Database: ${com.secureshield.ai.auth.UserSessionManager.getUserDatabaseName(this)}"

        findViewById<TextView>(R.id.text_current_app_version)?.text =
            "Current: v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"
    }

    private fun checkForAppUpdatesOnStartup() {
        lifecycleScope.launch {
            val check = appUpdateCoordinator.checkForUpdates(this@MainActivity)
            if (isFinishing || isDestroyed) return@launch
            latestUpdateResult = check
            applyUpdateCheckUi(check)
            if (check.status == com.secureshield.ai.update.UpdateAvailabilityStatus.UPDATE_AVAILABLE &&
                dismissedUpdateVersionCode != check.availableVersionCode
            ) {
                showUpdateAvailableDialog(check)
            }
        }
    }

    private fun showUpdateAvailableDialog(check: com.secureshield.ai.update.UpdateCheckResult) {
        val notes = check.releaseNotes.ifBlank { "Security, stability, and compatibility improvements." }
        val message = buildString {
            appendLine("Current version: v${check.currentVersionName} (${check.currentVersionCode})")
            appendLine("Latest version: v${check.availableVersionName} (${check.availableVersionCode})")
            appendLine()
            append("Release notes:\n$notes")
        }
        AlertDialog.Builder(this)
            .setTitle("New Update Available")
            .setMessage(message)
            .setPositiveButton("UPDATE NOW") { _, _ ->
                startPendingAppUpdate(check)
            }
            .setNegativeButton("Later") { _, _ ->
                dismissedUpdateVersionCode = check.availableVersionCode
            }
            .setOnCancelListener {
                dismissedUpdateVersionCode = check.availableVersionCode
            }
            .show()
    }

    private fun handleAppUpdateAction() {
        val btnUpdate = findViewById<Button>(R.id.btn_app_update)
        val statusView = findViewById<TextView>(R.id.text_app_update_status)

        val pending = latestUpdateResult
        if (pending != null && pending.status == com.secureshield.ai.update.UpdateAvailabilityStatus.UPDATE_AVAILABLE) {
            startPendingAppUpdate(pending)
            return
        }

        btnUpdate?.isEnabled = false
        statusView?.text = "Checking for updates..."
        lifecycleScope.launch {
            val check = appUpdateCoordinator.checkForUpdates(this@MainActivity)
            latestUpdateResult = check
            btnUpdate?.isEnabled = true
            applyUpdateCheckUi(check)
            if (check.status == com.secureshield.ai.update.UpdateAvailabilityStatus.UPDATE_AVAILABLE) {
                showUpdateAvailableDialog(check)
            }
        }
    }

    private fun applyUpdateCheckUi(check: com.secureshield.ai.update.UpdateCheckResult) {
        val btnUpdate = findViewById<Button>(R.id.btn_app_update)
        val availableView = findViewById<TextView>(R.id.text_available_app_version)
        val statusView = findViewById<TextView>(R.id.text_app_update_status)
        when (check.status) {
            com.secureshield.ai.update.UpdateAvailabilityStatus.UP_TO_DATE -> {
                availableView?.text = "Available: v${check.availableVersionName} (${check.availableVersionCode})"
                statusView?.text = "You are on the latest version."
                btnUpdate?.text = "Check Update"
            }
            com.secureshield.ai.update.UpdateAvailabilityStatus.UPDATE_AVAILABLE -> {
                availableView?.text = "Available: v${check.availableVersionName} (${check.availableVersionCode})"
                statusView?.text = check.releaseNotes.ifBlank { "New update ready to install." }
                btnUpdate?.text = "UPDATE NOW"
            }
            com.secureshield.ai.update.UpdateAvailabilityStatus.ERROR -> {
                availableView?.text = "Available: Unavailable"
                statusView?.text = check.errorMessage ?: "Could not check for updates."
                btnUpdate?.text = "Retry"
            }
        }
    }

    private fun startPendingAppUpdate(pending: com.secureshield.ai.update.UpdateCheckResult) {
        val btnUpdate = findViewById<Button>(R.id.btn_app_update)
        val statusView = findViewById<TextView>(R.id.text_app_update_status)

        if (pending.channel == com.secureshield.ai.update.UpdateChannel.GOOGLE_PLAY) {
            btnUpdate?.isEnabled = false
            statusView?.text = "Starting Google Play in-app update..."
            lifecycleScope.launch {
                val playPair = com.secureshield.ai.update.PlayInAppUpdateHelper.queryPlayUpdate(this@MainActivity)
                btnUpdate?.isEnabled = true
                if (playPair != null && playPair.second != null &&
                    com.secureshield.ai.update.PlayInAppUpdateHelper.startUpdateFlow(
                        playPair.first,
                        playPair.second!!,
                        playUpdateLauncher
                    )
                ) {
                    statusView?.text = "Google Play update flow opened."
                } else {
                    statusView?.text = "Could not launch Play update flow. Please update via Play Store."
                }
            }
            return
        }

        val downloadUrl = pending.downloadUrl
        val expectedSha = pending.expectedSha256
        if (downloadUrl.isNullOrBlank() || expectedSha.isNullOrBlank()) return

        if (!com.secureshield.ai.update.DirectApkUpdater.canRequestPackageInstalls(this)) {
            statusView?.text = "Allow app installs in Android Settings to install verified updates."
            Toast.makeText(
                this,
                "Enable 'Allow from this source' in Settings, then tap UPDATE NOW again.",
                Toast.LENGTH_LONG
            ).show()
            startActivity(com.secureshield.ai.update.DirectApkUpdater.buildInstallPermissionIntent(this))
            return
        }

        val progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            max = 100
            setPadding(48, 24, 48, 8)
        }
        val progressText = TextView(this).apply {
            text = "Downloading SecureShield AI v${pending.availableVersionName}..."
            setPadding(48, 24, 48, 0)
        }
        val container = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            addView(progressText)
            addView(progressBar)
        }
        val progressDialog = AlertDialog.Builder(this)
            .setTitle("Downloading Update")
            .setView(container)
            .setCancelable(false)
            .create()
        progressDialog.show()

        btnUpdate?.isEnabled = false
        statusView?.text = "Downloading update..."
        lifecycleScope.launch {
            val (apkFile, verification) = com.secureshield.ai.update.DirectApkUpdater.downloadAndVerifyApk(
                context = this@MainActivity,
                downloadUrl = downloadUrl,
                expectedSha256 = expectedSha,
                onProgress = { bytesRead, totalBytes ->
                    runOnUiThread {
                        if (totalBytes > 0L) {
                            val pct = ((bytesRead * 100L) / totalBytes).toInt().coerceIn(0, 100)
                            progressBar.isIndeterminate = false
                            progressBar.progress = pct
                            progressText.text = "Downloading v${pending.availableVersionName}... $pct%"
                            statusView?.text = "Downloading update ($pct%)..."
                        } else {
                            progressText.text = "Downloading v${pending.availableVersionName}... (${bytesRead / 1024} KB)"
                        }
                    }
                }
            )
            if (progressDialog.isShowing) progressDialog.dismiss()
            btnUpdate?.isEnabled = true
            if (apkFile != null && verification is com.secureshield.ai.update.ApkVerificationResult.Valid) {
                statusView?.text = "Verified SHA-256 & signature. Opening Android installer..."
                startActivity(com.secureshield.ai.update.DirectApkUpdater.buildPackageInstallerIntent(this@MainActivity, apkFile))
            } else {
                val reason = (verification as? com.secureshield.ai.update.ApkVerificationResult.Invalid)?.reason
                    ?: "Verification failed."
                statusView?.text = "Update rejected: $reason"
                Toast.makeText(this@MainActivity, "Update rejected: $reason", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun startAnimations() {
        // Hero Shield Glow Breathing / Pulsing animation
        val glowView = findViewById<ImageView>(R.id.img_hero_shield_glow)
        if (glowView != null) {
            val scaleX = ObjectAnimator.ofFloat(glowView, "scaleX", 1f, 1.08f, 1f).apply {
                duration = 2400
                repeatCount = ObjectAnimator.INFINITE
                interpolator = AccelerateDecelerateInterpolator()
            }
            val scaleY = ObjectAnimator.ofFloat(glowView, "scaleY", 1f, 1.08f, 1f).apply {
                duration = 2400
                repeatCount = ObjectAnimator.INFINITE
                interpolator = AccelerateDecelerateInterpolator()
            }
            val alpha = ObjectAnimator.ofFloat(glowView, "alpha", 0.7f, 1.0f, 0.7f).apply {
                duration = 2400
                repeatCount = ObjectAnimator.INFINITE
                interpolator = AccelerateDecelerateInterpolator()
            }
            AnimatorSet().apply {
                playTogether(scaleX, scaleY, alpha)
                start()
            }
        }

        // Staggered cards entrance
        val cards = listOfNotNull(
            findViewById<View>(R.id.card_guardian),
            findViewById<View>(R.id.card_gmail),
            findViewById<View>(R.id.layout_verdict_card)
        )
        cards.forEachIndexed { index, card ->
            card.alpha = 0f
            card.translationY = 24f
            card.animate()
                .alpha(1f)
                .translationY(0f)
                .setDuration(350L)
                .setStartDelay(80L * index)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }
    }

    private fun updateHeroProtectionState(latestThreat: Boolean = false) {
        val isGuardianPref = UniversalLinkGuardManager.isUserPreferenceEnabled(this)
        val isServiceEnabled = UniversalLinkGuardManager.isServiceEnabledInSettings(this)
        val isAuthenticated = !authSessionRejected &&
            com.secureshield.ai.auth.UserSessionManager.isLoggedIn(this) &&
            !com.secureshield.ai.auth.UserSessionManager.getAuthToken(this).isNullOrBlank()
        val display = com.secureshield.ai.audit.SecurityStatusPolicy.evaluate(
            com.secureshield.ai.audit.SecurityStatusInput(
                isAuthenticated = isAuthenticated,
                authRejected = authSessionRejected,
                auditState = currentAuditState,
                latestThreatDetected = latestThreat,
                backendReachable = ApiClient.isServerAwake,
                guardianActive = isGuardianPref && isServiceEnabled,
                guardianSetupRequired = isGuardianPref && !isServiceEnabled,
                vpnActive = com.secureshield.ai.vpn.NetworkProtectionManager.isVpnRunning
            )
        )

        val imgShield = findViewById<ImageView>(R.id.img_hero_shield) ?: return
        val imgGlow = findViewById<ImageView>(R.id.img_hero_shield_glow) ?: return
        val textTitle = findViewById<TextView>(R.id.text_hero_title) ?: return
        val textSubtitle = findViewById<TextView>(R.id.text_hero_subtitle) ?: return

        textTitle.text = display.title
        textSubtitle.text = display.subtitle
        when (display.tone) {
            com.secureshield.ai.audit.ShieldVisualTone.THREAT -> {
                imgShield.setImageResource(R.drawable.ic_shield_alert)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_threat)
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.threat_critical))
            }
            com.secureshield.ai.audit.ShieldVisualTone.SAFE -> {
                imgShield.setImageResource(R.drawable.ic_shield_protected)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_safe)
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            }
            com.secureshield.ai.audit.ShieldVisualTone.WARNING -> {
                imgShield.setImageResource(R.drawable.ic_shield_alert)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_warning)
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
            }
            com.secureshield.ai.audit.ShieldVisualTone.NEUTRAL -> {
                imgShield.setImageResource(R.drawable.ic_shield_off)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_neutral)
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            }
        }
    }

    private fun runDeepNeuralAudit() {
        val btnAudit = findViewById<View>(R.id.btn_deep_audit)
        btnAudit?.isEnabled = false
        currentAuditState = com.secureshield.ai.audit.AuditExecutionState.RUNNING
        updateHeroProtectionState()

        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
        val clipText = clipboard?.primaryClip?.getItemAt(0)?.text?.toString()?.trim()
        val auditTarget = if (!clipText.isNullOrBlank() && clipText.length > 4) {
            if (clipText.startsWith("http://", true) || clipText.startsWith("https://", true)) {
                ScanInput(url = clipText, source_channel = "deep_audit")
            } else {
                ScanInput(text = clipText, source_channel = "deep_audit")
            }
        } else {
            null
        }

        progressBar.visibility = View.VISIBLE
        layoutFeedback.visibility = View.GONE
        btnViewDetails.visibility = View.GONE
        badgeCategory.visibility = View.VISIBLE
        badgeCategory.text = "Audit Running..."
        badgeCategory.setBackgroundResource(R.drawable.bg_badge_neutral)
        badgeCategory.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
        textTarget.text = auditTarget?.url ?: auditTarget?.text?.take(120) ?: "Backend Engines & Threat Feeds"
        textTarget.visibility = View.VISIBLE
        textScore.text = "Executing authenticated multi-engine audit..."
        textReasons.text = "Verifying session, backend readiness, and detection engines..."
        textAction.visibility = View.GONE

        lifecycleScope.launch {
            try {
                when (val outcome = deepNeuralAuditManager.runAudit(auditTarget)) {
                    is com.secureshield.ai.audit.DeepAuditOutcome.Success -> {
                        authSessionRejected = false
                        ApiClient.isServerAwake = true
                        currentAuditState = com.secureshield.ai.audit.AuditExecutionState.COMPLETED
                        val result = outcome.scanResponse
                        currentResult = result
                        currentResultSourceType = "deep_audit"

                        withContext(Dispatchers.IO) {
                            scanHistoryRepository.saveCompletedScan(result, "deep_audit")
                        }
                        refreshTelemetryMetrics()
                        updateInboxTab()

                        badgeCategory.text = "${result.classification} (Deep Audit)"
                        applyVerdictBadgeStyle(result.classification)
                        val confidencePct = (result.risk_assessment.confidence * 100).toInt()
                        textScore.text = "Risk Score: ${formatScore(result.risk_score)} / 100 (Conf: ${confidencePct}%)"
                        textReasons.text = "Engines (${result.completed_engines}/${result.total_engines}): ${outcome.enginesSummary} • Threat Feed URLs: ${outcome.feedUrlsCount}"
                        textAction.text = result.risk_assessment.recommended_action.ifBlank { "Audit complete." }
                        textAction.visibility = View.VISIBLE
                        layoutFeedback.visibility = View.VISIBLE
                        btnViewDetails.visibility = View.VISIBLE
                        btnViewDetails.setOnClickListener { showScanDetailDialog(result) }

                        updateHeroProtectionState(latestThreat = isThreatClassification(result.classification))
                    }
                    is com.secureshield.ai.audit.DeepAuditOutcome.AuthRequired -> {
                        authSessionRejected = true
                        currentAuditState = com.secureshield.ai.audit.AuditExecutionState.FAILED
                        badgeCategory.text = "Audit Failed (Auth Required)"
                        badgeCategory.setBackgroundResource(R.drawable.bg_badge_warning)
                        badgeCategory.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_warning))
                        textScore.text = "Authentication Required (HTTP ${outcome.httpCode})"
                        textReasons.text = outcome.message
                        textAction.text = "Tap here to sign in again and refresh your session"
                        textAction.visibility = View.VISIBLE
                        textAction.setOnClickListener {
                            com.secureshield.ai.auth.UserSessionManager.clearSession(this@MainActivity)
                            startActivity(Intent(this@MainActivity, LoginActivity::class.java))
                            finish()
                        }
                        updateHeroProtectionState(latestThreat = false)
                        Toast.makeText(this@MainActivity, outcome.message, Toast.LENGTH_LONG).show()
                    }
                    is com.secureshield.ai.audit.DeepAuditOutcome.Failed -> {
                        currentAuditState = com.secureshield.ai.audit.AuditExecutionState.FAILED
                        badgeCategory.text = "Audit Failed"
                        badgeCategory.setBackgroundResource(R.drawable.bg_badge_warning)
                        badgeCategory.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_warning))
                        textScore.text = outcome.httpCode?.let { "Backend Error (HTTP $it)" } ?: "Backend Unavailable"
                        textReasons.text = outcome.message
                        textAction.text = "Check backend connection and retry"
                        textAction.visibility = View.VISIBLE
                        updateHeroProtectionState(latestThreat = false)
                        Toast.makeText(this@MainActivity, outcome.message, Toast.LENGTH_LONG).show()
                    }
                }
            } finally {
                progressBar.visibility = View.GONE
                btnAudit?.isEnabled = true
            }
        }
    }

    private fun refreshTelemetryMetrics() {
        lifecycleScope.launch {
            val stats = scanHistoryRepository.getStats()
            findViewById<TextView>(R.id.text_telemetry_audited)?.text = "${stats.totalScans} AUDITED"
            val threatsView = findViewById<TextView>(R.id.text_telemetry_threats)
            threatsView?.text = "${stats.threatScans} ${if (stats.threatScans == 1) "THREAT" else "THREATS"}"
            threatsView?.setTextColor(
                ContextCompat.getColor(
                    this@MainActivity,
                    if (stats.threatScans > 0) R.color.threat_critical else R.color.threat_safe
                )
            )
        }
    }

    override fun onCreateOptionsMenu(menu: Menu?): Boolean {
        menuInflater.inflate(R.menu.menu_main, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_advanced_settings -> {
                showServerConfigDialog()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    private fun ensureNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun submitFeedback(value: String) {
        val result = currentResult ?: return
        val request = FeedbackRequest(
            scan_id = result.scan_id,
            user_feedback = if (value == "up" || value == "positive" || value == "correct") "positive" else "negative",
            classification_at_scan_time = result.classification,
            risk_score_at_scan_time = result.risk_score,
            confidence_at_scan_time = result.risk_assessment.confidence,
            source_type = currentResultSourceType
        )
        // Optimistic UI: disable buttons immediately
        btnThumbUp.isEnabled = false
        btnThumbDown.isEnabled = false
        textFeedbackStatus.text = "Submitting..."
        textFeedbackStatus.visibility = View.VISIBLE

        lifecycleScope.launch {
            when (val submission = feedbackSubmissionManager.submit(request)) {
                FeedbackSubmissionResult.Submitted -> {
                    if (currentResult?.scan_id == request.scan_id) {
                        btnThumbUp.isEnabled = false
                        btnThumbDown.isEnabled = false
                        textFeedbackStatus.text = "Feedback recorded ✓"
                        textFeedbackStatus.visibility = View.VISIBLE
                        lifecycleScope.launch(Dispatchers.IO) {
                            scanHistoryRepository.updateFeedbackState(request.scan_id, request.user_feedback)
                        }
                        Toast.makeText(this@MainActivity, "Feedback saved.", Toast.LENGTH_SHORT).show()
                    }
                }
                FeedbackSubmissionResult.AlreadySubmitted -> {
                    if (currentResult?.scan_id == request.scan_id) {
                        btnThumbUp.isEnabled = false
                        btnThumbDown.isEnabled = false
                        textFeedbackStatus.text = "Already submitted"
                        textFeedbackStatus.visibility = View.VISIBLE
                    }
                }
                FeedbackSubmissionResult.InProgress ->
                    Toast.makeText(this@MainActivity, "Feedback submission is already in progress.", Toast.LENGTH_SHORT).show()
                is FeedbackSubmissionResult.HttpFailure -> {
                    if (currentResult?.scan_id == request.scan_id) {
                        btnThumbUp.isEnabled = true
                        btnThumbDown.isEnabled = true
                        textFeedbackStatus.visibility = View.GONE
                    }
                    Toast.makeText(this@MainActivity, "Feedback could not be sent (HTTP ${submission.statusCode}). The scan result is still available; retry later.", Toast.LENGTH_LONG).show()
                }
                is FeedbackSubmissionResult.MalformedResponse -> {
                    if (currentResult?.scan_id == request.scan_id) {
                        btnThumbUp.isEnabled = true
                        btnThumbDown.isEnabled = true
                        textFeedbackStatus.visibility = View.GONE
                    }
                    Toast.makeText(this@MainActivity, "Server response was malformed.", Toast.LENGTH_SHORT).show()
                }
                FeedbackSubmissionResult.NetworkFailure -> {
                    if (currentResult?.scan_id == request.scan_id) {
                        btnThumbUp.isEnabled = true
                        btnThumbDown.isEnabled = true
                        textFeedbackStatus.visibility = View.GONE
                    }
                    Toast.makeText(this@MainActivity, "Could not reach server to submit feedback.", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun updateUniversalGuardUi() {
        val isServiceOn = UniversalLinkGuardManager.isServiceEnabledInSettings(this)
        val isUserPrefOn = UniversalLinkGuardManager.isUserPreferenceEnabled(this)
        switchUniversalGuard.isChecked = isUserPrefOn && isServiceOn

        val setupLayout = findViewById<View>(R.id.layout_guardian_setup)
        if (isUserPrefOn && !isServiceOn) {
            textUniversalGuardStatus.text = "Setup required (Permission missing)"
            textUniversalGuardStatus.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
            setupLayout?.visibility = View.VISIBLE
        } else if (isUserPrefOn && isServiceOn) {
            textUniversalGuardStatus.text = "Guardian Active (Monitoring apps)"
            textUniversalGuardStatus.setTextColor(ContextCompat.getColor(this, R.color.threat_safe))
            setupLayout?.visibility = View.GONE
        } else {
            textUniversalGuardStatus.text = "Guardian Paused"
            textUniversalGuardStatus.setTextColor(ContextCompat.getColor(this, R.color.text_muted))
            setupLayout?.visibility = View.GONE
        }

        updateHeroProtectionState()
    }

    private fun updateNetworkProtectionUi() {
        val snap = com.secureshield.ai.vpn.NetworkProtectionManager.snapshot(this)
        switchNetworkProtection?.isChecked = snap.vpnRunning
        textNetworkProtectionStatus?.text = if (snap.vpnRunning) {
            "Active • ${snap.statusLabel}"
        } else {
            snap.statusLabel
        }
        val statusColor = if (snap.vpnRunning) R.color.threat_safe else R.color.text_muted
        textNetworkProtectionStatus?.setTextColor(ContextCompat.getColor(this, statusColor))

        val lastDnsStr = if (snap.lastDnsInspectionMillis > 0L) {
            DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(snap.lastDnsInspectionMillis))
        } else {
            "Never"
        }
        textNetworkProtectionMetrics?.text =
            "Domains: ${snap.domainsChecked} • Blocked: ${snap.threatsBlocked} • Last DNS: $lastDnsStr"
        textNetworkBackendStatus?.text =
            "Cloud Sync: ${snap.backendStatus} • Feed: ${snap.feedFreshness}"

        if (snap.otherVpnActive) {
            textNetworkConflictNotice?.text =
                "Another VPN is currently active. Android allows only one VPN connection at a time."
            textNetworkConflictNotice?.visibility = View.VISIBLE
        } else if (snap.userEnabled && !snap.vpnRunning &&
            com.secureshield.ai.vpn.NetworkProtectionManager.prepareVpn(this) != null
        ) {
            textNetworkConflictNotice?.text =
                "VPN permission is required to monitor DNS queries."
            textNetworkConflictNotice?.visibility = View.VISIBLE
        } else {
            textNetworkConflictNotice?.visibility = View.GONE
        }
    }

    private fun promptAndOpenAccessibilitySettings() {
        AlertDialog.Builder(this)
            .setTitle("Enable Guardian Mode")
            .setMessage(
                "Guardian Mode scans on-screen links and messages in real time across WhatsApp, Instagram, browsers, and all apps.\n\n" +
                "How to enable:\n" +
                "1. Tap 'Open Accessibility' -> 'Downloaded apps' -> 'SecureShield Universal Link Guard' -> Turn ON.\n\n" +
                "⚠️ If Android says 'App was denied access' (Restricted Settings):\n" +
                "• Tap 'Allow in App Info' below.\n" +
                "• Tap the 3 dots (⋮) in the top-right corner.\n" +
                "• Tap 'Allow restricted settings', then return here and enable Accessibility."
            )
            .setPositiveButton("Open Accessibility") { _, _ ->
                UniversalLinkGuardManager.openAccessibilitySettings(this)
            }
            .setNeutralButton("Allow in App Info") { _, _ ->
                UniversalLinkGuardManager.openAppInfoSettings(this)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun beginGmailScan() {
        if (gmailScanInProgress) return
        gmailScanInProgress = true
        btnScanGmail.isEnabled = false
        val gmailScope = Scope(GmailScopes.GMAIL_READONLY)
        val account = GoogleSignIn.getLastSignedInAccount(this)
        if (!gmailSessionInvalid && account != null && GoogleSignIn.hasPermissions(account, gmailScope)) {
            processUnreadMessages(account)
            return
        }

        val options = GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
            .requestEmail()
            .requestScopes(gmailScope)
            .build()
        try {
            googleSignInLauncher.launch(GoogleSignIn.getClient(this, options).signInIntent)
        } catch (e: Exception) {
            Toast.makeText(this, "Failed to launch Google Sign-In: ${e.localizedMessage ?: "Unknown error"}", Toast.LENGTH_LONG).show()
        }
    }

    private fun processUnreadMessages(account: GoogleSignInAccount) {
        gmailSessionInvalid = false
        badgeCategory.text = "Scanning..."
        progressBar.visibility = View.VISIBLE

        lifecycleScope.launch {
            try {
                when (val fetch = GmailScanner(this@MainActivity, account).fetchUnreadMessages()) {
                    GmailFetchResult.NoUnreadMessages -> finishGmailFlow("No unread Gmail messages found.")
                    is GmailFetchResult.NoReadableMessages -> finishGmailFlow("Unread messages had no supported text body.")
                    is GmailFetchResult.Failure -> {
                        if (fetch.kind == GmailFailureKind.AUTHENTICATION_REQUIRED) gmailSessionInvalid = true
                        val msg = gmailFailureMessage(fetch.kind)
                        finishGmailFlow(msg)
                        showGmailFetchFailureDialog(msg)
                    }
                    is GmailFetchResult.Messages -> {
                        val pendingEmails = fetch.emails.filterNot {
                            ProcessedMessageStore.isProcessed(applicationContext, it.messageId)
                        }

                        if (pendingEmails.isEmpty()) {
                            finishGmailFlow("All ${fetch.emails.size} unread messages were already scanned.")
                            return@launch
                        }

                        badgeCategory.text = "Auditing unread emails..."

                        var scannedCount = 0
                        GmailEmailScanDispatcher.dispatch(pendingEmails) { email ->
                            textTarget.text = buildString {
                                appendLine("From: ${email.sender ?: "Unknown sender"}")
                                email.recipient?.let { appendLine("To: $it") }
                                email.subject?.let { appendLine("Subject: $it") }
                                append("Message: ${email.messageId}")
                            }
                            progressBar.visibility = View.VISIBLE
                            var scanSucceeded = false
                            executeScan(
                                input = email.toScanInput(),
                                notifyTitle = "Threat in email from ${email.sender ?: "unknown sender"}",
                                categorySuffix = "Email",
                                sourceType = "gmail",
                                onScanCompleted = { scanSucceeded = true }
                            ).join()
                            if (scanSucceeded) {
                                ProcessedMessageStore.markProcessed(applicationContext, email.messageId)
                                scannedCount++
                            }
                        }
                        finishGmailFlow(
                            if (scannedCount > 0) "Finished scanning $scannedCount new message(s)."
                            else "No new messages could be scanned."
                        )
                    }
                }
            } catch (_: Exception) {
                finishGmailFlow("An error occurred during Gmail scanning.")
            }
        }
    }

    private fun finishGmailFlow(toastMessage: String? = null) {
        gmailScanInProgress = false
        btnScanGmail.isEnabled = true
        progressBar.visibility = View.GONE
        toastMessage?.let { Toast.makeText(this, it, Toast.LENGTH_LONG).show() }
    }

    private fun gmailFailureMessage(kind: GmailFailureKind): String = when (kind) {
        GmailFailureKind.AUTHENTICATION_REQUIRED -> "Google authentication required. Please sign in again."
        GmailFailureKind.NETWORK -> "Could not reach Google services. Please check your connection."
        GmailFailureKind.TIMEOUT -> "Google sign-in timed out. Please try again."
        GmailFailureKind.API -> "Google Gmail service reported an error."
        GmailFailureKind.PERMISSION_DENIED -> "Gmail permission denied. Please grant required permissions."
        GmailFailureKind.MALFORMED_RESPONSE -> "Gmail response could not be parsed."
    }

    private fun showGmailSetupOrDemoDialog(statusCode: Int?) {
        val isDeveloperError = statusCode == 10 || statusCode == GoogleSignInStatusCodes.DEVELOPER_ERROR
        val message = if (isDeveloperError) {
            "Google Sign-In returned Status 10 (OAuth Configuration Required).\n\n" +
            "Direct Google OAuth in Android requires registering this APK's SHA-1 fingerprint in the Google Cloud Console for 'com.secureshield.ai'.\n\n" +
            "You can test SecureShield AI's multi-engine threat detection immediately using the options below:"
        } else {
            "Google Sign-In returned status ${statusCode ?: "unknown"}.\n\n" +
            "You can test threat scanning immediately with a sample phishing email or custom text:"
        }

        AlertDialog.Builder(this)
            .setTitle("Gmail Protection & AI Scanner")
            .setMessage(message)
            .setPositiveButton("Scan Phishing Sample") { _, _ ->
                scanDemoGmailMessage()
            }
            .setNeutralButton("Paste Text / URL") { _, _ ->
                showCustomInputScanDialog()
            }
            .setNegativeButton("OAuth Setup Info") { _, _ ->
                showOAuthSetupInfoDialog()
            }
            .show()
    }

    private fun showCustomInputScanDialog() {
        val inputEdit = EditText(this).apply {
            hint = "Paste email subject & body, SMS, message, or URL..."
            minLines = 4
            setPadding(36, 36, 36, 36)
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
            setHintTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_muted))
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 20, 48, 10)
            addView(inputEdit)
        }

        AlertDialog.Builder(this)
            .setTitle("Custom Threat Analyzer")
            .setMessage("Enter or paste any suspicious email, link, or message text to analyze with SecureShield AI:")
            .setView(container)
            .setPositiveButton("Scan with AI") { _, _ ->
                val textToScan = inputEdit.text.toString().trim()
                if (textToScan.isNotEmpty()) {
                    lifecycleScope.launch {
                        progressBar.visibility = View.VISIBLE
                        badgeCategory.text = "Scanning..."
                        textTarget.text = textToScan.take(120)
                        val input = if (textToScan.startsWith("http://") || textToScan.startsWith("https://")) {
                            ScanInput(url = textToScan)
                        } else {
                            ScanInput(text = textToScan)
                        }
                        executeScan(input, "Custom content scanned", "Custom", "manual").join()
                        progressBar.visibility = View.GONE
                    }
                } else {
                    Toast.makeText(this, "Please enter some text or URL to scan.", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun processSelectedFile(uri: Uri) {
        progressBar.visibility = View.VISIBLE
        layoutFeedback.visibility = View.GONE
        textFeedbackStatus.visibility = View.GONE
        badgeCategory.text = "Analyzing file..."
        lifecycleScope.launch {
            when (val result = readSharedFile(uri.toString())) {
                is SharedFileReadResult.Success -> {
                    textTarget.text = "File: ${result.fileName}"
                    textTarget.visibility = View.VISIBLE
                    val input = ScanInput(file_name = result.fileName, file_bytes = result.content)
                    executeScan(input, "File payload scanned", "File", "file")
                }
                is SharedFileReadResult.Failure -> {
                    progressBar.visibility = View.GONE
                    badgeCategory.text = "Error"
                    Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun showOAuthSetupInfoDialog() {
        val sha1 = "7E:66:D5:FD:FA:DF:00:72:A9:5F:CA:1B:0E:63:39:A5:1F:4D:54:8C"
        val packageName = "com.secureshield.ai"
        val infoText = "Package Name:\n$packageName\n\nDebug SHA-1:\n$sha1\n\nTo enable live Google Sign-In on your device:\n1. Open Google Cloud Console -> APIs & Services -> Credentials\n2. Create an OAuth 2.0 Client ID for Android with the Package Name and SHA-1 above\n3. Enable the Gmail API (GMAIL_READONLY scope)"

        AlertDialog.Builder(this)
            .setTitle("OAuth 2.0 Registration Info")
            .setMessage(infoText)
            .setPositiveButton("Copy SHA-1") { _, _ ->
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                val clip = android.content.ClipData.newPlainText("SHA-1", sha1)
                clipboard.setPrimaryClip(clip)
                Toast.makeText(this, "SHA-1 copied to clipboard.", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun showGmailFetchFailureDialog(message: String) {
        AlertDialog.Builder(this)
            .setTitle("Gmail Scan")
            .setMessage(message)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun scanDemoGmailMessage(statusText: String = "DEMO MESSAGE - not from your inbox") {
        gmailScanInProgress = true
        btnScanGmail.isEnabled = false
        progressBar.visibility = View.VISIBLE
        badgeCategory.text = statusText

        val demoEmail = GmailEmail(
            messageId = "demo-msg-${System.currentTimeMillis()}",
            sender = "security-alert@fakebank-update.xyz",
            recipient = "user@gmail.com",
            subject = "URGENT: Your account has been suspended",
            bodyText = "Dear customer, your account has been locked due to unauthorized activity. Please verify your identity immediately: http://192.168.1.1@secure-login-verify.xyz/account",
            embeddedUrls = listOf("http://192.168.1.1@secure-login-verify.xyz/account")
        )

        lifecycleScope.launch {
            badgeCategory.text = "Analyzing sample lure..."

            textTarget.text = buildString {
                appendLine("DEMO MESSAGE - not from your inbox")
                appendLine("From: ${demoEmail.sender}")
                demoEmail.recipient?.let { appendLine("To: $it") }
                demoEmail.subject?.let { appendLine("Subject: $it") }
                append("Message: ${demoEmail.messageId}")
            }
            executeScan(demoEmail.toScanInput(), "DEMO MESSAGE - not from your inbox", "Demo Email", "demo").join()
            finishGmailFlow("Demo scan complete: 1 message analyzed.")
        }
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent == null) return
        setIntent(intent)
        handleIntent(intent)
    }

    private val telemetryReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(context: android.content.Context?, intent: android.content.Intent?) {
            updateNetworkProtectionUi()
            refreshTelemetryMetrics()
            updateInboxTab()
            loadHistoryTab()
        }
    }

    override fun onResume() {
        super.onResume()
        ensureNotificationPermission()
        updateUniversalGuardUi()
        updateNetworkProtectionUi()
        updateHeroProtectionState()
        refreshSystemTelemetry()
        refreshTelemetryMetrics()
        updateInboxTab()
        try {
            val filter = android.content.IntentFilter("com.secureshield.ai.ACTION_TELEMETRY_UPDATED").apply {
                addAction(com.secureshield.ai.vpn.NetworkProtectionManager.ACTION_VPN_STATE_CHANGED)
            }
            androidx.core.content.ContextCompat.registerReceiver(
                this,
                telemetryReceiver,
                filter,
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED
            )
        } catch (_: Exception) {}
    }

    override fun onPause() {
        super.onPause()
        try {
            unregisterReceiver(telemetryReceiver)
        } catch (_: Exception) {}
    }

    private fun refreshSystemTelemetry() {
        lifecycleScope.launch(Dispatchers.IO) {
            val start = System.currentTimeMillis()
            val healthy = ApiClient.checkHealth()
            val elapsed = System.currentTimeMillis() - start
            withContext(Dispatchers.Main) {
                val textSysStatus = findViewById<TextView>(R.id.text_sys_status)
                val viewSysDot = findViewById<View>(R.id.view_sys_dot)
                val textTelemetryPing = findViewById<TextView>(R.id.text_telemetry_ping)

                if (healthy) {
                    textSysStatus?.text = "SYS ONLINE // CLOUD AI"
                    viewSysDot?.setBackgroundResource(R.drawable.bg_badge_safe)
                    textTelemetryPing?.text = "${elapsed}ms PING"
                    textTelemetryPing?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.cyber_cyan))
                } else {
                    textSysStatus?.text = "SYS ARMED // LOCAL SHIELD"
                    viewSysDot?.setBackgroundResource(R.drawable.bg_badge_warning)
                    textTelemetryPing?.text = "0ms LOCAL"
                    textTelemetryPing?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_safe))
                }
                updateHeroProtectionState()
            }
        }
    }

    private fun handleIntent(intent: Intent) {
        if (intent.action != Intent.ACTION_SEND) return

        val streamUri = getSharedStreamUri(intent)
        val sharedText = try {
            (intent.getCharSequenceExtra(Intent.EXTRA_TEXT)
                ?: intent.getCharSequenceExtra(Intent.EXTRA_HTML_TEXT))?.toString()
        } catch (_: RuntimeException) {
            null
        }
        val intentData = intent.data
        val dataUri = intentData?.toString()?.takeIf {
            it.startsWith("http://", ignoreCase = true) || it.startsWith("https://", ignoreCase = true)
        }
        val contentUri = streamUri ?: intentData?.takeIf {
            it.scheme == ContentResolver.SCHEME_CONTENT || it.scheme == ContentResolver.SCHEME_FILE
        }
        val mimeType = intent.type ?: contentUri?.let { uri ->
            try {
                contentResolver.getType(uri)
            } catch (_: SecurityException) {
                null
            }
        }
        val payload = SharedIntentPayload(
            action = intent.action,
            mimeType = mimeType,
            text = sharedText,
            streamUri = contentUri?.toString(),
            dataUri = dataUri
        )

        val result = SharedIntentRouter.dispatch(payload, ::readSharedFile) { input, kind ->
            progressBar.visibility = View.VISIBLE
            layoutFeedback.visibility = View.GONE
            textFeedbackStatus.visibility = View.GONE
            textTarget.text = when (kind) {
                SharedScanKind.FILE -> "File: ${input.file_name}"
                SharedScanKind.URL -> "URL:\n${input.url}"
                SharedScanKind.TEXT -> input.text.orEmpty()
            }
            val sourceType = when (kind) {
                SharedScanKind.FILE -> "file"
                SharedScanKind.URL -> "url"
                SharedScanKind.TEXT -> "share"
            }
            executeScan(input, "Shared content scanned", kind.label, sourceType)
        }
        if (result is ShareDispatchResult.Rejected) {
            progressBar.visibility = View.GONE
            layoutFeedback.visibility = View.GONE
            textFeedbackStatus.visibility = View.GONE
            badgeCategory.text = result.message
        }
    }

    private fun getSharedStreamUri(intent: Intent): Uri? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            (intent.getParcelableExtra<android.os.Parcelable>(Intent.EXTRA_STREAM) as? Uri)
        }
    } catch (_: SecurityException) {
        null
    }

    private fun readSharedFile(uriString: String): SharedFileReadResult {
        val uri = Uri.parse(uriString)
        var fileName = uri.lastPathSegment ?: "shared_file"
        var reportedSize = -1L
        try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIndex >= 0) fileName = cursor.getString(nameIndex) ?: fileName
                    if (sizeIndex >= 0) reportedSize = cursor.getLong(sizeIndex)
                }
            }
        } catch (_: SecurityException) {
            return SharedFileReadResult.Failure("Shared file permission was denied.")
        } catch (_: Exception) {
            return SharedFileReadResult.Failure("Shared file details could not be read.")
        }

        val maximumBytes = 10 * 1024 * 1024
        if (reportedSize > maximumBytes) {
            return SharedFileReadResult.Failure("Shared file is too large (maximum 10 MB).")
        }

        return try {
            val content = contentResolver.openInputStream(uri)?.use { input ->
                val output = ByteArrayOutputStream(minOf(maximumBytes, reportedSize.coerceAtLeast(0).toInt()))
                val buffer = ByteArray(8192)
                var totalBytes = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    totalBytes += count
                    if (totalBytes > maximumBytes) {
                        return SharedFileReadResult.Failure("Shared file is too large (maximum 10 MB).")
                    }
                    output.write(buffer, 0, count)
                }
                fileBytesAsBackendJsonValue(output.toByteArray())
            } ?: return SharedFileReadResult.Failure("Shared file could not be opened.")
            SharedFileReadResult.Success(fileName, content)
        } catch (_: SecurityException) {
            SharedFileReadResult.Failure("Shared file permission was denied.")
        } catch (error: IllegalArgumentException) {
            SharedFileReadResult.Failure(error.message ?: "Unsupported shared file encoding.")
        } catch (_: OutOfMemoryError) {
            SharedFileReadResult.Failure("Shared file is too large to process.")
        } catch (_: Exception) {
            SharedFileReadResult.Failure("Shared file could not be read.")
        }
    }

    private fun executeScan(
        input: ScanInput,
        notifyTitle: String,
        categorySuffix: String,
        sourceType: String = "unknown",
        onScanCompleted: ((UnifiedScanResponse) -> Unit)? = null
    ): Job {
        val resolvedInput = if (input.client_id.isNullOrBlank()) {
            input.copy(client_id = ClientIdProvider.getClientId(applicationContext))
        } else {
            input
        }
        currentResult = null
        layoutFeedback.visibility = View.GONE
        textFeedbackStatus.visibility = View.GONE
        textFeedbackStatus.text = ""
        btnThumbUp.isEnabled = true
        btnThumbDown.isEnabled = true
        btnViewDetails.visibility = View.GONE
        progressBar.visibility = View.VISIBLE
        badgeCategory.setOnClickListener(null)
        textReasons.setOnClickListener(null)
        return lifecycleScope.launch {
            // Stage 1: Zero-delay instant on-device evaluation (< 5ms)
            val preflightResult = withContext(Dispatchers.Default) {
                OnDeviceHeuristicEngine.scan(resolvedInput)
            }
            val isPreflightThreat = isThreatClassification(preflightResult.classification)
            if (isPreflightThreat) {
                android.util.Log.i("MainActivity", "⚡ Instant preflight risk indicator (<5ms): ${preflightResult.classification}")
                updateHeroProtectionState(latestThreat = true)
            }

            val wakingTimer = launch {
                if (ApiClient.isServerAwake) {
                    kotlinx.coroutines.delay(2500L)
                }
                badgeCategory.text = "Waking server..."
                textReasons.text = "Waking server..."
            }

            try {
                badgeCategory.visibility = View.VISIBLE
                badgeCategory.text = if (isPreflightThreat) "Verifying with Cloud AI..." else (if (!ApiClient.isServerAwake) "Waking server..." else "Scanning...")
                textReasons.text = if (!ApiClient.isServerAwake) "Waking server..." else "Analyzing threat indicators via SecureShield AI..."

                val scanKey = scanCoordinator.buildKey(resolvedInput)
                val cooldownSec = scanCoordinator.remainingCooldownSeconds()
                val result: UnifiedScanResponse = if (cooldownSec > 0) {
                    wakingTimer.cancel()
                    preflightResult.copy(
                        status = "local_heuristic_scan",
                        warnings = preflightResult.warnings + listOf(
                            "Cloud scanning temporarily limited",
                            "Retry available in $cooldownSec seconds",
                            "Offline protection remains active"
                        )
                    )
                } else try {
                    scanCoordinator.deduplicate(scanKey) {
                        val response = withTimeout(12000L) {
                            withContext(Dispatchers.IO) {
                                ApiClient.api.scan(resolvedInput)
                            }
                        }
                        val code = response.code()
                        if (response.isSuccessful && response.body() != null) {
                            ApiClient.isServerAwake = true
                            scanCoordinator.recordSuccess()
                            wakingTimer.cancel()
                            val parsed = UnifiedScanResponseParser.parse(response.body()!!)
                            val fullStatus = if (parsed.skipped_engines > 0 || parsed.completed_engines < parsed.total_engines) {
                                "partial_backend_scan"
                            } else {
                                "full_backend_scan"
                            }
                            parsed.copy(status = fullStatus)
                        } else if (code == 401 || code == 403) {
                            wakingTimer.cancel()
                            android.util.Log.e("MainActivity", "Authentication failure (HTTP $code)")
                            Toast.makeText(this@MainActivity, "Authentication failed (HTTP $code). Please check API credentials.", Toast.LENGTH_LONG).show()
                            preflightResult.copy(
                                status = "failed_scan",
                                warnings = listOf("[Authentication Error] Server rejected request credentials (HTTP $code).")
                            )
                        } else if (code == 429) {
                            wakingTimer.cancel()
                            val retryAfter = response.headers()["Retry-After"]?.toIntOrNull()
                            val waitSec = scanCoordinator.recordRateLimit(retryAfter)
                            android.util.Log.w("MainActivity", "Rate limit exceeded (HTTP 429), retry in ${waitSec}s")
                            val nowMs = System.currentTimeMillis()
                            if (nowMs - lastRateLimitToastMs >= 15_000L) {
                                lastRateLimitToastMs = nowMs
                                Toast.makeText(
                                    this@MainActivity,
                                    "Cloud scanning temporarily limited. Retry available in $waitSec seconds.",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                            preflightResult.copy(
                                status = "local_heuristic_scan",
                                warnings = preflightResult.warnings + listOf(
                                    "Cloud scanning temporarily limited",
                                    "Retry available in $waitSec seconds",
                                    "Offline protection remains active"
                                )
                            )
                        } else if (code == 400 || code == 422) {
                            wakingTimer.cancel()
                            android.util.Log.w("MainActivity", "Invalid payload (HTTP $code)")
                            Toast.makeText(this@MainActivity, "Scan payload rejected as invalid (HTTP $code).", Toast.LENGTH_LONG).show()
                            preflightResult.copy(
                                status = "failed_scan",
                                warnings = listOf("[Invalid Input] Server rejected payload as invalid (HTTP $code).")
                            )
                        } else {
                            wakingTimer.cancel()
                            android.util.Log.w("MainActivity", "Cloud backend returned HTTP $code; using on-device heuristics with degraded status.")
                            preflightResult.copy(
                                status = "local_heuristic_scan",
                                warnings = preflightResult.warnings + listOf(
                                    "Some scanning engines could not complete verification",
                                    "Offline protection remains active"
                                )
                            )
                        }
                    }
                } catch (e: Exception) {
                    wakingTimer.cancel()
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    android.util.Log.w("MainActivity", "Cloud connection offline or timed out; using on-device heuristics.")
                    preflightResult.copy(
                        status = "local_heuristic_scan",
                        warnings = preflightResult.warnings + listOf(
                            "Some scanning engines could not complete verification",
                            "Offline protection remains active"
                        )
                    )
                }

                currentResult = result
                currentResultSourceType = sourceType
                val isScanFailed = result.status == "failed_scan"
                if (result.status == "full_backend_scan" || result.status == "partial_backend_scan") {
                    authSessionRejected = false
                }
                if (!isScanFailed) {
                    lifecycleScope.launch(Dispatchers.IO) {
                        scanHistoryRepository.saveCompletedScan(result, sourceType)
                        withContext(Dispatchers.Main) {
                            refreshTelemetryMetrics()
                            updateInboxTab()
                        }
                    }
                    layoutFeedback.visibility = View.VISIBLE
                    btnViewDetails.visibility = View.VISIBLE
                    btnViewDetails.setOnClickListener { showScanDetailDialog(result) }
                } else {
                    authSessionRejected = result.warnings.any { it.contains("401") || it.contains("403") }
                    layoutFeedback.visibility = View.GONE
                    btnViewDetails.visibility = View.GONE
                }

                if (feedbackSubmissionManager.isSubmitted(result.scan_id)) {
                    btnThumbUp.isEnabled = false
                    btnThumbDown.isEnabled = false
                    textFeedbackStatus.text = "Already submitted"
                    textFeedbackStatus.visibility = View.VISIBLE
                } else {
                    btnThumbUp.isEnabled = true
                    btnThumbDown.isEnabled = true
                    textFeedbackStatus.visibility = View.GONE
                    textFeedbackStatus.text = ""
                }

                val isLocalFallback = result.status == "local_heuristic_scan" || result.scan_id.startsWith("local-")
                val isRateLimited = result.warnings.any { it.contains("Cloud scanning temporarily limited", ignoreCase = true) }
                val isPartialScan = result.status == "partial_backend_scan"
                val sourceBadge = when {
                    isScanFailed -> "Failed"
                    isRateLimited -> "Offline Protection"
                    isLocalFallback -> "Offline Fallback"
                    isPartialScan -> "$categorySuffix (Partial)"
                    else -> categorySuffix
                }
                badgeCategory.text = when {
                    isScanFailed -> "Scan Incomplete ($sourceBadge)"
                    isRateLimited && !isThreatClassification(result.classification) -> "Cloud scanning temporarily limited"
                    else -> "${result.classification} ($sourceBadge)"
                }
                applyVerdictBadgeStyle(result.classification)

                val confidencePct = (result.risk_assessment.confidence * 100).toInt()
                textScore.text = "Risk Score: ${formatScore(result.risk_score)} / 100 (Conf: ${confidencePct}%)"
                val assessment = result.risk_assessment
                val completedEngines = result.results.filter { it.status == "success" }.map { it.engine_name }
                val incompleteEngines = result.results.filter { it.status == "partial" || it.status == "error" }.map { it.engine_name }
                val explanationLines = buildList {
                    if (isRateLimited) {
                        add("Cloud scanning temporarily limited")
                        add("Offline protection remains active")
                    } else if (isPartialScan) {
                        add("Some scanning engines could not complete verification")
                        if (completedEngines.isNotEmpty()) add("Completed: ${completedEngines.joinToString()}")
                        if (incompleteEngines.isNotEmpty()) add("Incomplete: ${incompleteEngines.joinToString()}")
                    } else if (isLocalFallback) {
                        add("Offline protection remains active")
                    }
                    addAll(assessment.reasons)
                    if (assessment.flags.isNotEmpty()) add("Indicators: ${assessment.flags.joinToString()}")
                    assessment.evidence.forEach { item ->
                        add(item.description?.takeIf(String::isNotBlank) ?: "${item.key}: ${item.value}")
                    }
                    result.warnings.forEach { add(it) }
                }.distinct()
                textReasons.text = if (explanationLines.isNotEmpty()) explanationLines.first() else "No threats detected."
                textAction.setOnClickListener(null)
                if (isRateLimited) {
                    val rem = scanCoordinator.remainingCooldownSeconds()
                    textAction.text = if (rem > 0) "Retry available in $rem seconds (tap to retry when ready)" else "Tap to retry cloud verification"
                    textAction.visibility = View.VISIBLE
                    textAction.setOnClickListener {
                        val currentCooldown = scanCoordinator.remainingCooldownSeconds()
                        if (currentCooldown > 0) {
                            textAction.text = "Retry available in $currentCooldown seconds"
                        } else {
                            executeScan(resolvedInput, notifyTitle, categorySuffix, sourceType, onScanCompleted)
                        }
                    }
                } else if (isLocalFallback) {
                    textAction.text = "Offline protection remains active (tap to retry cloud scan)"
                    textAction.visibility = View.VISIBLE
                    textAction.setOnClickListener {
                        executeScan(resolvedInput, notifyTitle, categorySuffix, sourceType, onScanCompleted)
                    }
                } else if (result.risk_assessment.recommended_action.isNotBlank()) {
                    textAction.text = result.risk_assessment.recommended_action
                    textAction.visibility = View.VISIBLE
                } else {
                    textAction.visibility = View.GONE
                }

                val isThreat = !isScanFailed && isThreatClassification(result.classification)
                updateHeroProtectionState(latestThreat = isThreat)

                // Results are already rendered directly on screen in MainActivity HUD.
                // Critical threats are logged, and SmartNotificationManager enforces policy.
                if (isThreat && (result.classification.equals("Phishing", ignoreCase = true) || result.classification.equals("Malware", ignoreCase = true))) {
                    com.secureshield.ai.notification.SmartNotificationManager.handleScanVerdict(
                        this@MainActivity,
                        result,
                        packageName,
                        resolvedInput.url ?: resolvedInput.text ?: "Manual Scan"
                    )
                }
                onScanCompleted?.invoke(result)
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                badgeCategory.text = "Scan Completed"
            } finally {
                wakingTimer.cancel()
                progressBar.visibility = View.GONE
            }
        }
    }

    private fun applyVerdictBadgeStyle(classification: String) {
        when (classification.lowercase()) {
            "safe" -> {
                badgeCategory.setBackgroundResource(R.drawable.bg_badge_safe)
                badgeCategory.setTextColor(ContextCompat.getColor(this, R.color.threat_safe))
            }
            "suspicious", "deceptive" -> {
                badgeCategory.setBackgroundResource(R.drawable.bg_badge_warning)
                badgeCategory.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
            }
            "phishing", "malware" -> {
                badgeCategory.setBackgroundResource(R.drawable.bg_badge_threat)
                badgeCategory.setTextColor(ContextCompat.getColor(this, R.color.threat_critical))
            }
            else -> {
                badgeCategory.setBackgroundResource(R.drawable.bg_badge_neutral)
                badgeCategory.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            }
        }
    }

    private fun showScanDetailDialog(result: UnifiedScanResponse) {
        val view = layoutInflater.inflate(R.layout.dialog_scan_details, null)
        val badge = view.findViewById<TextView>(R.id.dialog_badge_classification)
        val textRisk = view.findViewById<TextView>(R.id.dialog_text_risk_score)
        val textConf = view.findViewById<TextView>(R.id.dialog_text_confidence)
        val textTarget = view.findViewById<TextView>(R.id.dialog_text_target)
        val textAction = view.findViewById<TextView>(R.id.dialog_text_action)
        val textReasons = view.findViewById<TextView>(R.id.dialog_text_reasons)
        val btnClose = view.findViewById<Button>(R.id.dialog_btn_close)

        badge.text = result.classification.uppercase()
        when (result.classification.lowercase()) {
            "safe" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_safe)
                badge.setTextColor(ContextCompat.getColor(this, R.color.threat_safe))
            }
            "suspicious", "deceptive" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_warning)
                badge.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
            }
            "phishing", "malware" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_threat)
                badge.setTextColor(ContextCompat.getColor(this, R.color.threat_critical))
            }
            else -> {
                badge.setBackgroundResource(R.drawable.bg_badge_neutral)
                badge.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            }
        }

        val confidencePct = (result.risk_assessment.confidence * 100).toInt()
        textRisk.text = "Risk Score: ${formatScore(result.risk_score)} / 100"
        textConf.text = "Confidence: ${confidencePct}%"

        val targetDisplay = this.textTarget.text.toString().takeIf { it.isNotBlank() } ?: "Scan ID: ${result.scan_id}"
        textTarget.text = "Target: $targetDisplay"

        textAction.text = result.risk_assessment.recommended_action.ifBlank { "No specific action required." }

        val explanationLines = buildList {
            addAll(result.risk_assessment.reasons)
            if (result.risk_assessment.flags.isNotEmpty()) add("Indicators: ${result.risk_assessment.flags.joinToString()}")
            result.risk_assessment.evidence.forEach { item ->
                add(item.description?.takeIf(String::isNotBlank) ?: "${item.key}: ${item.value}")
            }
            result.warnings.forEach { add("Warning: $it") }
        }.distinct()

        textReasons.text = if (explanationLines.isNotEmpty()) explanationLines.joinToString("\n• ", prefix = "• ") else "No specific threat indicators triggered."

        val containerEngines = view.findViewById<LinearLayout>(R.id.dialog_container_engines)
        if (containerEngines != null && result.results.isNotEmpty()) {
            containerEngines.removeAllViews()
            result.results.forEach { engine ->
                val engineRow = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, 10, 0, 10)
                }
                val headerRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = android.view.Gravity.CENTER_VERTICAL
                }
                val nameView = TextView(this).apply {
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    text = engine.engine_name.replace("_", " ").replaceFirstChar { it.uppercase() }
                    textSize = 13f
                    setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
                    setTypeface(null, android.graphics.Typeface.BOLD)
                }
                val isFlagged = engine.flags.isNotEmpty() || engine.risk_score >= 50f
                val statusView = TextView(this).apply {
                    text = if (isFlagged) "FLAGGED (${formatScore(engine.risk_score)})" else "CLEAN"
                    textSize = 10f
                    setTypeface(null, android.graphics.Typeface.BOLD)
                    setTextColor(if (isFlagged) ContextCompat.getColor(this@MainActivity, R.color.threat_critical) else ContextCompat.getColor(this@MainActivity, R.color.threat_safe))
                    setBackgroundResource(if (isFlagged) R.drawable.bg_badge_threat else R.drawable.bg_badge_safe)
                    setPadding(16, 4, 16, 4)
                }
                headerRow.addView(nameView)
                headerRow.addView(statusView)
                engineRow.addView(headerRow)

                if (engine.flags.isNotEmpty()) {
                    val flagsView = TextView(this).apply {
                        text = engine.flags.joinToString(" • ")
                        textSize = 11f
                        setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
                        setPadding(0, 4, 0, 0)
                    }
                    engineRow.addView(flagsView)
                }
                containerEngines.addView(engineRow)
            }
        }

        val dialog = AlertDialog.Builder(this)
            .setView(view)
            .create()

        btnClose.setOnClickListener { dialog.dismiss() }
        dialog.show()
    }

    private fun handleServerUnavailable(onRetry: (() -> Unit)? = null) {
        badgeCategory.text = "Service Unavailable"
        badgeCategory.setBackgroundResource(R.drawable.bg_badge_warning)
        badgeCategory.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
        textScore.text = "SecureShield protection service is unavailable."
        textReasons.text = "Please check your connection and try again."
        textAction.text = "Check connection and retry"
        badgeCategory.setOnClickListener(null)
        textReasons.setOnClickListener(null)
        showServerUnavailableDialog(onRetry)
    }

    private fun showServerUnavailableDialog(onRetry: (() -> Unit)? = null) {
        AlertDialog.Builder(this)
            .setTitle("Service Unavailable")
            .setMessage("SecureShield protection service is unavailable. Please check your connection and try again.")
            .setPositiveButton("Retry") { _, _ ->
                onRetry?.invoke()
            }
            .setNegativeButton("Dismiss", null)
            .show()
    }

    private fun showServerConfigDialog() {
        val view = layoutInflater.inflate(R.layout.dialog_server_settings, null)
        val editUrl = view.findViewById<EditText>(R.id.edit_server_url)
        val textStatus = view.findViewById<TextView>(R.id.text_connection_status)
        val btnTest = view.findViewById<Button>(R.id.btn_test_connection)
        val btnSave = view.findViewById<Button>(R.id.btn_save_settings)
        val btnUseCloud = view.findViewById<Button>(R.id.btn_use_cloud)
        val btnResetDefault = view.findViewById<Button>(R.id.btn_reset_default)

        var currentUrl = ServerSettings.getServerUrl(this)
        if (!ServerSettings.isEmulator() && ServerSettings.isEmulatorLoopbackUrl(currentUrl)) {
            currentUrl = ServerSettings.PRODUCTION_CLOUD_URL
            ServerSettings.saveServerUrl(this, currentUrl)
        }
        editUrl.setText(currentUrl)
        editUrl.setSelection(editUrl.text.length)

        btnUseCloud.setOnClickListener {
            editUrl.setText(ServerSettings.PRODUCTION_CLOUD_URL)
            editUrl.setSelection(editUrl.text.length)
            btnTest.performClick()
        }

        btnResetDefault.setOnClickListener {
            val target = if (!ServerSettings.isEmulator() && ServerSettings.isEmulatorLoopbackUrl(ServerSettings.getDefaultBaseUrl())) {
                ServerSettings.PRODUCTION_CLOUD_URL
            } else {
                ServerSettings.getDefaultBaseUrl()
            }
            editUrl.setText(target)
            editUrl.setSelection(editUrl.text.length)
            textStatus.visibility = View.GONE
        }

        val dialog = AlertDialog.Builder(this)
            .setTitle("Advanced / Developer Settings")
            .setView(view)
            .setNegativeButton("Cancel", null)
            .create()

        btnTest.setOnClickListener {
            val candidateUrl = editUrl.text.toString().trim()
            if (!ServerSettings.isValidServerUrl(candidateUrl)) {
                textStatus.visibility = View.VISIBLE
                textStatus.setTextColor(Color.RED)
                textStatus.text = "Invalid URL format. Must start with http:// or https://"
                return@setOnClickListener
            }
            if (!ServerSettings.isEmulator() && ServerSettings.isEmulatorLoopbackUrl(candidateUrl)) {
                textStatus.visibility = View.VISIBLE
                textStatus.setTextColor(Color.parseColor("#EF4444"))
                textStatus.text = "10.0.2.2 only works inside Android Emulator. On a physical phone, tap '☁️ Use Cloud Backend' or use your Wi-Fi LAN IP."
                return@setOnClickListener
            }

            btnTest.isEnabled = false
            btnTest.text = "TESTING..."
            textStatus.visibility = View.VISIBLE
            textStatus.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            textStatus.text = "Pinging endpoint (waking server if idle)..."

            lifecycleScope.launch {
                try {
                    when (val result = ApiClient.testConnection(candidateUrl)) {
                        is ProbeResult.Success -> {
                            textStatus.setTextColor(Color.parseColor("#10B981"))
                            textStatus.text = "✓ Connected! (Latency: ${result.latencyMs}ms)"
                        }
                        is ProbeResult.Failure -> {
                            textStatus.setTextColor(Color.parseColor("#EF4444"))
                            textStatus.text = "✗ Connection failed: ${result.message}"
                        }
                    }
                } finally {
                    btnTest.isEnabled = true
                    btnTest.text = "TEST CONNECTION"
                }
            }
        }

        btnSave.setOnClickListener {
            val candidateUrl = editUrl.text.toString().trim()
            if (!ServerSettings.isValidServerUrl(candidateUrl)) {
                textStatus.visibility = View.VISIBLE
                textStatus.setTextColor(Color.parseColor("#EF4444"))
                textStatus.text = "Invalid URL. Please enter a valid URL."
                return@setOnClickListener
            }
            if (!ServerSettings.isEmulator() && ServerSettings.isEmulatorLoopbackUrl(candidateUrl)) {
                textStatus.visibility = View.VISIBLE
                textStatus.setTextColor(Color.parseColor("#EF4444"))
                textStatus.text = "10.0.2.2 cannot be reached on a physical phone. Please use the Cloud Endpoint or your PC's Wi-Fi IP."
                return@setOnClickListener
            }
            val saved = ServerSettings.saveServerUrl(this, candidateUrl)
            if (saved) {
                Toast.makeText(this, "Server URL updated to: ${ServerSettings.getServerUrl(this)}", Toast.LENGTH_SHORT).show()
                updateSettingsTab()
                dialog.dismiss()
            } else {
                textStatus.visibility = View.VISIBLE
                textStatus.setTextColor(Color.parseColor("#EF4444"))
                textStatus.text = "Could not save server URL."
            }
        }

        dialog.show()
    }

    private fun isThreatClassification(classification: String): Boolean =
        classification.equals("Suspicious", ignoreCase = true) ||
            classification.equals("Deceptive", ignoreCase = true) ||
            classification.equals("Phishing", ignoreCase = true) ||
            classification.equals("Malware", ignoreCase = true)

    private fun updateBackgroundStatusText(textView: TextView) {
        val enabled = BackgroundProtectionManager.isEnabled(this)
        textView.text = if (enabled) "Background inbox scans enabled" else "Background Protection inactive"
        textView.setTextColor(
            if (enabled) ContextCompat.getColor(this, R.color.threat_safe)
            else ContextCompat.getColor(this, R.color.text_muted)
        )
    }

    private fun formatTimestamp(timestampMillis: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(timestampMillis))

    private fun formatScore(score: Float): String =
        String.format(java.util.Locale.US, "%.1f", score)

    override fun onDestroy() {
        if (scanHistoryRepositoryDelegate.isInitialized()) {
            scanHistoryRepository.close()
        }
        super.onDestroy()
    }
}
