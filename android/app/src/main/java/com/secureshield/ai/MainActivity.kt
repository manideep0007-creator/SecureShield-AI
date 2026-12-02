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
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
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
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.engine.OnDeviceHeuristicEngine
import com.secureshield.ai.network.ClientIdProvider
import com.secureshield.ai.network.ServerSettings
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.network.FeedbackRequest
import com.secureshield.ai.network.MalformedScanResponseException
import com.secureshield.ai.network.UnifiedScanResponseParser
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
import com.secureshield.ai.share.SharedFileReader
import com.secureshield.ai.share.SharedIntentPayload
import com.secureshield.ai.share.SharedIntentRouter
import com.secureshield.ai.share.SharedScanKind
import com.secureshield.ai.ui.MainActivityDialogs
import com.secureshield.ai.update.ApkVerificationResult
import com.secureshield.ai.update.AppUpdateCoordinator
import com.secureshield.ai.update.DirectApkUpdater
import com.secureshield.ai.update.PlayInAppUpdateHelper
import com.secureshield.ai.update.UpdateAvailabilityStatus
import com.secureshield.ai.update.UpdateChannel
import com.secureshield.ai.update.UpdateCheckResult
import com.google.gson.JsonParseException
import com.google.gson.stream.MalformedJsonException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import java.io.File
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
    
    private var currentResult: UnifiedScanResponse? = null
    private var currentResultSourceType = "unknown"
    private var currentGmailEmail: GmailEmail? = null
    private var gmailScanInProgress = false
    private var gmailSessionInvalid = false
    private var notificationPermissionPrompted = false
    private var lastRateLimitToastMs = 0L
    private var appUpdateCheckInProgress = false
    private var appUpdateDownloadJob: Job? = null
    private var activeUpdateProgressDialog: AlertDialog? = null
    private var loadHistoryJob: Job? = null
    private var pendingVerifiedApk: File? = null
    private var pendingUpdateVersionName: String? = null
    private val appUpdateCoordinator by lazy {
        AppUpdateCoordinator(
            apiProvider = { ApiClient.api },
            currentVersionCodeProvider = { AppUpdateCoordinator.getInstalledVersion(applicationContext).first },
            currentVersionNameProvider = { AppUpdateCoordinator.getInstalledVersion(applicationContext).second }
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

    private val installPermissionLauncher: androidx.activity.result.ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            val apk = pendingVerifiedApk
            val versionName = pendingUpdateVersionName ?: "update"
            if (apk != null && apk.exists()) {
                if (DirectApkUpdater.canRequestPackageInstalls(this)) {
                    pendingVerifiedApk = null
                    pendingUpdateVersionName = null
                    findViewById<TextView>(R.id.text_app_update_status)?.text =
                        "Opening Android installer for v$versionName..."
                    startActivity(DirectApkUpdater.buildPackageInstallerIntent(this, apk))
                } else {
                    findViewById<TextView>(R.id.text_app_update_status)?.text =
                        "Install permission not granted."
                    AlertDialog.Builder(this)
                        .setTitle("Install Permission Required")
                        .setMessage("Install permission was not granted. Enable 'Allow from this source' in Settings to install SecureShield AI v$versionName.")
                        .setPositiveButton("Open Settings") { _, _ ->
                            installPermissionLauncher.launch(DirectApkUpdater.buildInstallPermissionIntent(this))
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
            }
        }

    private val playUpdateLauncher =
        registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
            if (result.resultCode != RESULT_OK) {
                findViewById<TextView>(R.id.text_app_update_status)?.text =
                    "Play Store update was cancelled or did not complete."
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
            GmailOAuthOutcome.CANCELLED -> {
                finishGmailFlow("Gmail sign-in cancelled.")
            }
            GmailOAuthOutcome.FAILED -> {
                finishGmailFlow("Gmail sign-in failed. Please try again.")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Session check: If user is not authenticated, redirect to LoginActivity
        if (!com.secureshield.ai.auth.UserSessionManager.isLoggedIn(this)) {
            val loginIntent = Intent(this, LoginActivity::class.java)
            startActivity(loginIntent)
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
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

        updateUniversalGuardUi()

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

        findViewById<View>(R.id.btn_quick_scan_text)?.setOnClickListener {
            showCustomInputScanDialog()
        }

        findViewById<View>(R.id.btn_quick_scan_file)?.setOnClickListener {
            filePickerLauncher.launch("*/*")
        }

        findViewById<View>(R.id.btn_deep_audit)?.setOnClickListener {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
            val clipText = clipboard?.primaryClip?.getItemAt(0)?.text?.toString()?.trim()
            if (!clipText.isNullOrBlank() && (clipText.startsWith("http://", ignoreCase = true) || clipText.startsWith("https://", ignoreCase = true) || clipText.length > 8)) {
                lifecycleScope.launch {
                    progressBar.visibility = View.VISIBLE
                    badgeCategory.text = "Scanning..."
                    textTarget.text = clipText.take(120)
                    textTarget.visibility = View.VISIBLE
                    val input = if (clipText.startsWith("http://", ignoreCase = true) || clipText.startsWith("https://", ignoreCase = true)) ScanInput(url = clipText) else ScanInput(text = clipText)
                    executeScan(input, "Deep audit scanned", "Audit", "manual").join()
                    progressBar.visibility = View.GONE
                }
            } else {
                showCustomInputScanDialog()
            }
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
        startAnimations()
        refreshSystemTelemetry()
        setupSplashScreenTransition(savedInstanceState)

        handleIntent(intent)
    }

    private fun setupSplashScreenTransition(savedInstanceState: Bundle?) {
        val splashOverlay = findViewById<View>(R.id.layout_splash_overlay) ?: return
        val splashLogo = findViewById<ImageView>(R.id.splash_logo_image)
        val splashGlowRing = findViewById<View>(R.id.splash_glow_ring)
        val splashBrandLockup = findViewById<View>(R.id.splash_brand_lockup)
        val splashSubtitle = findViewById<View>(R.id.splash_app_subtitle)
        val splashStatusText = findViewById<TextView>(R.id.splash_status_text)
        val mainDashboard = findViewById<View>(R.id.layout_main_dashboard)

        val animatorsEnabled = android.animation.ValueAnimator.areAnimatorsEnabled() &&
            android.provider.Settings.Global.getFloat(
                contentResolver,
                android.provider.Settings.Global.ANIMATOR_DURATION_SCALE,
                1f
            ) > 0f

        if (!LaunchIntroPolicy.shouldPlay(
                hasSavedInstanceState = savedInstanceState != null,
                alreadyPlayedInProcess = hasPlayedLaunchIntro,
                animatorsEnabled = animatorsEnabled
            )
        ) {
            splashOverlay.visibility = View.GONE
            mainDashboard?.alpha = 1.0f
            mainDashboard?.scaleX = 1.0f
            mainDashboard?.scaleY = 1.0f
            return
        }
        hasPlayedLaunchIntro = true

        splashOverlay.visibility = View.VISIBLE
        splashOverlay.alpha = 1.0f
        mainDashboard?.alpha = 0.0f
        mainDashboard?.scaleX = 0.97f
        mainDashboard?.scaleY = 0.97f

        splashLogo?.apply {
            scaleX = 0.78f
            scaleY = 0.78f
            alpha = 0.0f
            animate()
                .scaleX(1.0f)
                .scaleY(1.0f)
                .alpha(1.0f)
                .setDuration(550L)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }

        splashBrandLockup?.apply {
            alpha = 0.0f
            translationY = 12f
            animate()
                .alpha(1.0f)
                .translationY(0f)
                .setStartDelay(180L)
                .setDuration(420L)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }

        splashSubtitle?.apply {
            alpha = 0.0f
            animate()
                .alpha(1.0f)
                .setStartDelay(280L)
                .setDuration(380L)
                .start()
        }

        val ringAnimator = splashGlowRing?.let { ring ->
            val pulseX = ObjectAnimator.ofFloat(ring, View.SCALE_X, 0.92f, 1.16f, 0.96f)
            val pulseY = ObjectAnimator.ofFloat(ring, View.SCALE_Y, 0.92f, 1.16f, 0.96f)
            val pulseAlpha = ObjectAnimator.ofFloat(ring, View.ALPHA, 0.25f, 0.85f, 0.35f)
            pulseX.duration = 1150L
            pulseY.duration = 1150L
            pulseAlpha.duration = 1150L
            AnimatorSet().apply {
                playTogether(pulseX, pulseY, pulseAlpha)
                start()
            }
        }

        // Total intro ~1.6s (1200ms intro + 400ms transition)
        splashOverlay.postDelayed({
            if (isFinishing || isDestroyed) {
                ringAnimator?.cancel()
                return@postDelayed
            }
            splashStatusText?.text = "PROTECTION ACTIVE"

            splashOverlay.animate()
                .alpha(0.0f)
                .scaleX(1.04f)
                .scaleY(1.04f)
                .setDuration(400L)
                .setInterpolator(AccelerateDecelerateInterpolator())
                .withEndAction {
                    ringAnimator?.cancel()
                    splashOverlay.visibility = View.GONE
                }
                .start()

            mainDashboard?.animate()
                ?.alpha(1.0f)
                ?.scaleX(1.0f)
                ?.scaleY(1.0f)
                ?.setDuration(400L)
                ?.setInterpolator(DecelerateInterpolator())
                ?.start()
        }, 1200L)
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

        loadHistoryJob?.cancel()
        loadHistoryJob = lifecycleScope.launch {
            val records = scanHistoryRepository.getPage(limit = 30, offset = 0)
            if (isFinishing || isDestroyed) return@launch
            container.removeAllViews()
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
        val sourceLabel = if (record.sourceType == "gmail") "Gmail inbox" else record.sourceType
        val conciseReasons = record.reasons.distinct().take(3)
        val details = buildString {
            appendLine("Classification: ${record.classification}")
            appendLine("Risk score: ${formatScore(record.riskScore)} / 100")
            appendLine("Source: $sourceLabel")
            appendLine("Scanned: ${formatTimestamp(record.timestampMillis)}")
            appendLine()
            appendLine("Why was this flagged?")
            if (conciseReasons.isEmpty()) appendLine("No specific threat indicators triggered.")
            else conciseReasons.forEach { appendLine("• $it") }
            appendLine()
            appendLine("Recommended action:")
            appendLine(record.recommendedAction.ifBlank { "No specific action required." })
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

        findViewById<View>(R.id.btn_inbox_disconnect)?.setOnClickListener {
            disconnectGmailAccount()
        }

        updateInboxTab()
    }

    private fun disconnectGmailAccount() {
        val account = GoogleSignIn.getLastSignedInAccount(this)
        val email = account?.email
        if (account != null && !email.isNullOrBlank()) {
            val serverAccountId = com.secureshield.ai.background.GmailSyncStateStore.getServerAccountId(this, email)
            val fcmToken = com.secureshield.ai.background.GmailSyncStateStore.getFcmToken(this)
            lifecycleScope.launch(Dispatchers.IO + kotlinx.coroutines.NonCancellable) {
                runCatching { GmailScanner(applicationContext, account).stopInboxWatch() }
                runCatching {
                    ApiClient.api.unregisterGmailPushDevice(
                        com.secureshield.ai.network.GmailPushUnregisterRequest(
                            account_id = serverAccountId,
                            fcm_token = fcmToken
                        )
                    )
                }
            }
        }
        com.secureshield.ai.background.GmailSyncStateStore.disconnectAccount(this, email)
        BackgroundProtectionManager.setEnabled(this, false)
        gmailSessionInvalid = true
        val options = GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
            .requestEmail()
            .build()
        GoogleSignIn.getClient(this, options).signOut().addOnCompleteListener {
            updateInboxTab()
            Toast.makeText(this, "Gmail account disconnected and monitoring stopped.", Toast.LENGTH_SHORT).show()
        }
    }

    private fun refreshGmailPushStatusAndWatch(account: GoogleSignInAccount?, email: String?) {
        lifecycleScope.launch(Dispatchers.IO) {
            val statusResp = runCatching { ApiClient.api.getGmailPushStatus() }.getOrNull()
            val body = statusResp?.body()
            if (statusResp?.isSuccessful == true && body != null) {
                GmailPushConfig.updateFromBackendStatus(applicationContext, body.push_ready, body.topic_name)
                withContext(Dispatchers.Main) {
                    findViewById<TextView>(R.id.text_inbox_sync_mode)?.text =
                        GmailPushConfig.syncModeLabel(this@MainActivity)
                }
                val topic = body.topic_name
                if (account != null && !email.isNullOrBlank() &&
                    !topic.isNullOrBlank() &&
                    GmailPushConfig.isPubSubPushConfigured(applicationContext) &&
                    !com.secureshield.ai.background.GmailSyncStateStore.isAccountDisconnected(applicationContext, email)
                ) {
                    val watch = runCatching {
                        GmailScanner(applicationContext, account).ensureInboxWatch(applicationContext, email, topic)
                    }.getOrNull()
                    val activeToken = if (GmailPushConfig.isFirebaseInitialized(applicationContext)) {
                        runCatching {
                            com.google.android.gms.tasks.Tasks.await(
                                com.google.firebase.messaging.FirebaseMessaging.getInstance().token
                            )
                        }.getOrNull()
                    } else null
                    val previousToken = if (!activeToken.isNullOrBlank()) {
                        com.secureshield.ai.background.GmailSyncStateStore.rotateFcmToken(applicationContext, activeToken)
                    } else null
                    val fcmToken = activeToken ?: com.secureshield.ai.background.GmailSyncStateStore.getFcmToken(applicationContext)
                    val idToken = account.idToken
                    val profileEmail = runCatching {
                        GmailScanner(applicationContext, account).getProfileEmail()
                    }.getOrNull() ?: email
                    if (!fcmToken.isNullOrBlank() && !idToken.isNullOrBlank()) {
                        runCatching {
                            val regResp = ApiClient.api.registerGmailPushDevice(
                                com.secureshield.ai.network.GmailPushRegisterRequest(
                                    google_id_token = idToken,
                                    gmail_profile_email = profileEmail,
                                    fcm_token = fcmToken,
                                    previous_fcm_token = previousToken,
                                    watch_expiration_ms = watch?.expirationMillis
                                        ?: com.secureshield.ai.background.GmailSyncStateStore.getWatchExpirationMillis(applicationContext, email),
                                    history_id = (watch?.historyId
                                        ?: com.secureshield.ai.background.GmailSyncStateStore.getHistoryId(applicationContext, email))?.toString()
                                )
                            )
                            regResp.body()?.account_id?.let { serverAccountId ->
                                com.secureshield.ai.background.GmailSyncStateStore.setServerAccountId(
                                    applicationContext,
                                    email,
                                    serverAccountId
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    private fun updateInboxTab() {
        val switchInboxTabProtection = findViewById<SwitchCompat>(R.id.switch_inbox_tab_protection)
        switchInboxTabProtection?.isChecked = BackgroundProtectionManager.isEnabled(this)
        val accountText = findViewById<TextView>(R.id.text_inbox_account)
        val syncModeText = findViewById<TextView>(R.id.text_inbox_sync_mode)
        val disconnectBtn = findViewById<View>(R.id.btn_inbox_disconnect)
        syncModeText?.text = GmailPushConfig.syncModeLabel(this)

        val account = GoogleSignIn.getLastSignedInAccount(this)
        val email = account?.email
        val isConnected = !email.isNullOrBlank() &&
            !com.secureshield.ai.background.GmailSyncStateStore.isAccountDisconnected(this, email) &&
            GoogleSignIn.hasPermissions(account, Scope(GmailScopes.GMAIL_READONLY))
        if (isConnected) {
            accountText?.text = "Connected: $email"
            disconnectBtn?.visibility = View.VISIBLE
            refreshGmailPushStatusAndWatch(account, email)
        } else {
            accountText?.text = "No Gmail account connected"
            disconnectBtn?.visibility = View.GONE
            refreshGmailPushStatusAndWatch(null, null)
        }

        lifecycleScope.launch {
            scanHistoryRepository.deleteDemoRecords()
            val records = scanHistoryRepository.getPage(limit = 100, offset = 0)
            val emailRecords = records.filter { it.sourceType == "gmail" }
            val threatRecords = emailRecords.filter { isThreatClassification(it.classification) }
            val auditedCount = emailRecords.size
            val threatCount = threatRecords.size

            findViewById<TextView>(R.id.text_inbox_audited_count)?.text = "$auditedCount"
            val threatsView = findViewById<TextView>(R.id.text_inbox_threats_count)
            threatsView?.text = "$threatCount"
            threatsView?.setTextColor(
                ContextCompat.getColor(
                    this@MainActivity,
                    if (threatCount > 0) R.color.threat_critical else R.color.threat_safe
                )
            )
            findViewById<TextView>(R.id.text_inbox_stored_count)?.text = "LOCAL"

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
                emailRecords.take(10).forEach { record ->
                    streamContainer?.addView(createHistoryRow(record))
                }
                if (threatCount > 0) {
                    badgeView?.text = "$threatCount THREAT${if (threatCount > 1) "S" else ""}"
                    badgeView?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_critical))
                    badgeView?.setBackgroundResource(R.drawable.bg_badge_threat)
                } else {
                    badgeView?.text = "$auditedCount SAFE"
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
            checkForAppUpdates()
        }
        findViewById<View>(R.id.btn_auth_sign_out)?.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Log Out of Shield?")
                .setMessage("Your current session and local vault will be secured.")
                .setPositiveButton("Log Out") { _, _ ->
                    val token = com.secureshield.ai.auth.UserSessionManager.getAuthToken(this)
                    if (!token.isNullOrBlank()) {
                        val bearerHeader = ApiClient.formatBearerHeader(token)
                        lifecycleScope.launch(Dispatchers.IO + kotlinx.coroutines.NonCancellable) {
                            runCatching { ApiClient.api.logout(bearerHeader) }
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

        val (installedCode, installedName) = AppUpdateCoordinator.getInstalledVersion(this)
        findViewById<TextView>(R.id.text_current_app_version)?.text =
            "Current: v$installedName ($installedCode)"
    }

    private fun checkForAppUpdates() {
        if (appUpdateCheckInProgress || appUpdateDownloadJob?.isActive == true) return
        appUpdateCheckInProgress = true

        val btnCheckUpdate = findViewById<View>(R.id.btn_app_update)
        val availableText = findViewById<TextView>(R.id.text_available_app_version)
        val statusText = findViewById<TextView>(R.id.text_app_update_status)

        btnCheckUpdate?.isEnabled = false
        availableText?.text = "Available: Checking..."
        statusText?.text = "Checking for SecureShield AI updates..."

        lifecycleScope.launch {
            try {
                val result = appUpdateCoordinator.checkForUpdates(this@MainActivity)
                if (isFinishing || isDestroyed) return@launch

                when (result.status) {
                    UpdateAvailabilityStatus.UP_TO_DATE -> {
                        availableText?.text = "Available: Up to date (v${result.currentVersionName})"
                        statusText?.text = "You are running the latest version (v${result.currentVersionName}). Updates preserve your login, scan history, and settings."
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("No Update Available")
                            .setMessage("SecureShield AI v${result.currentVersionName} (${result.currentVersionCode}) is already up to date.")
                            .setPositiveButton("OK", null)
                            .show()
                    }
                    UpdateAvailabilityStatus.UPDATE_AVAILABLE -> {
                        availableText?.text = "Available: v${result.availableVersionName} (${result.availableVersionCode})"
                        statusText?.text = "Update v${result.availableVersionName} is available."
                        showUpdateConfirmationDialog(result)
                    }
                    UpdateAvailabilityStatus.ERROR -> {
                        val errMsg = result.errorMessage ?: "Could not check for updates."
                        availableText?.text = "Available: Check failed"
                        statusText?.text = errMsg
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("Update Check Failed")
                            .setMessage(errMsg)
                            .setPositiveButton("OK", null)
                            .show()
                    }
                }
            } finally {
                appUpdateCheckInProgress = false
                if (!isFinishing && !isDestroyed) {
                    btnCheckUpdate?.isEnabled = true
                }
            }
        }
    }

    private fun showUpdateConfirmationDialog(result: UpdateCheckResult) {
        val notes = result.releaseNotes.takeIf { it.isNotBlank() }
            ?: "Security, stability, and protection improvements."
        val message = buildString {
            appendLine("Installed: v${result.currentVersionName} (${result.currentVersionCode})")
            appendLine("Available: v${result.availableVersionName} (${result.availableVersionCode})")
            appendLine()
            appendLine("Release Notes:")
            appendLine(notes)
            appendLine()
            append("Your login session, scan history, and settings will be preserved.")
        }

        AlertDialog.Builder(this)
            .setTitle("Update Available")
            .setMessage(message)
            .setPositiveButton("Download & Install") { _, _ ->
                if (result.channel == UpdateChannel.GOOGLE_PLAY) {
                    startPlayStoreUpdate()
                } else {
                    startVerifiedApkDownload(result)
                }
            }
            .setNegativeButton("Later", null)
            .show()
    }

    private fun startPlayStoreUpdate() {
        val statusText = findViewById<TextView>(R.id.text_app_update_status)
        statusText?.text = "Starting Google Play update..."
        lifecycleScope.launch {
            val playResult = PlayInAppUpdateHelper.queryPlayUpdate(this@MainActivity)
            val manager = playResult?.first
            val info = playResult?.second
            val started = if (manager != null && info != null && PlayInAppUpdateHelper.isUpdateAvailable(info)) {
                PlayInAppUpdateHelper.startUpdateFlow(manager, info, playUpdateLauncher)
            } else {
                false
            }
            if (!started && !isFinishing && !isDestroyed) {
                statusText?.text = "Could not start Google Play update."
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Update Unavailable")
                    .setMessage("Google Play could not start the in-app update right now. Please try again later.")
                    .setPositiveButton("OK", null)
                    .show()
            }
        }
    }

    private fun startVerifiedApkDownload(result: UpdateCheckResult) {
        val downloadUrl = result.downloadUrl
        val expectedSha256 = result.expectedSha256
        val statusText = findViewById<TextView>(R.id.text_app_update_status)

        if (downloadUrl.isNullOrBlank() || expectedSha256.isNullOrBlank()) {
            val errMsg = "Invalid update metadata received from server."
            statusText?.text = errMsg
            AlertDialog.Builder(this)
                .setTitle("Update Error")
                .setMessage(errMsg)
                .setPositiveButton("OK", null)
                .show()
            return
        }

        val density = resources.displayMetrics.density
        val pad = (20 * density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, (12 * density).toInt(), pad, (8 * density).toInt())
        }
        val progressMessage = TextView(this).apply {
            text = "Downloading v${result.availableVersionName}..."
            textSize = 13f
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
        }
        val downloadProgressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            max = 100
            progress = 0
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = (12 * density).toInt()
            }
        }
        container.addView(progressMessage)
        container.addView(downloadProgressBar)

        val progressDialog = AlertDialog.Builder(this)
            .setTitle("Downloading Update")
            .setView(container)
            .setCancelable(false)
            .setNegativeButton("Cancel") { _, _ ->
                appUpdateDownloadJob?.cancel()
            }
            .create()
        activeUpdateProgressDialog = progressDialog
        progressDialog.show()

        statusText?.text = "Downloading update v${result.availableVersionName}..."
        appUpdateDownloadJob = lifecycleScope.launch {
            try {
                val (apkFile, verification) = DirectApkUpdater.downloadAndVerifyApk(
                    context = applicationContext,
                    downloadUrl = downloadUrl,
                    expectedSha256 = expectedSha256,
                    onProgress = { bytesRead, totalBytes ->
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed && progressDialog.isShowing) {
                                val readMb = String.format(java.util.Locale.US, "%.1f", bytesRead / (1024.0 * 1024.0))
                                if (totalBytes > 0) {
                                    val pct = ((bytesRead * 100L) / totalBytes).toInt().coerceIn(0, 100)
                                    val totalMb = String.format(java.util.Locale.US, "%.1f", totalBytes / (1024.0 * 1024.0))
                                    downloadProgressBar.isIndeterminate = false
                                    downloadProgressBar.progress = pct
                                    progressMessage.text = if (pct >= 100) {
                                        "Verifying APK integrity and signature..."
                                    } else {
                                        "Downloading v${result.availableVersionName}... $pct% ($readMb / $totalMb MB)"
                                    }
                                } else {
                                    downloadProgressBar.isIndeterminate = true
                                    progressMessage.text = "Downloading v${result.availableVersionName}... $readMb MB"
                                }
                            }
                        }
                    }
                )

                if (isFinishing || isDestroyed) return@launch

                if (apkFile != null && verification is ApkVerificationResult.Valid) {
                    pendingVerifiedApk = apkFile
                    pendingUpdateVersionName = result.availableVersionName
                    launchPackageInstallerOrRequestPermission(apkFile, result.availableVersionName)
                } else {
                    pendingVerifiedApk = null
                    pendingUpdateVersionName = null
                    val reason = (verification as? ApkVerificationResult.Invalid)?.reason
                        ?: "Update verification failed."
                    statusText?.text = reason
                    val builder = AlertDialog.Builder(this@MainActivity)
                        .setTitle("Update Failed")
                        .setMessage(reason)
                        .setNegativeButton("Close", null)
                    if (reason.contains("Download", ignoreCase = true)) {
                        builder.setPositiveButton("Retry") { _, _ ->
                            startVerifiedApkDownload(result)
                        }
                    }
                    builder.show()
                }
            } catch (_: CancellationException) {
                pendingVerifiedApk = null
                pendingUpdateVersionName = null
                if (!isFinishing && !isDestroyed) {
                    statusText?.text = "Update download cancelled."
                }
            } finally {
                if (progressDialog.isShowing) {
                    progressDialog.dismiss()
                }
                if (activeUpdateProgressDialog === progressDialog) {
                    activeUpdateProgressDialog = null
                }
            }
        }
    }

    private fun launchPackageInstallerOrRequestPermission(verifiedApk: File, versionName: String) {
        val statusText = findViewById<TextView>(R.id.text_app_update_status)
        if (!DirectApkUpdater.canRequestPackageInstalls(this)) {
            statusText?.text = "Install permission required to apply update."
            AlertDialog.Builder(this)
                .setTitle("Install Permission Required")
                .setMessage(
                    "To install SecureShield AI v$versionName in-place while preserving your login, scan history, and settings, allow app installs from this source in Settings."
                )
                .setPositiveButton("Open Settings") { _, _ ->
                    installPermissionLauncher.launch(DirectApkUpdater.buildInstallPermissionIntent(this))
                }
                .setNegativeButton("Cancel") { _, _ ->
                    statusText?.text = "Install permission not granted."
                }
                .show()
            return
        }

        pendingVerifiedApk = null
        pendingUpdateVersionName = null
        statusText?.text = "Opening Android installer for v$versionName..."
        startActivity(DirectApkUpdater.buildPackageInstallerIntent(this, verifiedApk))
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
        val imgShield = findViewById<ImageView>(R.id.img_hero_shield) ?: return
        val imgGlow = findViewById<ImageView>(R.id.img_hero_shield_glow) ?: return
        val textTitle = findViewById<TextView>(R.id.text_hero_title) ?: return
        val textSubtitle = findViewById<TextView>(R.id.text_hero_subtitle) ?: return

        when {
            latestThreat -> {
                imgShield.setImageResource(R.drawable.ic_shield_alert)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_threat)
                textTitle.text = "THREAT DETECTED"
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.threat_critical))
                textSubtitle.text = "High-risk threat intercepted on device"
            }
            isGuardianPref && isServiceEnabled -> {
                imgShield.setImageResource(R.drawable.ic_shield_protected)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_safe)
                textTitle.text = "PROTECTION ACTIVE"
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
                textSubtitle.text = "Real-time on-screen & inbox protection active"
            }
            isGuardianPref && !isServiceEnabled -> {
                imgShield.setImageResource(R.drawable.ic_shield_alert)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_warning)
                textTitle.text = "SETUP REQUIRED"
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
                textSubtitle.text = "Grant accessibility permission to activate shield"
            }
            else -> {
                imgShield.setImageResource(R.drawable.ic_shield_off)
                imgGlow.setImageResource(R.drawable.bg_shield_glow_neutral)
                textTitle.text = "PROTECTION PAUSED"
                textTitle.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
                textSubtitle.text = "Enable Guardian Mode for real-time threat defense"
            }
        }
    }

    private fun refreshTelemetryMetrics() {
        lifecycleScope.launch {
            scanHistoryRepository.deleteDemoRecords()
            val stats = scanHistoryRepository.getStats()
            findViewById<TextView>(R.id.text_telemetry_audited)?.text = "SCANS: ${stats.totalScans}"
            val threatsView = findViewById<TextView>(R.id.text_telemetry_threats)
            threatsView?.text = "THREATS: ${stats.threatScans}"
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
        if (notificationPermissionPrompted) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionPrompted = true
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
        val email = account?.email
        if (!gmailSessionInvalid && account != null && !email.isNullOrBlank() &&
            !com.secureshield.ai.background.GmailSyncStateStore.isAccountDisconnected(this, email) &&
            GoogleSignIn.hasPermissions(account, gmailScope)
        ) {
            processUnreadMessages(account)
            return
        }

        val stringResClientId = runCatching {
            val resId = resources.getIdentifier("default_web_client_id", "string", packageName)
            if (resId != 0) getString(resId) else null
        }.getOrNull()
        val webClientId = com.secureshield.ai.auth.GoogleAuthHelper.resolveWebClientId(
            buildConfigClientId = BuildConfig.GOOGLE_WEB_CLIENT_ID,
            stringResClientId = stringResClientId
        )
        val optionsBuilder = GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
            .requestEmail()
            .requestScopes(gmailScope)
        if (!webClientId.isNullOrBlank()) {
            optionsBuilder.requestIdToken(webClientId)
        }
        val options = optionsBuilder.build()
        try {
            googleSignInLauncher.launch(GoogleSignIn.getClient(this, options).signInIntent)
        } catch (e: Exception) {
            finishGmailFlow("Failed to launch Google Sign-In: ${e.localizedMessage ?: "Unknown error"}")
        }
    }

    private fun processUnreadMessages(account: GoogleSignInAccount) {
        gmailSessionInvalid = false
        val accountEmail = account.email?.trim()?.takeIf(String::isNotBlank)
        if (accountEmail == null) {
            finishGmailFlow("Connected Google account did not provide an email address.")
            return
        }
        com.secureshield.ai.background.GmailSyncStateStore.setConnectedAccount(applicationContext, accountEmail)
        refreshGmailPushStatusAndWatch(account, accountEmail)
        badgeCategory.text = "Syncing Gmail inbox..."
        progressBar.visibility = View.VISIBLE

        lifecycleScope.launch {
            try {
                when (val fetch = GmailScanner(this@MainActivity, account).fetchNewInboxMessages(applicationContext, accountEmail)) {
                    GmailFetchResult.NoUnreadMessages -> finishGmailFlow("No new Gmail inbox messages found.")
                    is GmailFetchResult.NoReadableMessages -> finishGmailFlow("New inbox messages had no supported text body.")
                    is GmailFetchResult.Failure -> {
                        if (fetch.kind == GmailFailureKind.AUTHENTICATION_REQUIRED) gmailSessionInvalid = true
                        val msg = gmailFailureMessage(fetch.kind)
                        finishGmailFlow(msg)
                        MainActivityDialogs.showGmailFetchFailureDialog(this@MainActivity, msg)
                    }
                    is GmailFetchResult.Messages -> {
                        val pendingEmails = fetch.emails.filterNot {
                            com.secureshield.ai.background.GmailSyncStateStore.isMessageProcessed(
                                applicationContext,
                                accountEmail,
                                it.messageId
                            )
                        }

                        if (pendingEmails.isEmpty()) {
                            finishGmailFlow("All ${fetch.emails.size} inbox messages were already scanned.")
                            return@launch
                        }

                        badgeCategory.text = "Auditing inbox emails..."

                        var scannedCount = 0
                        GmailEmailScanDispatcher.dispatch(pendingEmails) { email ->
                            textTarget.text = buildString {
                                appendLine("From: ${email.sender ?: "Unknown sender"}")
                                email.subject?.let { appendLine("Subject: $it") }
                                append("Source: Gmail inbox")
                            }
                            progressBar.visibility = View.VISIBLE
                            var completedResult: UnifiedScanResponse? = null
                            executeScan(
                                input = email.toScanInput(),
                                notifyTitle = "Email security check",
                                categorySuffix = "Gmail inbox",
                                sourceType = "gmail",
                                onScanCompleted = { res -> completedResult = res },
                                gmailEmail = email
                            ).join()
                            val res = completedResult
                            if (res != null && res.status != "failed_scan" && res.status != "local_heuristic_scan") {
                                com.secureshield.ai.background.GmailSyncStateStore.markMessageProcessed(
                                    applicationContext,
                                    accountEmail,
                                    email.messageId
                                )
                                scannedCount++
                            }
                        }
                        finishGmailFlow(
                            if (scannedCount > 0) "Finished scanning $scannedCount new inbox message(s)."
                            else "No new messages could be verified online."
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

    private fun showCustomInputScanDialog() {
        MainActivityDialogs.showCustomInputScanDialog(this) { textToScan ->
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
        }
    }

    private fun processSelectedFile(uri: Uri) {
        progressBar.visibility = View.VISIBLE
        layoutFeedback.visibility = View.GONE
        textFeedbackStatus.visibility = View.GONE
        badgeCategory.text = "Analyzing file..."
        lifecycleScope.launch {
            when (val result = SharedFileReader.readSharedFile(contentResolver, uri.toString())) {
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

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent == null) return
        setIntent(intent)
        handleIntent(intent)
    }

    private val telemetryReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(context: android.content.Context?, intent: android.content.Intent?) {
            refreshTelemetryMetrics()
            updateInboxTab()
            loadHistoryTab()
        }
    }

    override fun onResume() {
        super.onResume()
        ensureNotificationPermission()
        updateUniversalGuardUi()
        updateHeroProtectionState()
        refreshSystemTelemetry()
        refreshTelemetryMetrics()
        updateInboxTab()
        try {
            val filter = android.content.IntentFilter("com.secureshield.ai.ACTION_TELEMETRY_UPDATED")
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
                    textSysStatus?.text = "CLOUD SCANNING AVAILABLE"
                    viewSysDot?.setBackgroundResource(R.drawable.bg_badge_safe)
                    textTelemetryPing?.text = "${elapsed}ms PING"
                    textTelemetryPing?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.cyber_cyan))
                } else {
                    textSysStatus?.text = "LOCAL PROTECTION ACTIVE"
                    viewSysDot?.setBackgroundResource(R.drawable.bg_badge_warning)
                    textTelemetryPing?.text = "LOCAL MODE"
                    textTelemetryPing?.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.threat_safe))
                }
            }
        }
    }

    private fun handleIntent(intent: Intent) {
        if (intent.action != Intent.ACTION_SEND) return

        val streamUri = SharedFileReader.getSharedStreamUri(intent)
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

        val result = SharedIntentRouter.dispatch(
            payload,
            { uriString -> SharedFileReader.readSharedFile(contentResolver, uriString) }
        ) { input, kind ->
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

    private fun executeScan(
        input: ScanInput,
        notifyTitle: String,
        categorySuffix: String,
        sourceType: String = "unknown",
        onScanCompleted: ((UnifiedScanResponse) -> Unit)? = null,
        gmailEmail: GmailEmail? = null
    ): Job {
        currentGmailEmail = gmailEmail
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
                    if (!isPreflightThreat) {
                        badgeCategory.text = "Waking cloud server..."
                    }
                    textReasons.text = "Cloud defense server is taking longer than usual. Local protection remains active."
                } else {
                    if (!isPreflightThreat) {
                        badgeCategory.text = "Waking cloud server..."
                    }
                    textReasons.text = "Waking cloud defense server (up to 60s on cold start). Local protection is active."
                }
            }

            try {
                badgeCategory.visibility = View.VISIBLE
                badgeCategory.text = if (isPreflightThreat) "Verifying with Cloud AI..." else (if (!ApiClient.isServerAwake) "Waking cloud server..." else "Scanning...")
                textReasons.text = if (!ApiClient.isServerAwake) {
                    "Waking cloud defense server (up to 60s on cold start). Local protection is active."
                } else {
                    "Analyzing threat indicators via SecureShield AI..."
                }

                val scanCoordinator = ApiClient.scanCoordinator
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
                        val response = withTimeout(ApiClient.effectiveScanTimeoutMs()) {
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
                val shouldPersistHistory = result.status != "failed_scan" &&
                    !(sourceType == "gmail" && result.status == "local_heuristic_scan")
                if (shouldPersistHistory) {
                    lifecycleScope.launch(Dispatchers.IO) {
                        scanHistoryRepository.saveCompletedScan(result, sourceType)
                        withContext(Dispatchers.Main) {
                            refreshTelemetryMetrics()
                            updateInboxTab()
                        }
                    }
                }
                layoutFeedback.visibility = View.VISIBLE
                btnViewDetails.visibility = View.VISIBLE
                btnViewDetails.setOnClickListener { showScanDetailDialog(result) }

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
                val isScanFailed = result.status == "failed_scan"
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

                textScore.text = "Risk Score: ${formatScore(result.risk_score)} / 100"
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
                            executeScan(resolvedInput, notifyTitle, categorySuffix, sourceType, onScanCompleted, gmailEmail)
                        }
                    }
                } else if (isLocalFallback) {
                    textAction.text = "Offline protection remains active (tap to retry cloud scan)"
                    textAction.visibility = View.VISIBLE
                    textAction.setOnClickListener {
                        executeScan(resolvedInput, notifyTitle, categorySuffix, sourceType, onScanCompleted, gmailEmail)
                    }
                } else if (result.risk_assessment.recommended_action.isNotBlank()) {
                    textAction.text = result.risk_assessment.recommended_action
                    textAction.visibility = View.VISIBLE
                } else {
                    textAction.visibility = View.GONE
                }

                val isThreat = isThreatClassification(result.classification)
                updateHeroProtectionState(latestThreat = isThreat)

                if (sourceType == "gmail" && gmailEmail != null) {
                    com.secureshield.ai.notification.SmartNotificationManager.handleGmailScanVerdict(
                        this@MainActivity,
                        result,
                        subject = gmailEmail.subject,
                        messageId = gmailEmail.messageId
                    )
                } else if (isThreat && (result.classification.equals("Phishing", ignoreCase = true) || result.classification.equals("Malware", ignoreCase = true))) {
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
        MainActivityDialogs.applyVerdictBadgeStyle(badgeCategory, classification)
    }

    private fun showScanDetailDialog(result: UnifiedScanResponse) {
        MainActivityDialogs.showScanDetailDialog(this, result, textTarget.text.toString(), currentGmailEmail)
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
        MainActivityDialogs.showServerUnavailableDialog(this, onRetry)
    }

    private fun showServerConfigDialog() {
        MainActivityDialogs.showServerConfigDialog(this) {
            updateSettingsTab()
        }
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
        appUpdateDownloadJob?.cancel()
        if (activeUpdateProgressDialog?.isShowing == true) {
            activeUpdateProgressDialog?.dismiss()
        }
        activeUpdateProgressDialog = null
        if (scanHistoryRepositoryDelegate.isInitialized()) {
            scanHistoryRepository.close()
        }
        super.onDestroy()
    }

    companion object {
        @Volatile
        internal var hasPlayedLaunchIntro = false
    }
}

internal object LaunchIntroPolicy {
    fun shouldPlay(
        hasSavedInstanceState: Boolean,
        alreadyPlayedInProcess: Boolean,
        animatorsEnabled: Boolean
    ): Boolean = !hasSavedInstanceState && !alreadyPlayedInProcess && animatorsEnabled
}
