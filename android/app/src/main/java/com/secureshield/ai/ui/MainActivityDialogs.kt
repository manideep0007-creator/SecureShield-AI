package com.secureshield.ai.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.secureshield.ai.GmailEmail
import com.secureshield.ai.R
import com.secureshield.ai.history.ScanHistorySanitizer
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.ProbeResult
import com.secureshield.ai.network.ServerSettings
import com.secureshield.ai.network.UnifiedScanResponse
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import java.util.Locale

data class FormattedScanExplanation(
    val titleBadge: String,
    val riskScoreLine: String,
    val targetSummary: String,
    val reasons: List<String>,
    val recommendedAction: String
)

object UserScanExplanationFormatter {
    const val MAX_USER_REASONS = 3

    fun format(
        result: UnifiedScanResponse,
        displayedTarget: String?,
        gmailEmail: GmailEmail? = null
    ): FormattedScanExplanation {
        val badge = if (gmailEmail != null) {
            "${result.classification.uppercase(Locale.ROOT)} EMAIL"
        } else {
            result.classification.uppercase(Locale.ROOT)
        }
        val riskScoreLine = "Risk Score: ${String.format(Locale.US, "%.0f", result.risk_score)} / 100"

        val targetSummary = if (gmailEmail != null) {
            buildString {
                appendLine("Source: Gmail inbox")
                appendLine("Sender: ${gmailEmail.sender?.takeIf(String::isNotBlank) ?: "Unknown sender"}")
                appendLine("Subject: ${gmailEmail.subject?.takeIf(String::isNotBlank) ?: "No subject"}")
                val receivedText = gmailEmail.receivedAtMillis?.let {
                    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(it))
                } ?: "Not provided by Gmail"
                append("Received: $receivedText")
            }
        } else {
            "Target: ${displayedTarget?.takeIf(String::isNotBlank) ?: "Scan ID: ${result.scan_id}"}"
        }

        val evidenceReasons = result.risk_assessment.evidence.mapNotNull { item ->
            item.description?.trim()?.takeIf(String::isNotBlank)
        }
        val rawReasons = if (result.risk_assessment.reasons.isNotEmpty()) {
            result.risk_assessment.reasons
        } else {
            evidenceReasons
        }
        val reasons = rawReasons
            .map { it.trim() }
            .filter(String::isNotBlank)
            .distinct()
            .take(MAX_USER_REASONS)

        val recommendedAction = result.risk_assessment.recommended_action
            .trim()
            .ifBlank {
                if (result.classification.equals("Safe", ignoreCase = true)) {
                    "No threats detected. Exercise normal caution."
                } else {
                    "Do not click links, open attachments, or share personal information."
                }
            }

        return FormattedScanExplanation(
            titleBadge = badge,
            riskScoreLine = riskScoreLine,
            targetSummary = targetSummary,
            reasons = reasons,
            recommendedAction = recommendedAction
        )
    }
}

/**
 * Shared UI dialog builders and verdict styling helpers for MainActivity.
 */
object MainActivityDialogs {

    fun formatScore(score: Float): String = String.format(Locale.US, "%.1f", score)

    fun applyVerdictBadgeStyle(badge: TextView, classification: String) {
        val context = badge.context
        when (classification.lowercase()) {
            "safe" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_safe)
                badge.setTextColor(ContextCompat.getColor(context, R.color.threat_safe))
            }
            "suspicious", "deceptive" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_warning)
                badge.setTextColor(ContextCompat.getColor(context, R.color.threat_warning))
            }
            "phishing", "malware" -> {
                badge.setBackgroundResource(R.drawable.bg_badge_threat)
                badge.setTextColor(ContextCompat.getColor(context, R.color.threat_critical))
            }
            else -> {
                badge.setBackgroundResource(R.drawable.bg_badge_neutral)
                badge.setTextColor(ContextCompat.getColor(context, R.color.text_primary))
            }
        }
    }

    fun showCustomInputScanDialog(context: Context, onAnalyze: (String) -> Unit) {
        val inputEdit = EditText(context).apply {
            hint = "Paste email subject & body, SMS, message, or URL..."
            minLines = 4
            setPadding(36, 36, 36, 36)
            setTextColor(ContextCompat.getColor(context, R.color.text_primary))
            setHintTextColor(ContextCompat.getColor(context, R.color.text_muted))
        }

        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 20, 48, 10)
            addView(inputEdit)
        }

        AlertDialog.Builder(context)
            .setTitle("Custom Threat Analyzer")
            .setMessage("Enter or paste any suspicious email, link, or message text to analyze with SecureShield AI:")
            .setView(container)
            .setPositiveButton("Scan with AI") { _, _ ->
                val textToScan = inputEdit.text.toString().trim()
                if (textToScan.isNotEmpty()) {
                    onAnalyze(textToScan)
                } else {
                    Toast.makeText(context, "Please enter some text or URL to scan.", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    fun showGmailFetchFailureDialog(context: Context, message: String) {
        AlertDialog.Builder(context)
            .setTitle("Gmail Scan")
            .setMessage(message)
            .setPositiveButton("OK", null)
            .show()
    }

    fun showScanDetailDialog(
        activity: AppCompatActivity,
        result: UnifiedScanResponse,
        displayedTarget: String?,
        gmailEmail: GmailEmail? = null
    ) {
        val view = activity.layoutInflater.inflate(R.layout.dialog_scan_details, null)
        val badge = view.findViewById<TextView>(R.id.dialog_badge_classification)
        val textRisk = view.findViewById<TextView>(R.id.dialog_text_risk_score)
        val textConf = view.findViewById<TextView>(R.id.dialog_text_confidence)
        val textTarget = view.findViewById<TextView>(R.id.dialog_text_target)
        val textAction = view.findViewById<TextView>(R.id.dialog_text_action)
        val textReasons = view.findViewById<TextView>(R.id.dialog_text_reasons)
        val btnToggleTechnical = view.findViewById<TextView>(R.id.dialog_btn_toggle_technical)
        val btnClose = view.findViewById<Button>(R.id.dialog_btn_close)

        val formatted = UserScanExplanationFormatter.format(result, displayedTarget, gmailEmail)
        badge.text = formatted.titleBadge
        applyVerdictBadgeStyle(badge, result.classification)

        textRisk.text = formatted.riskScoreLine
        textConf.visibility = View.GONE

        textTarget.text = formatted.targetSummary
        textAction.text = formatted.recommendedAction

        textReasons.text = if (formatted.reasons.isNotEmpty()) {
            formatted.reasons.joinToString("\n• ", prefix = "• ")
        } else {
            "• No specific threat indicators triggered."
        }

        val containerEngines = view.findViewById<LinearLayout>(R.id.dialog_container_engines)
        val hasTechnicalDetails = result.results.isNotEmpty() || result.risk_assessment.flags.isNotEmpty()
        if (containerEngines != null && hasTechnicalDetails) {
            containerEngines.visibility = View.GONE
            containerEngines.removeAllViews()
            if (result.risk_assessment.flags.isNotEmpty()) {
                val rawFlagsView = TextView(activity).apply {
                    text = "Internal indicators: ${result.risk_assessment.flags.joinToString()}"
                    textSize = 11f
                    setTextColor(ContextCompat.getColor(activity, R.color.text_muted))
                    setPadding(0, 8, 0, 8)
                }
                containerEngines.addView(rawFlagsView)
            }
            result.results.forEach { engine ->
                val engineRow = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, 10, 0, 10)
                }
                val headerRow = LinearLayout(activity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                val nameView = TextView(activity).apply {
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    text = engine.engine_name.replace("_", " ").replaceFirstChar { it.uppercase() }
                    textSize = 13f
                    setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
                    setTypeface(null, Typeface.BOLD)
                }
                val isFlagged = engine.flags.isNotEmpty() || engine.risk_score >= 50f
                val statusView = TextView(activity).apply {
                    text = if (isFlagged) "FLAGGED (${formatScore(engine.risk_score)})" else "CLEAN"
                    textSize = 10f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(
                        ContextCompat.getColor(
                            activity,
                            if (isFlagged) R.color.threat_critical else R.color.threat_safe
                        )
                    )
                    setBackgroundResource(if (isFlagged) R.drawable.bg_badge_threat else R.drawable.bg_badge_safe)
                    setPadding(16, 4, 16, 4)
                }
                headerRow.addView(nameView)
                headerRow.addView(statusView)
                engineRow.addView(headerRow)

                if (engine.flags.isNotEmpty()) {
                    val flagsView = TextView(activity).apply {
                        text = engine.flags.joinToString(" • ")
                        textSize = 11f
                        setTextColor(ContextCompat.getColor(activity, R.color.text_secondary))
                        setPadding(0, 4, 0, 0)
                    }
                    engineRow.addView(flagsView)
                }
                containerEngines.addView(engineRow)
            }
            btnToggleTechnical?.visibility = View.VISIBLE
            btnToggleTechnical?.setOnClickListener {
                val show = containerEngines.visibility != View.VISIBLE
                containerEngines.visibility = if (show) View.VISIBLE else View.GONE
                btnToggleTechnical.text = if (show) "Hide technical details" else "Show technical details"
            }
        } else {
            btnToggleTechnical?.visibility = View.GONE
        }

        val dialog = AlertDialog.Builder(activity)
            .setView(view)
            .create()

        btnClose.setOnClickListener { dialog.dismiss() }
        dialog.show()
    }

    fun showServerUnavailableDialog(context: Context, onRetry: (() -> Unit)? = null) {
        AlertDialog.Builder(context)
            .setTitle("Service Unavailable")
            .setMessage("SecureShield protection service is unavailable. Please check your connection and try again.")
            .setPositiveButton("Retry") { _, _ ->
                onRetry?.invoke()
            }
            .setNegativeButton("Dismiss", null)
            .show()
    }

    fun showServerConfigDialog(activity: AppCompatActivity, onSaved: () -> Unit) {
        val view = activity.layoutInflater.inflate(R.layout.dialog_server_settings, null)
        val editUrl = view.findViewById<EditText>(R.id.edit_server_url)
        val textStatus = view.findViewById<TextView>(R.id.text_connection_status)
        val btnTest = view.findViewById<Button>(R.id.btn_test_connection)
        val btnSave = view.findViewById<Button>(R.id.btn_save_settings)
        val btnUseCloud = view.findViewById<Button>(R.id.btn_use_cloud)
        val btnResetDefault = view.findViewById<Button>(R.id.btn_reset_default)

        var currentUrl = ServerSettings.getServerUrl(activity)
        if (!ServerSettings.isEmulator() && ServerSettings.isEmulatorLoopbackUrl(currentUrl)) {
            currentUrl = ServerSettings.PRODUCTION_CLOUD_URL
            ServerSettings.saveServerUrl(activity, currentUrl)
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

        val dialog = AlertDialog.Builder(activity)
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
            textStatus.setTextColor(ContextCompat.getColor(activity, R.color.text_secondary))
            textStatus.text = "Pinging endpoint (waking server if idle)..."

            activity.lifecycleScope.launch {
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
            val saved = ServerSettings.saveServerUrl(activity, candidateUrl)
            if (saved) {
                Toast.makeText(
                    activity,
                    "Server URL updated to: ${ServerSettings.getServerUrl(activity)}",
                    Toast.LENGTH_SHORT
                ).show()
                onSaved()
                dialog.dismiss()
            } else {
                textStatus.visibility = View.VISIBLE
                textStatus.setTextColor(Color.parseColor("#EF4444"))
                textStatus.text = "Could not save server URL."
            }
        }

        dialog.show()
    }
}
