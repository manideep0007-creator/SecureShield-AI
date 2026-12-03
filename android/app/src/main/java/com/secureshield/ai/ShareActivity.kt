package com.secureshield.ai

import android.content.ContentResolver
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.secureshield.ai.engine.OnDeviceHeuristicEngine
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.ApiClient
import com.secureshield.ai.network.ScanAuthException
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.ScanRateLimitException
import com.secureshield.ai.network.UnifiedScanResponse
import com.secureshield.ai.share.ShareDispatchResult
import com.secureshield.ai.share.SharedFileReader
import com.secureshield.ai.share.SharedIntentPayload
import com.secureshield.ai.share.SharedIntentRouter
import com.secureshield.ai.share.SharedScanKind
import kotlinx.coroutines.launch

/**
 * Lightweight translucent share-sheet overlay that scans shared URLs, text, or files
 * without forcing a full cold-start dashboard launch.
 */
class ShareActivity : AppCompatActivity() {

    private lateinit var textTarget: TextView
    private lateinit var layoutLoading: LinearLayout
    private lateinit var textStatus: TextView
    private lateinit var layoutResult: LinearLayout
    private lateinit var textVerdict: TextView
    private lateinit var textScore: TextView
    private lateinit var textReasons: TextView
    private lateinit var textAction: TextView

    private var scanDispatched = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_share)

        textTarget = findViewById(R.id.text_share_target)
        layoutLoading = findViewById(R.id.layout_share_loading)
        textStatus = findViewById(R.id.text_share_status)
        layoutResult = findViewById(R.id.layout_share_result)
        textVerdict = findViewById(R.id.text_share_verdict)
        textScore = findViewById(R.id.text_share_score)
        textReasons = findViewById(R.id.text_share_reasons)
        textAction = findViewById(R.id.text_share_action)

        findViewById<View>(R.id.share_scrim).setOnClickListener { finish() }
        findViewById<Button>(R.id.btn_share_dismiss).setOnClickListener { finish() }
        findViewById<Button>(R.id.btn_share_open_app).setOnClickListener {
            startActivity(Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            })
            finish()
        }

        if (savedInstanceState == null) {
            processShareIntent(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        scanDispatched = false
        processShareIntent(intent)
    }

    private fun processShareIntent(incoming: Intent?) {
        if (incoming == null || scanDispatched) return
        scanDispatched = true

        val payload = extractPayload(incoming)
        val dispatchResult = SharedIntentRouter.dispatch(
            payload = payload,
            readFile = { uriString -> SharedFileReader.readSharedFile(contentResolver, uriString) }
        ) { input, kind ->
            showTargetPreview(input, kind)
            runShareScan(input, kind)
        }

        if (dispatchResult is ShareDispatchResult.Rejected) {
            showRejected(dispatchResult.message)
        }
    }

    private fun extractPayload(intent: Intent): SharedIntentPayload {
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
        return SharedIntentPayload(
            action = intent.action,
            mimeType = mimeType,
            text = sharedText,
            streamUri = contentUri?.toString(),
            dataUri = dataUri
        )
    }

    private fun showTargetPreview(input: ScanInput, kind: SharedScanKind) {
        textTarget.text = when (kind) {
            SharedScanKind.FILE -> "File: ${input.file_name ?: "shared_file"}"
            SharedScanKind.URL -> "URL: ${input.url.orEmpty()}"
            SharedScanKind.TEXT -> input.text.orEmpty()
        }
        layoutLoading.visibility = View.VISIBLE
        layoutResult.visibility = View.GONE
        textStatus.text = "Running multi-engine threat analysis..."
    }

    private fun runShareScan(input: ScanInput, kind: SharedScanKind) {
        val sourceType = when (kind) {
            SharedScanKind.FILE -> "file"
            SharedScanKind.URL -> "url"
            SharedScanKind.TEXT -> "share"
        }

        lifecycleScope.launch {
            val response: UnifiedScanResponse = try {
                ApiClient.scanWithFallback(input)
            } catch (e: ScanAuthException) {
                // If user hasn't signed in or Render restarted and cleared ephemeral auth.db,
                // run full on-device heuristics (including ZIP/URL inspection) and prompt re-auth.
                OnDeviceHeuristicEngine.scan(input).copy(
                    status = "local_heuristic_scan",
                    warnings = listOf("Cloud session expired or not signed in — tap Open App to sign in for cloud intelligence.")
                )
            } catch (e: ScanRateLimitException) {
                OnDeviceHeuristicEngine.scan(input).copy(
                    status = "local_heuristic_scan",
                    warnings = listOf(e.message ?: "Cloud rate limit active; used on-device scan.")
                )
            } catch (e: Exception) {
                showRejected(e.message ?: "Unable to scan shared item.")
                return@launch
            }

            ScanHistoryRepository(applicationContext).saveCompletedScan(response, sourceType)
            renderResult(response)
        }
    }

    private fun renderResult(response: UnifiedScanResponse) {
        layoutLoading.visibility = View.GONE
        layoutResult.visibility = View.VISIBLE

        val classification = response.classification.ifBlank { "Unknown" }
        textVerdict.text = classification.uppercase()
        val verdictColorRes = when {
            classification.equals("Safe", ignoreCase = true) -> R.color.threat_safe
            classification.equals("Suspicious", ignoreCase = true) -> R.color.threat_warning
            else -> R.color.threat_critical
        }
        textVerdict.setTextColor(ContextCompat.getColor(this, verdictColorRes))

        val confPct = (response.risk_assessment.confidence * 100).toInt().coerceIn(0, 100)
        textScore.text = "Risk: ${response.risk_score.toInt()}/100 • Conf: ${confPct}%"

        val reasonLines = (response.risk_assessment.reasons + response.warnings)
            .filter { it.isNotBlank() }
            .distinct()
            .take(4)
        textReasons.text = if (reasonLines.isNotEmpty()) {
            reasonLines.joinToString("\n• ", prefix = "• ")
        } else {
            "No threat indicators detected."
        }
        textAction.text = response.risk_assessment.recommended_action.ifBlank { "No action required." }
    }

    private fun showRejected(message: String) {
        layoutLoading.visibility = View.GONE
        layoutResult.visibility = View.VISIBLE
        textVerdict.text = "UNABLE TO SCAN"
        textVerdict.setTextColor(ContextCompat.getColor(this, R.color.threat_warning))
        textScore.text = ""
        textReasons.text = message
        textAction.text = "Try sharing a supported link, text, or file (max 10 MB)."
    }
}
