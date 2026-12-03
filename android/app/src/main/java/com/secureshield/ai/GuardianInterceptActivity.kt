package com.secureshield.ai

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.secureshield.ai.vpn.DomainNormalizer
import com.secureshield.ai.vpn.LocalReputationStore
import com.secureshield.ai.vpn.ReputationEntry
import com.secureshield.ai.vpn.ReputationVerdict

class GuardianInterceptActivity : AppCompatActivity() {

    companion object {
        private const val KEEP_SAFE_BLOCK_TTL_MILLIS = 24L * 60L * 60L * 1000L
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_guardian_intercept)

        val targetUrl = intent?.getStringExtra("target_url") ?: "Unknown link"
        val classification = intent?.getStringExtra("classification") ?: "Suspicious"
        val rawScore = if (intent?.hasExtra("score") == true) intent.getIntExtra("score", -1) else -1
        val validScore = rawScore.takeIf { it in 0..100 }
        val sourceApp = intent?.getStringExtra("source_app") ?: "this app"

        val threatLabel = when {
            classification.contains("Malware", ignoreCase = true) -> "Malicious link"
            classification.contains("Phishing", ignoreCase = true) -> "Phishing link"
            classification.contains("Deceptive", ignoreCase = true) -> "Deceptive link"
            classification.contains("Blocked", ignoreCase = true) -> "Blocked link"
            classification.contains("Suspicious", ignoreCase = true) -> "Suspicious link"
            else -> "Dangerous link"
        }
        findViewById<TextView>(R.id.text_hud_headline)?.text = "$threatLabel detected in $sourceApp"
        findViewById<TextView>(R.id.text_hud_url)?.text = targetUrl
        findViewById<TextView>(R.id.text_hud_score)?.text = validScore?.toString() ?: "--"
        findViewById<TextView>(R.id.text_hud_classification)?.text = classification
        findViewById<TextView>(R.id.text_hud_vector_badge)?.text = when {
            classification.contains("Blocked", ignoreCase = true) -> "USER BLOCKED"
            classification.contains("Phishing", ignoreCase = true) || classification.contains("Malware", ignoreCase = true) -> "HIGH RISK"
            else -> "RISK ALERT"
        }
        val reasonExtra = intent?.getStringExtra("reason")?.takeIf { it.isNotBlank() }
        findViewById<TextView>(R.id.text_hud_threat_detail)?.let { detailView ->
            if (reasonExtra != null) {
                detailView.text = reasonExtra
                detailView.visibility = android.view.View.VISIBLE
            } else {
                detailView.text = "Flagged as $classification (Risk ${validScore ?: "--"}/100)"
            }
        }

        findViewById<Button>(R.id.btn_hud_keep_safe)?.setOnClickListener {
            handleKeepSafe(targetUrl, classification, validScore)
        }

        findViewById<Button>(R.id.btn_hud_ignore)?.setOnClickListener {
            handleIgnore(targetUrl)
        }
    }

    private fun handleKeepSafe(targetUrl: String, classification: String, validScore: Int?) {
        DomainNormalizer.normalize(targetUrl)?.let { domain ->
            val now = System.currentTimeMillis()
            val store = LocalReputationStore(applicationContext)
            try {
                store.put(
                    ReputationEntry(
                        domain = domain,
                        verdict = ReputationVerdict.BLOCK,
                        riskScore = validScore?.toFloat() ?: -1f,
                        source = "guardian_keep_safe",
                        reason = "Blocked by user via Guardian Keep Safe ($classification)",
                        updatedAtMillis = now,
                        expiresAtMillis = now + KEEP_SAFE_BLOCK_TTL_MILLIS,
                        userAllowlisted = false
                    )
                )
            } finally {
                store.close()
            }
        }

        val homeIntent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_HOME)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        runCatching { startActivity(homeIntent) }
        finish()
    }

    private fun handleIgnore(targetUrl: String) {
        // Dismiss warning and return to caller without allowlisting or marking the URL as Safe.
        android.util.Log.w("GuardianIntercept", "User dismissed threat warning for: $targetUrl")
        finish()
    }
}
