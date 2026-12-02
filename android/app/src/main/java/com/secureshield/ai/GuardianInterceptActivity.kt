package com.secureshield.ai

import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class GuardianInterceptActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_guardian_intercept)

        val targetUrl = intent?.getStringExtra("target_url") ?: "Unknown link"
        val classification = intent?.getStringExtra("classification") ?: "Suspicious"
        val score = intent?.getIntExtra("score", 0) ?: 0
        val sourceApp = intent?.getStringExtra("source_app") ?: "this app"

        val threatLabel = when {
            classification.contains("Malware", ignoreCase = true) -> "Malicious link"
            classification.contains("Phishing", ignoreCase = true) -> "Phishing link"
            classification.contains("Deceptive", ignoreCase = true) -> "Deceptive link"
            classification.contains("Suspicious", ignoreCase = true) -> "Suspicious link"
            else -> "Dangerous link"
        }
        findViewById<TextView>(R.id.text_hud_headline)?.text = "$threatLabel detected in $sourceApp"
        findViewById<TextView>(R.id.text_hud_url)?.text = targetUrl
        findViewById<TextView>(R.id.text_hud_score)?.text = score.toString()
        findViewById<TextView>(R.id.text_hud_classification)?.text = classification

        findViewById<Button>(R.id.btn_hud_keep_safe)?.setOnClickListener {
            finish()
        }

        findViewById<Button>(R.id.btn_hud_ignore)?.setOnClickListener {
            finish()
        }
    }
}
