package com.secureshield.ai

import android.content.Intent
import android.widget.Button
import androidx.test.core.app.ApplicationProvider
import com.secureshield.ai.vpn.LocalReputationStore
import com.secureshield.ai.vpn.ReputationEntry
import com.secureshield.ai.vpn.ReputationVerdict
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class GuardianInterceptActivityTest {

    private lateinit var store: LocalReputationStore

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        store = LocalReputationStore(context)
        store.clear()
    }

    @After
    fun tearDown() {
        store.clear()
        store.close()
    }

    private fun launchIntercept(
        url: String = "https://phishing-login.example.com/verify",
        classification: String = "Phishing",
        score: Int = 92,
        sourceApp: String = "Messaging"
    ): GuardianInterceptActivity {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val intent = Intent(context, GuardianInterceptActivity::class.java).apply {
            putExtra("target_url", url)
            putExtra("classification", classification)
            putExtra("score", score)
            putExtra("source_app", sourceApp)
        }
        return Robolectric.buildActivity(GuardianInterceptActivity::class.java, intent)
            .create()
            .start()
            .resume()
            .get()
    }

    @Test
    fun keepSafe_blocksDomainNavigatesHomeAndFinishes() {
        val activity = launchIntercept()

        activity.findViewById<Button>(R.id.btn_hud_keep_safe).performClick()

        assertTrue("Activity should finish after Keep Safe", activity.isFinishing)

        val nextIntent = shadowOf(activity).nextStartedActivity
        assertNotNull("Keep Safe should launch Home safe-return intent", nextIntent)
        assertEquals(Intent.ACTION_MAIN, nextIntent.action)
        assertTrue(nextIntent.hasCategory(Intent.CATEGORY_HOME))
        assertTrue((nextIntent.flags and Intent.FLAG_ACTIVITY_NEW_TASK) != 0)

        val entry = store.get("phishing-login.example.com")
        assertNotNull("Keep Safe should record domain in LocalReputationStore", entry)
        assertEquals(ReputationVerdict.BLOCK, entry!!.verdict)
        assertFalse("Keep Safe must never allowlist a threat domain", entry.userAllowlisted)
        assertEquals(92f, entry.riskScore)
    }

    @Test
    fun ignore_dismissesWithoutAllowlistingOrMarkingSafe() {
        val now = System.currentTimeMillis()
        store.put(
            ReputationEntry(
                domain = "phishing-login.example.com",
                verdict = ReputationVerdict.BLOCK,
                riskScore = 92f,
                source = "cloud_scan",
                reason = "Confirmed phishing",
                updatedAtMillis = now,
                expiresAtMillis = now + 60_000L,
                userAllowlisted = false
            )
        )

        val activity = launchIntercept()
        activity.findViewById<Button>(R.id.btn_hud_ignore).performClick()

        assertTrue("Activity should finish after Ignore", activity.isFinishing)
        assertNull("Ignore should return to caller instead of launching Home", shadowOf(activity).nextStartedActivity)

        val entry = store.get("phishing-login.example.com")
        assertNotNull(entry)
        assertEquals(ReputationVerdict.BLOCK, entry!!.verdict)
        assertFalse("Dismissing warning must not allowlist the domain", entry.userAllowlisted)
    }

    @Test
    fun ignore_withNoPriorEntry_doesNotCreateAllowOrSafeEntry() {
        val activity = launchIntercept(url = "https://suspicious.example.org/auth", classification = "Suspicious", score = 55)
        activity.findViewById<Button>(R.id.btn_hud_ignore).performClick()

        assertTrue(activity.isFinishing)
        val entry = store.get("suspicious.example.org")
        assertNull("Dismissing warning must not insert an ALLOW/Safe entry", entry)
    }

    @Test
    fun keepSafe_withMissingScore_preservesBlockWithoutMisleadingScore() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val intent = Intent(context, GuardianInterceptActivity::class.java).apply {
            putExtra("target_url", "https://no-score.example.com/login")
            putExtra("classification", "Suspicious")
            putExtra("source_app", "Browser")
        }
        val activity = Robolectric.buildActivity(GuardianInterceptActivity::class.java, intent)
            .create()
            .start()
            .resume()
            .get()

        assertEquals("--", activity.findViewById<android.widget.TextView>(R.id.text_hud_score).text.toString())
        activity.findViewById<Button>(R.id.btn_hud_keep_safe).performClick()

        val entry = store.get("no-score.example.com")
        assertNotNull(entry)
        assertEquals(ReputationVerdict.BLOCK, entry!!.verdict)
        assertEquals(-1f, entry.riskScore)
        assertFalse(entry.userAllowlisted)
    }
}
