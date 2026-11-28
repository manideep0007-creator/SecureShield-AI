package com.secureshield.ai.auth

import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import com.google.android.gms.auth.api.signin.GoogleSignInStatusCodes
import com.google.android.gms.common.api.CommonStatusCodes
import com.secureshield.ai.LoginActivity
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
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

@RunWith(RobolectricTestRunner::class)
class GoogleAuthHelperTest {

    private lateinit var context: Context
    private lateinit var testKey: SecretKey

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        UserSessionManager.clearSession(context)
        val keyGen = KeyGenerator.getInstance("AES")
        keyGen.init(256)
        testKey = keyGen.generateKey()
        UserSessionManager.secretKeyProvider = { testKey }
    }

    @After
    fun tearDown() {
        UserSessionManager.secretKeyProvider = null
        UserSessionManager.clearSession(context)
    }

    @Test
    fun resolveWebClientId_rejectsPlaceholdersAndAcceptsValidClientId() {
        assertNull(GoogleAuthHelper.resolveWebClientId("", ""))
        assertNull(GoogleAuthHelper.resolveWebClientId("", "secureshield-ai-render.apps.googleusercontent.com"))
        assertNull(GoogleAuthHelper.resolveWebClientId("expected-client-id.apps.googleusercontent.com", null))
        assertNull(GoogleAuthHelper.resolveWebClientId("your-client-id.apps.googleusercontent.com", null))
        assertNull(GoogleAuthHelper.resolveWebClientId("not-a-google-client-id", null))

        val valid = "123456789012-abc123def456.apps.googleusercontent.com"
        assertEquals(valid, GoogleAuthHelper.resolveWebClientId(valid, null))
        assertEquals(valid, GoogleAuthHelper.resolveWebClientId("", valid))
    }

    @Test
    fun mapGoogleSignInError_neverExposesDeveloperDetailsToNormalUsers() {
        val cancel = GoogleAuthHelper.mapGoogleSignInError(GoogleSignInStatusCodes.SIGN_IN_CANCELLED, isDebugBuild = false)
        assertFalse(cancel.isError)
        assertEquals("Sign-in cancelled.", cancel.userMessage)

        val net = GoogleAuthHelper.mapGoogleSignInError(CommonStatusCodes.NETWORK_ERROR, isDebugBuild = false)
        assertTrue(net.isError)
        assertTrue(net.userMessage.contains("Internet connection unavailable"))

        val releaseDevErr = GoogleAuthHelper.mapGoogleSignInError(
            statusCode = CommonStatusCodes.DEVELOPER_ERROR,
            isDebugBuild = false,
            packageName = "com.secureshield.ai",
            sha1 = "7E:66:D5"
        )
        assertTrue(releaseDevErr.isError)
        assertFalse(releaseDevErr.userMessage.contains("SHA-1"))
        assertFalse(releaseDevErr.userMessage.contains("Code 10"))
        assertNull(releaseDevErr.debugDiagnostic)

        val debugDevErr = GoogleAuthHelper.mapGoogleSignInError(
            statusCode = CommonStatusCodes.DEVELOPER_ERROR,
            isDebugBuild = true,
            packageName = "com.secureshield.ai",
            sha1 = "7E:66:D5"
        )
        assertNotNull(debugDevErr.debugDiagnostic)
        assertTrue(debugDevErr.debugDiagnostic!!.contains("Code 10"))
    }

    @Test
    fun mapSuccessMessage_distinguishesNewAndReturningUsers() {
        assertEquals("Account created successfully.", GoogleAuthHelper.mapSuccessMessage("auto_created"))
        assertEquals("Welcome back.", GoogleAuthHelper.mapSuccessMessage("authenticated"))
        assertEquals("Google sign-in successful.", GoogleAuthHelper.mapSuccessMessage(null))
    }

    @Test
    fun googleSessionPersistence_logoutAndRelogin() {
        val auth = AuthResponse(
            status = "auto_created",
            message = "Account created successfully.",
            token = "ss_token_google_test_1234567890",
            user = UserResponse(
                user_id = "usr_google_001",
                email = "global.user@gmail.com",
                full_name = "Global User",
                provider = "google",
                db_file = "secureshield_user_usr_google_001.db",
                created_at = "2026-11-28T00:00:00Z",
                last_login_at = "2026-11-28T00:00:00Z"
            )
        )
        assertTrue(UserSessionManager.saveSession(context, auth))
        assertTrue(UserSessionManager.isLoggedIn(context))
        assertEquals("ss_token_google_test_1234567890", UserSessionManager.getAuthToken(context))

        UserSessionManager.clearSession(context)
        assertFalse(UserSessionManager.isLoggedIn(context))
        assertNull(UserSessionManager.getAuthToken(context))

        assertTrue(UserSessionManager.saveSession(context, auth.copy(status = "authenticated", token = "ss_token_google_test_2")))
        assertEquals("ss_token_google_test_2", UserSessionManager.getAuthToken(context))
    }

    @Test
    fun loginActivity_googleButtonHandlesConfigAndPreventsRepeatedTaps() {
        val activity = Robolectric.buildActivity(LoginActivity::class.java, Intent()).setup().get()
        val btnGoogle = activity.findViewById<android.view.View>(com.secureshield.ai.R.id.btn_google_sign_in)
        val statusText = activity.findViewById<android.widget.TextView>(com.secureshield.ai.R.id.text_auth_status)

        btnGoogle.performClick()

        val configured = GoogleAuthHelper.resolveWebClientId(
            com.secureshield.ai.BuildConfig.GOOGLE_WEB_CLIENT_ID,
            null
        ) != null
        if (configured) {
            // Once sign-in is launched, button is disabled to prevent repeated taps
            assertFalse(btnGoogle.isEnabled)
        } else {
            val msg = statusText.text.toString()
            assertTrue(msg.contains("temporarily unavailable"))
            assertFalse(msg.contains("SHA-1"))
            assertFalse(msg.contains("Code 10"))
        }
    }
}

