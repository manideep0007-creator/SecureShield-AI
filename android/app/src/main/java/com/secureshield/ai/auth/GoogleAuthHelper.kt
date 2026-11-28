package com.secureshield.ai.auth

import com.google.android.gms.auth.api.signin.GoogleSignInStatusCodes
import com.google.android.gms.common.api.CommonStatusCodes

data class GoogleSignInUiError(
    val userMessage: String,
    val isError: Boolean,
    val debugDiagnostic: String? = null
)

/**
 * Centralized, testable helper for Google Sign-In OAuth client validation,
 * user-friendly error mapping, and privacy-safe diagnostic separation.
 */
object GoogleAuthHelper {

    private val PLACEHOLDER_CLIENT_IDS = setOf(
        "secureshield-ai-render.apps.googleusercontent.com",
        "expected-client-id.apps.googleusercontent.com",
        "your_google_oauth_client_id_here.apps.googleusercontent.com",
        "your_google_client_id_here"
    )

    fun resolveWebClientId(
        buildConfigClientId: String?,
        stringResClientId: String?
    ): String? {
        for (raw in listOf(buildConfigClientId, stringResClientId)) {
            val clean = raw?.trim().orEmpty()
            if (clean.isEmpty()) continue
            if (clean in PLACEHOLDER_CLIENT_IDS) continue
            if (clean.startsWith("your-", ignoreCase = true) || clean.startsWith("your_", ignoreCase = true)) continue
            if (!clean.endsWith(".apps.googleusercontent.com", ignoreCase = true)) continue
            return clean
        }
        return null
    }

    fun mapGoogleSignInError(
        statusCode: Int,
        isDebugBuild: Boolean,
        packageName: String? = null,
        sha1: String? = null
    ): GoogleSignInUiError {
        return when (statusCode) {
            GoogleSignInStatusCodes.SIGN_IN_CANCELLED -> GoogleSignInUiError(
                userMessage = "Sign-in cancelled.",
                isError = false
            )
            CommonStatusCodes.NETWORK_ERROR -> GoogleSignInUiError(
                userMessage = "Internet connection unavailable. Please check your connection and try again.",
                isError = true
            )
            CommonStatusCodes.DEVELOPER_ERROR -> GoogleSignInUiError(
                userMessage = "Google sign-in is temporarily unavailable. Please sign in with Email & Password.",
                isError = true,
                debugDiagnostic = if (isDebugBuild) {
                    "Code 10 (DEVELOPER_ERROR) for package=$packageName sha1=$sha1"
                } else {
                    null
                }
            )
            else -> GoogleSignInUiError(
                userMessage = "Google sign-in is temporarily unavailable. Please sign in with Email & Password.",
                isError = true,
                debugDiagnostic = if (isDebugBuild) {
                    "Google Sign-In statusCode=$statusCode"
                } else {
                    null
                }
            )
        }
    }

    fun mapSuccessMessage(status: String?): String = when (status?.trim()?.lowercase()) {
        "auto_created" -> "Account created successfully."
        "authenticated" -> "Welcome back."
        else -> "Google sign-in successful."
    }

    fun mapNetworkExceptionMessage(): String =
        "Internet connection unavailable. Please try again."
}

