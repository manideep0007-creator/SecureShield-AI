package com.secureshield.ai.network

import com.google.gson.JsonObject
import com.secureshield.ai.auth.AuthResponse
import com.secureshield.ai.auth.GoogleAuthRequest
import com.secureshield.ai.auth.LoginRequest
import com.secureshield.ai.auth.RegisterRequest
import retrofit2.Response

/**
 * Shared test double for [SecureShieldApi].
 * Unstubbed methods throw [UnsupportedOperationException] so tests fail loudly
 * on unexpected network calls and only need to override what they exercise.
 */
open class FakeSecureShieldApi : SecureShieldApi {
    override suspend fun scan(request: ScanInput): Response<JsonObject> =
        throw UnsupportedOperationException("scan() not stubbed in FakeSecureShieldApi")

    override suspend fun sendFeedback(request: FeedbackRequest): Response<FeedbackSubmissionResponse> =
        throw UnsupportedOperationException("sendFeedback() not stubbed in FakeSecureShieldApi")

    override suspend fun register(request: RegisterRequest): Response<AuthResponse> =
        throw UnsupportedOperationException("register() not stubbed in FakeSecureShieldApi")

    override suspend fun login(request: LoginRequest): Response<AuthResponse> =
        throw UnsupportedOperationException("login() not stubbed in FakeSecureShieldApi")

    override suspend fun googleAuth(request: GoogleAuthRequest): Response<AuthResponse> =
        throw UnsupportedOperationException("googleAuth() not stubbed in FakeSecureShieldApi")

    override suspend fun logout(token: String): Response<JsonObject> =
        throw UnsupportedOperationException("logout() not stubbed in FakeSecureShieldApi")

    override suspend fun healthCheck(): Response<JsonObject> =
        throw UnsupportedOperationException("healthCheck() not stubbed in FakeSecureShieldApi")

    override suspend fun readinessCheck(): Response<JsonObject> =
        throw UnsupportedOperationException("readinessCheck() not stubbed in FakeSecureShieldApi")

    override suspend fun threatIntelligenceStatus(): Response<JsonObject> =
        throw UnsupportedOperationException("threatIntelligenceStatus() not stubbed in FakeSecureShieldApi")

    override suspend fun getCurrentUser(): Response<JsonObject> =
        throw UnsupportedOperationException("getCurrentUser() not stubbed in FakeSecureShieldApi")

    override suspend fun getLatestAppVersion(): Response<JsonObject> =
        throw UnsupportedOperationException("getLatestAppVersion() not stubbed in FakeSecureShieldApi")

    override suspend fun checkDomainReputationBatch(request: BatchReputationRequest): Response<BatchReputationResponse> =
        throw UnsupportedOperationException("checkDomainReputationBatch() not stubbed in FakeSecureShieldApi")

    override suspend fun getGmailPushStatus(): Response<GmailPushStatusResponse> =
        throw UnsupportedOperationException("getGmailPushStatus() not stubbed in FakeSecureShieldApi")

    override suspend fun registerGmailPushDevice(request: GmailPushRegisterRequest): Response<GmailPushRegisterResponse> =
        throw UnsupportedOperationException("registerGmailPushDevice() not stubbed in FakeSecureShieldApi")

    override suspend fun unregisterGmailPushDevice(request: GmailPushUnregisterRequest): Response<JsonObject> =
        throw UnsupportedOperationException("unregisterGmailPushDevice() not stubbed in FakeSecureShieldApi")
}
