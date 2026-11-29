package com.secureshield.ai.update

import android.content.Context
import com.secureshield.ai.BuildConfig
import com.secureshield.ai.network.SecureShieldApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/**
 * Unified seamless update coordinator supporting:
 * 1. Google Play In-App Updates when installed via Google Play.
 * 2. Verified direct APK updates via GET /api/app/version for sideloaded/authorized builds.
 */
class AppUpdateCoordinator(
    private val apiProvider: () -> SecureShieldApi,
    private val currentVersionCodeProvider: () -> Int = { BuildConfig.VERSION_CODE },
    private val currentVersionNameProvider: () -> String = { BuildConfig.VERSION_NAME }
) {
    companion object {
        private const val REQUEST_TIMEOUT_MS = 10_000L
    }

    suspend fun checkForUpdates(context: Context?): UpdateCheckResult = withContext(Dispatchers.IO) {
        val currentCode = currentVersionCodeProvider()
        val currentName = currentVersionNameProvider()

        // 1. Check Google Play In-App Updates if installed via Play Store
        if (context != null && PlayInAppUpdateHelper.isInstalledFromPlayStore(context)) {
            val playResult = PlayInAppUpdateHelper.queryPlayUpdate(context)
            val info = playResult?.second
            if (info != null) {
                val availableCode = info.availableVersionCode()
                val isNewer = PlayInAppUpdateHelper.isUpdateAvailable(info) && availableCode > currentCode
                return@withContext UpdateCheckResult(
                    currentVersionCode = currentCode,
                    currentVersionName = currentName,
                    availableVersionCode = if (isNewer) availableCode else currentCode,
                    availableVersionName = if (isNewer) "Play Store v$availableCode" else currentName,
                    status = if (isNewer) UpdateAvailabilityStatus.UPDATE_AVAILABLE else UpdateAvailabilityStatus.UP_TO_DATE,
                    channel = UpdateChannel.GOOGLE_PLAY
                )
            }
        }

        // 2. Fall back to backend /api/app/version metadata for direct/authorized builds
        try {
            val resp = withTimeout(REQUEST_TIMEOUT_MS) {
                apiProvider().getLatestAppVersion()
            }
            if (!resp.isSuccessful || resp.body() == null) {
                val code = resp.code()
                val msg = if (code == 401 || code == 403) {
                    "Sign in required to check for updates (HTTP $code)."
                } else {
                    "Could not check for updates (HTTP $code)."
                }
                return@withContext UpdateCheckResult(
                    currentVersionCode = currentCode,
                    currentVersionName = currentName,
                    availableVersionCode = currentCode,
                    availableVersionName = currentName,
                    status = UpdateAvailabilityStatus.ERROR,
                    channel = UpdateChannel.DIRECT_APK,
                    errorMessage = msg
                )
            }

            val body = resp.body()!!
            val latestCode = body.get("latest_version_code")?.takeIf { !it.isJsonNull }?.asInt ?: currentCode
            val latestName = body.get("latest_version_name")?.takeIf { !it.isJsonNull }?.asString ?: currentName
            val downloadUrl = body.get("apk_download_url")?.takeIf { !it.isJsonNull }?.asString
            val sha256 = body.get("apk_sha256")?.takeIf { !it.isJsonNull }?.asString
            val releaseNotes = body.get("release_notes")?.takeIf { !it.isJsonNull }?.asString ?: ""

            val hasValidArtifact = !downloadUrl.isNullOrBlank() &&
                downloadUrl.startsWith("https://", ignoreCase = true) &&
                !sha256.isNullOrBlank() &&
                sha256.trim().matches(Regex("^[0-9a-fA-F]{64}$"))
            val isNewer = latestCode > currentCode && hasValidArtifact
            UpdateCheckResult(
                currentVersionCode = currentCode,
                currentVersionName = currentName,
                availableVersionCode = if (isNewer) latestCode else currentCode,
                availableVersionName = if (isNewer) latestName else currentName,
                status = if (isNewer) UpdateAvailabilityStatus.UPDATE_AVAILABLE else UpdateAvailabilityStatus.UP_TO_DATE,
                channel = UpdateChannel.DIRECT_APK,
                downloadUrl = if (isNewer) downloadUrl else null,
                expectedSha256 = if (isNewer) sha256 else null,
                releaseNotes = if (isNewer) releaseNotes else ""
            )
        } catch (e: Exception) {
            UpdateCheckResult(
                currentVersionCode = currentCode,
                currentVersionName = currentName,
                availableVersionCode = currentCode,
                availableVersionName = currentName,
                status = UpdateAvailabilityStatus.ERROR,
                channel = UpdateChannel.DIRECT_APK,
                errorMessage = "Update check unavailable (${e.javaClass.simpleName})."
            )
        }
    }
}

