package com.secureshield.ai.update

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.pm.PackageInfoCompat
import com.google.gson.JsonParseException
import com.secureshield.ai.BuildConfig
import com.secureshield.ai.network.SecureShieldApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.IOException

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
        private const val REQUEST_TIMEOUT_MS = 60_000L

        fun getInstalledVersion(context: Context): Pair<Int, String> {
            return try {
                val pm = context.packageManager
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(context.packageName, 0)
                }
                val code = PackageInfoCompat.getLongVersionCode(info).toInt()
                val name = info.versionName?.takeIf { it.isNotBlank() } ?: BuildConfig.VERSION_NAME
                code to name
            } catch (_: Exception) {
                BuildConfig.VERSION_CODE to BuildConfig.VERSION_NAME
            }
        }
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
            val releaseAvailable = body.get("release_available")?.takeIf { !it.isJsonNull }?.asBoolean
            val latestCodeElement = body.get("latest_version_code")?.takeIf { !it.isJsonNull }
            val latestNameElement = body.get("latest_version_name")?.takeIf { !it.isJsonNull }

            if (releaseAvailable != false && (latestCodeElement == null || latestNameElement == null)) {
                return@withContext errorResult(
                    currentCode,
                    currentName,
                    "Invalid update metadata received from server."
                )
            }

            val latestCode = latestCodeElement?.asInt ?: currentCode
            val latestName = latestNameElement?.asString?.trim()?.takeIf { it.isNotEmpty() } ?: currentName
            if (latestCode <= 0) {
                return@withContext errorResult(
                    currentCode,
                    currentName,
                    "Invalid update metadata received from server."
                )
            }

            val downloadUrl = body.get("apk_download_url")?.takeIf { !it.isJsonNull }?.asString?.trim()
            val sha256 = body.get("apk_sha256")?.takeIf { !it.isJsonNull }?.asString?.trim()
            val releaseNotes = body.get("release_notes")?.takeIf { !it.isJsonNull }?.asString?.trim() ?: ""

            val hasValidArtifact = !downloadUrl.isNullOrBlank() &&
                downloadUrl.startsWith("https://", ignoreCase = true) &&
                !sha256.isNullOrBlank() &&
                sha256.matches(Regex("^[0-9a-fA-F]{64}$"))

            if (releaseAvailable == false || latestCode <= currentCode) {
                return@withContext UpdateCheckResult(
                    currentVersionCode = currentCode,
                    currentVersionName = currentName,
                    availableVersionCode = currentCode,
                    availableVersionName = currentName,
                    status = UpdateAvailabilityStatus.UP_TO_DATE,
                    channel = UpdateChannel.DIRECT_APK
                )
            }

            if (!hasValidArtifact) {
                return@withContext errorResult(
                    currentCode,
                    currentName,
                    "Invalid update metadata received from server."
                )
            }

            UpdateCheckResult(
                currentVersionCode = currentCode,
                currentVersionName = currentName,
                availableVersionCode = latestCode,
                availableVersionName = latestName,
                status = UpdateAvailabilityStatus.UPDATE_AVAILABLE,
                channel = UpdateChannel.DIRECT_APK,
                downloadUrl = downloadUrl,
                expectedSha256 = sha256,
                releaseNotes = releaseNotes
            )
        } catch (_: TimeoutCancellationException) {
            errorResult(currentCode, currentName, "Network unavailable or request timed out.")
        } catch (_: IOException) {
            errorResult(currentCode, currentName, "Network unavailable. Check your internet connection.")
        } catch (e: Exception) {
            val msg = when (e) {
                is JsonParseException,
                is IllegalStateException,
                is NumberFormatException,
                is UnsupportedOperationException,
                is ClassCastException -> "Invalid update metadata received from server."
                else -> "Update check unavailable (${e.javaClass.simpleName})."
            }
            errorResult(currentCode, currentName, msg)
        }
    }

    private fun errorResult(
        currentCode: Int,
        currentName: String,
        message: String
    ): UpdateCheckResult = UpdateCheckResult(
        currentVersionCode = currentCode,
        currentVersionName = currentName,
        availableVersionCode = currentCode,
        availableVersionName = currentName,
        status = UpdateAvailabilityStatus.ERROR,
        channel = UpdateChannel.DIRECT_APK,
        errorMessage = message
    )
}

