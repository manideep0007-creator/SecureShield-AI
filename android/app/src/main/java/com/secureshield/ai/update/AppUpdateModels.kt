package com.secureshield.ai.update

enum class UpdateChannel {
    GOOGLE_PLAY,
    DIRECT_APK
}

enum class UpdateAvailabilityStatus {
    UP_TO_DATE,
    UPDATE_AVAILABLE,
    ERROR
}

data class AppVersionInfo(
    val latestVersionCode: Int,
    val latestVersionName: String,
    val minSupportedVersionCode: Int = 1,
    val apkDownloadUrl: String? = null,
    val apkSha256: String? = null,
    val releaseNotes: String = ""
)

data class UpdateCheckResult(
    val currentVersionCode: Int,
    val currentVersionName: String,
    val availableVersionCode: Int,
    val availableVersionName: String,
    val status: UpdateAvailabilityStatus,
    val channel: UpdateChannel,
    val downloadUrl: String? = null,
    val expectedSha256: String? = null,
    val releaseNotes: String = "",
    val errorMessage: String? = null
)

sealed class ApkVerificationResult {
    data class Valid(val apkSha256: String) : ApkVerificationResult()
    data class Invalid(val reason: String) : ApkVerificationResult()
}

