package com.secureshield.ai.update

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * Handles authorized direct APK updates for development or direct distribution:
 * - Downloads over HTTPS only.
 * - Verifies SHA-256 digest in constant time before allowing installation.
 * - Verifies APK package name and signing certificate match the installed app.
 * - Always delegates installation to Android's official package installer with user consent.
 */
object DirectApkUpdater {

    private const val MAX_APK_BYTES = 120L * 1024 * 1024 // 120 MB safety cap
    private const val UPDATES_SUBDIR = "updates"
    private const val UPDATE_APK_NAME = "secureshield-update.apk"

    private val downloadClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .build()
    }

    suspend fun downloadAndVerifyApk(
        context: Context,
        downloadUrl: String,
        expectedSha256: String?,
        onProgress: ((bytesRead: Long, totalBytes: Long) -> Unit)? = null,
        maxRetries: Int = 2,
        client: OkHttpClient = downloadClient
    ): Pair<File?, ApkVerificationResult> = withContext(Dispatchers.IO) {
        if (!downloadUrl.startsWith("https://", ignoreCase = true)) {
            return@withContext null to ApkVerificationResult.Invalid("Update download requires HTTPS.")
        }
        val cleanExpected = expectedSha256?.trim()?.lowercase()
        if (cleanExpected.isNullOrEmpty() || !cleanExpected.matches(Regex("^[0-9a-f]{64}$"))) {
            return@withContext null to ApkVerificationResult.Invalid("Missing or invalid SHA-256 integrity checksum.")
        }

        val updatesDir = File(context.cacheDir, UPDATES_SUBDIR).apply { mkdirs() }
        val targetFile = File(updatesDir, UPDATE_APK_NAME)
        var lastError: Exception? = null

        for (attempt in 0..maxRetries.coerceAtLeast(0)) {
            if (targetFile.exists()) targetFile.delete()
            try {
                val request = Request.Builder().url(downloadUrl).get().build()
                client.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) {
                        return@withContext null to ApkVerificationResult.Invalid("Download failed (HTTP ${response.code}).")
                    }
                    val body = response.body ?: return@withContext null to ApkVerificationResult.Invalid("Empty update response.")
                    val contentLength = body.contentLength()
                    if (contentLength > MAX_APK_BYTES) {
                        return@withContext null to ApkVerificationResult.Invalid("APK exceeds maximum allowed size.")
                    }

                    body.byteStream().use { input ->
                        FileOutputStream(targetFile).use { output ->
                            val buffer = ByteArray(8192)
                            var total = 0L
                            while (true) {
                                currentCoroutineContext().ensureActive()
                                val read = input.read(buffer)
                                if (read < 0) break
                                total += read
                                if (total > MAX_APK_BYTES) {
                                    targetFile.delete()
                                    return@withContext null to ApkVerificationResult.Invalid("APK exceeds maximum allowed size.")
                                }
                                output.write(buffer, 0, read)
                                onProgress?.invoke(total, contentLength)
                            }
                        }
                    }
                }
                lastError = null
                break
            } catch (e: CancellationException) {
                targetFile.delete()
                throw e
            } catch (e: IOException) {
                targetFile.delete()
                lastError = e
                if (attempt < maxRetries) {
                    delay(400L * (attempt + 1))
                }
            } catch (e: Exception) {
                targetFile.delete()
                return@withContext null to ApkVerificationResult.Invalid("Download error: ${e.javaClass.simpleName}.")
            }
        }

        if (lastError != null) {
            targetFile.delete()
            return@withContext null to ApkVerificationResult.Invalid("Download error: ${lastError.javaClass.simpleName}.")
        }

        val verification = verifyApkFile(context, targetFile, cleanExpected)
        if (verification is ApkVerificationResult.Invalid) {
            targetFile.delete()
            return@withContext null to verification
        }
        targetFile to verification
    }

    fun verifyApkFile(
        context: Context,
        apkFile: File,
        expectedSha256Hex: String
    ): ApkVerificationResult {
        if (!apkFile.exists() || apkFile.length() <= 0L) {
            return ApkVerificationResult.Invalid("Downloaded APK is missing or empty.")
        }
        val cleanExpected = expectedSha256Hex.trim().lowercase()
        if (!cleanExpected.matches(Regex("^[0-9a-f]{64}$"))) {
            return ApkVerificationResult.Invalid("Expected SHA-256 checksum is invalid.")
        }

        val actualHash = computeFileSha256(apkFile)
            ?: return ApkVerificationResult.Invalid("Could not compute APK SHA-256 digest.")

        val expectedBytes = cleanExpected.toByteArray(Charsets.UTF_8)
        val actualBytes = actualHash.toByteArray(Charsets.UTF_8)
        if (!MessageDigest.isEqual(expectedBytes, actualBytes)) {
            return ApkVerificationResult.Invalid("APK checksum mismatch; file rejected.")
        }

        // Verify package identity & signing certificate match the currently installed app
        val signatureCheck = verifyPackageAndSignature(context, apkFile)
        if (signatureCheck is ApkVerificationResult.Invalid) {
            return signatureCheck
        }

        return ApkVerificationResult.Valid(actualHash)
    }

    internal fun verifyPackageAndSignature(context: Context, apkFile: File): ApkVerificationResult {
        return try {
            val pm = context.packageManager
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_SIGNATURES
            }
            @Suppress("DEPRECATION")
            val archiveInfo = pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
                ?: return ApkVerificationResult.Invalid("Invalid or corrupted APK package.")

            if (archiveInfo.packageName != context.packageName) {
                return ApkVerificationResult.Invalid("APK package mismatch (${archiveInfo.packageName}).")
            }

            @Suppress("DEPRECATION")
            val installedInfo = pm.getPackageInfo(context.packageName, flags)
            val installedVersionCode = PackageInfoCompat.getLongVersionCode(installedInfo)
            val archiveVersionCode = PackageInfoCompat.getLongVersionCode(archiveInfo)
            if (archiveVersionCode <= installedVersionCode) {
                return ApkVerificationResult.Invalid(
                    "Update versionCode ($archiveVersionCode) must be higher than installed ($installedVersionCode)."
                )
            }

            val installedSigners = extractSignerDigests(installedInfo)
            val archiveSigners = extractSignerDigests(archiveInfo)

            if (installedSigners.isEmpty() || archiveSigners.isEmpty() ||
                installedSigners.intersect(archiveSigners).isEmpty()
            ) {
                return ApkVerificationResult.Invalid("APK signing certificate does not match installed app.")
            }

            ApkVerificationResult.Valid("")
        } catch (_: Exception) {
            ApkVerificationResult.Invalid("Could not verify APK package signature.")
        }
    }

    private fun extractSignerDigests(pkgInfo: android.content.pm.PackageInfo): Set<String> {
        val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.signingInfo?.apkContentsSigners
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        } ?: return emptySet()

        val md = MessageDigest.getInstance("SHA-256")
        return sigs.map { sig ->
            md.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    fun computeFileSha256(file: File): String? = try {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read < 0) break
                md.update(buf, 0, read)
            }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    } catch (_: Exception) {
        null
    }

    fun canRequestPackageInstalls(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
    }

    fun buildInstallPermissionIntent(context: Context): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:${context.packageName}")
            }
        } else {
            Intent(Settings.ACTION_SECURITY_SETTINGS)
        }
    }

    fun buildPackageInstallerIntent(context: Context, verifiedApk: File): Intent {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            verifiedApk
        )
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
}

