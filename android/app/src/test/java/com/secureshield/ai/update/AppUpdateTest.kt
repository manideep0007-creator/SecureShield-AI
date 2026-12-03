package com.secureshield.ai.update

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.test.core.app.ApplicationProvider
import com.google.gson.JsonParser
import com.secureshield.ai.auth.AuthResponse
import com.secureshield.ai.auth.UserResponse
import com.secureshield.ai.auth.UserSessionManager
import com.secureshield.ai.history.ScanHistoryDatabase
import com.secureshield.ai.history.ScanHistoryRepository
import com.secureshield.ai.network.BatchReputationRequest
import com.secureshield.ai.network.BatchReputationResponse
import com.secureshield.ai.network.FeedbackRequest
import com.secureshield.ai.network.FeedbackSubmissionResponse
import com.secureshield.ai.network.ScanInput
import com.secureshield.ai.network.SecureShieldApi
import com.secureshield.ai.network.ServerSettings
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response as OkHttpResponse
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import retrofit2.Response
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

@RunWith(RobolectricTestRunner::class)
class AppUpdateTest {

    private lateinit var context: Context
    private lateinit var testKey: SecretKey

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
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

    private fun fakeApi(versionResponse: () -> Response<com.google.gson.JsonObject>): SecureShieldApi =
        object : com.secureshield.ai.network.FakeSecureShieldApi() {
            override suspend fun getLatestAppVersion() = versionResponse()
        }

    @Test
    fun versionChecking_detectsNewerAndUpToDateAndErrors() = runBlocking {
        val updateAvailable = AppUpdateCoordinator(
            apiProvider = {
                fakeApi {
                    Response.success(
                        JsonParser.parseString(
                            """
                            {
                              "latest_version_code": 7,
                              "latest_version_name": "1.0.7",
                              "apk_download_url": "https://example.com/app.apk",
                              "apk_sha256": "${"a".repeat(64)}",
                              "release_notes": "Security patch"
                            }
                            """.trimIndent()
                        ).asJsonObject
                    )
                }
            },
            currentVersionCodeProvider = { 6 },
            currentVersionNameProvider = { "1.0.6" }
        ).checkForUpdates(null)

        assertEquals(UpdateAvailabilityStatus.UPDATE_AVAILABLE, updateAvailable.status)
        assertEquals(7, updateAvailable.availableVersionCode)
        assertEquals("1.0.7", updateAvailable.availableVersionName)

        val upToDate = AppUpdateCoordinator(
            apiProvider = {
                fakeApi {
                    Response.success(
                        JsonParser.parseString(
                            """{"latest_version_code": 6, "latest_version_name": "1.0.6"}"""
                        ).asJsonObject
                    )
                }
            },
            currentVersionCodeProvider = { 6 },
            currentVersionNameProvider = { "1.0.6" }
        ).checkForUpdates(null)
        assertEquals(UpdateAvailabilityStatus.UP_TO_DATE, upToDate.status)

        val unavailableRelease = AppUpdateCoordinator(
            apiProvider = {
                fakeApi {
                    Response.success(
                        JsonParser.parseString(
                            """
                            {
                              "release_available": false,
                              "latest_version_code": 7,
                              "latest_version_name": "1.0.7",
                              "apk_download_url": null,
                              "apk_sha256": null
                            }
                            """.trimIndent()
                        ).asJsonObject
                    )
                }
            },
            currentVersionCodeProvider = { 5 },
            currentVersionNameProvider = { "1.0.5" }
        ).checkForUpdates(null)
        assertEquals(UpdateAvailabilityStatus.UP_TO_DATE, unavailableRelease.status)

        val err = AppUpdateCoordinator(
            apiProvider = {
                fakeApi {
                    Response.error(503, """{"detail":"down"}""".toResponseBody("application/json".toMediaType()))
                }
            },
            currentVersionCodeProvider = { 6 },
            currentVersionNameProvider = { "1.0.6" }
        ).checkForUpdates(null)
        assertEquals(UpdateAvailabilityStatus.ERROR, err.status)
    }

    @Test
    fun invalidApks_areRejectedByChecksumAndSignatureChecks() {
        val tempFile = File(context.cacheDir, "corrupt_update.apk")
        tempFile.writeText("not-a-real-apk-payload")
        try {
            val badSha = DirectApkUpdater.verifyApkFile(context, tempFile, "0".repeat(64))
            assertTrue(badSha is ApkVerificationResult.Invalid)
            assertTrue((badSha as ApkVerificationResult.Invalid).reason.contains("checksum mismatch"))

            val actualSha = DirectApkUpdater.computeFileSha256(tempFile)!!
            // Even if SHA-256 matches, a non-APK / unsigned / mismatched-signature file must be rejected
            val badPkg = DirectApkUpdater.verifyApkFile(context, tempFile, actualSha)
            assertTrue(badPkg is ApkVerificationResult.Invalid)
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun downloadAndVerifyApk_rejectsInvalidShaAndInterruptedDownload(): Unit = runBlocking {
        val nonHttps = DirectApkUpdater.downloadAndVerifyApk(
            context = context,
            downloadUrl = "http://example.com/app.apk",
            expectedSha256 = "a".repeat(64)
        )
        assertTrue(nonHttps.first == null)
        assertTrue((nonHttps.second as ApkVerificationResult.Invalid).reason.contains("HTTPS"))

        val badShaFormat = DirectApkUpdater.downloadAndVerifyApk(
            context = context,
            downloadUrl = "https://example.com/app.apk",
            expectedSha256 = "not-a-sha256"
        )
        assertTrue(badShaFormat.first == null)
        assertTrue((badShaFormat.second as ApkVerificationResult.Invalid).reason.contains("SHA-256"))

        val unreachableDownload = DirectApkUpdater.downloadAndVerifyApk(
            context = context,
            downloadUrl = "https://127.0.0.1:1/secureshield-update.apk",
            expectedSha256 = "b".repeat(64)
        )
        assertTrue(unreachableDownload.first == null)
        assertTrue((unreachableDownload.second as ApkVerificationResult.Invalid).reason.contains("Download error"))
        val leftover = File(context.cacheDir, "updates/secureshield-update.apk")
        assertTrue(!leftover.exists())
    }

    @Test
    fun userSessionSettingsAndHistoryMigration_surviveAppUpdate(): Unit = runBlocking {
        // 1. Existing login session & server settings persist
        val auth = AuthResponse(
            status = "authenticated",
            message = "OK",
            token = "ss_token_persist_across_update_123",
            user = UserResponse(
                user_id = "usr_persist_01",
                email = "persist@secureshield.ai",
                full_name = "Persist User",
                provider = "google",
                db_file = "secureshield_user_usr_persist_01.db",
                created_at = "2026-01-01T00:00:00Z",
                last_login_at = "2026-01-01T00:00:00Z"
            )
        )
        assertTrue(UserSessionManager.saveSession(context, auth))
        assertTrue(ServerSettings.saveServerUrl(context, "https://secureshield-ai-yzn2.onrender.com/"))

        assertEquals("ss_token_persist_across_update_123", UserSessionManager.getAuthToken(context))
        assertEquals("https://secureshield-ai-yzn2.onrender.com/", ServerSettings.getServerUrl(context))

        // 2. Legacy v1 scan_history database migrates atomically to v5 without losing rows
        val dbName = "migration_test_${System.nanoTime()}.db"
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()
        val legacyDb = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
        legacyDb.execSQL(
            """
            CREATE TABLE scan_history (
                scan_id TEXT PRIMARY KEY NOT NULL,
                timestamp_millis INTEGER NOT NULL,
                source_type TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_score REAL NOT NULL,
                confidence REAL NOT NULL,
                recommended_action TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                flags_json TEXT NOT NULL
            )
            """.trimIndent()
        )
        legacyDb.execSQL(
            """
            INSERT INTO scan_history VALUES (
                '11111111-2222-3333-4444-555555555555',
                1700000000000,
                'url',
                'Phishing',
                85.0,
                0.9,
                'Block link',
                '["Suspicious TLD"]',
                '["suspicious_tld"]'
            )
            """.trimIndent()
        )
        legacyDb.version = 1
        legacyDb.close()

        val upgradedDb = ScanHistoryDatabase(context, dbName)
        val repo = ScanHistoryRepository(context, dbName)
        val stats = repo.getStats()
        assertEquals(1, stats.totalScans)
        assertEquals(1, stats.threatScans)
        val page = repo.getPage()
        assertEquals(1, page.size)
        assertEquals("11111111-2222-3333-4444-555555555555", page[0].scanId)
        repo.close()
        upgradedDb.close()
        dbFile.delete()
    }

    @Test
    fun verifyPackageAndSignature_rejectsMismatchedPackageCertAndDowngrade() {
        val fakeApk = File(context.cacheDir, "fake_pkg.apk").apply { writeText("apk-bytes") }
        try {
            val shadowPm = Shadows.shadowOf(context.packageManager)

            val installedInfo = android.content.pm.PackageInfo().apply {
                packageName = context.packageName
                @Suppress("DEPRECATION")
                versionCode = 5
                @Suppress("DEPRECATION")
                signatures = arrayOf(android.content.pm.Signature(byteArrayOf(1, 2, 3, 4)))
            }
            shadowPm.installPackage(installedInfo)

            val wrongPkgArchive = android.content.pm.PackageInfo().apply {
                packageName = "com.evil.clone"
                @Suppress("DEPRECATION")
                versionCode = 6
                @Suppress("DEPRECATION")
                signatures = arrayOf(android.content.pm.Signature(byteArrayOf(1, 2, 3, 4)))
            }
            shadowPm.setPackageArchiveInfo(fakeApk.absolutePath, wrongPkgArchive)
            val pkgMismatch = DirectApkUpdater.verifyPackageAndSignature(context, fakeApk)
            assertTrue(pkgMismatch is ApkVerificationResult.Invalid)
            assertTrue((pkgMismatch as ApkVerificationResult.Invalid).reason.contains("package mismatch"))

            val downgradeArchive = android.content.pm.PackageInfo().apply {
                packageName = context.packageName
                @Suppress("DEPRECATION")
                versionCode = 5
                @Suppress("DEPRECATION")
                signatures = arrayOf(android.content.pm.Signature(byteArrayOf(1, 2, 3, 4)))
            }
            shadowPm.setPackageArchiveInfo(fakeApk.absolutePath, downgradeArchive)
            val downgrade = DirectApkUpdater.verifyPackageAndSignature(context, fakeApk)
            assertTrue(downgrade is ApkVerificationResult.Invalid)
            assertTrue((downgrade as ApkVerificationResult.Invalid).reason.contains("must be higher"))

            val wrongCertArchive = android.content.pm.PackageInfo().apply {
                packageName = context.packageName
                @Suppress("DEPRECATION")
                versionCode = 6
                @Suppress("DEPRECATION")
                signatures = arrayOf(android.content.pm.Signature(byteArrayOf(9, 9, 9, 9)))
            }
            shadowPm.setPackageArchiveInfo(fakeApk.absolutePath, wrongCertArchive)
            val certMismatch = DirectApkUpdater.verifyPackageAndSignature(context, fakeApk)
            assertTrue(certMismatch is ApkVerificationResult.Invalid)
            assertTrue((certMismatch as ApkVerificationResult.Invalid).reason.contains("signing certificate"))
        } finally {
            fakeApk.delete()
        }
    }

    @Test
    fun downloadAndVerifyApk_retriesOnInterruptionAndReportsProgress(): Unit = runBlocking {
        val payload = "simulated-apk-content-for-retry-test".toByteArray()
        val expectedSha = MessageDigest.getInstance("SHA-256")
            .digest(payload)
            .joinToString("") { "%02x".format(it) }

        var attempts = 0
        val retryClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                attempts++
                if (attempts == 1) {
                    throw IOException("Simulated network drop")
                }
                OkHttpResponse.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(payload.toResponseBody("application/vnd.android.package-archive".toMediaType()))
                    .build()
            }
            .build()

        val progressCalls = mutableListOf<Pair<Long, Long>>()
        val (_, result) = DirectApkUpdater.downloadAndVerifyApk(
            context = context,
            downloadUrl = "https://releases.example.com/app-1.0.6.apk",
            expectedSha256 = expectedSha,
            onProgress = { read, total -> progressCalls.add(read to total) },
            maxRetries = 2,
            client = retryClient
        )

        assertEquals(2, attempts)
        assertTrue(progressCalls.isNotEmpty())
        assertEquals(payload.size.toLong(), progressCalls.last().first)
        // After SHA-256 passes, Robolectric has no real APK archive parser for dummy bytes,
        // confirming retry + progress + SHA-256 verification all executed before archive parsing.
        assertTrue(result is ApkVerificationResult.Invalid)
        assertFalse((result as ApkVerificationResult.Invalid).reason.contains("checksum mismatch"))
    }

    @Test
    @org.robolectric.annotation.Config(sdk = [29])
    fun installPermissionIntentAndPlayStoreDetection_workAsExpected() {
        val permIntent = DirectApkUpdater.buildInstallPermissionIntent(context)
        assertEquals(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, permIntent.action)
        assertEquals("package:${context.packageName}", permIntent.data.toString())

        @Suppress("DEPRECATION")
        context.packageManager.setInstallerPackageName(context.packageName, null)
        assertFalse(PlayInAppUpdateHelper.isInstalledFromPlayStore(context))

        @Suppress("DEPRECATION")
        context.packageManager.setInstallerPackageName(context.packageName, "com.android.vending")
        assertTrue(PlayInAppUpdateHelper.isInstalledFromPlayStore(context))
    }

    @Test
    fun updateCheck_sendsBearerAuth_handles401_andDetects107From106() = runBlocking {
        val server = okhttp3.mockwebserver.MockWebServer()
        server.start()
        val prevAuthProvider = com.secureshield.ai.network.ApiClient.authTokenProvider
        try {
            com.secureshield.ai.network.ApiClient.setBaseUrl(server.url("/").toString())
            com.secureshield.ai.network.ApiClient.authTokenProvider = { "user-session-jwt-123" }

            // 1. Authenticated request returns 1.0.7 (versionCode 7) for installed 1.0.6 (versionCode 6)
            val expectedUrl = "https://github.com/manideep0007-creator/SecureShield-AI/releases/download/v1.0.7-test/SecureShield-AI-1.0.7-test.apk"
            val expectedSha = "88e92b3b7ca8ce0d493cd80ae3b03b2a103b4e6c67480d2cc31e45ff4232f9f6"
            server.enqueue(
                okhttp3.mockwebserver.MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """
                        {
                          "release_available": true,
                          "latest_version_code": 7,
                          "latest_version_name": "1.0.7",
                          "apk_download_url": "$expectedUrl",
                          "apk_sha256": "$expectedSha"
                        }
                        """.trimIndent()
                    )
            )

            val coord = AppUpdateCoordinator(
                apiProvider = { com.secureshield.ai.network.ApiClient.api },
                currentVersionCodeProvider = { 6 },
                currentVersionNameProvider = { "1.0.6" }
            )
            val okResult = coord.checkForUpdates(null)
            val recorded = server.takeRequest()
            assertEquals("Bearer user-session-jwt-123", recorded.getHeader("Authorization"))
            assertEquals(null, recorded.getHeader("X-API-Key"))
            assertEquals(UpdateAvailabilityStatus.UPDATE_AVAILABLE, okResult.status)
            assertEquals(7, okResult.availableVersionCode)
            assertEquals("1.0.7", okResult.availableVersionName)
            assertEquals(expectedUrl, okResult.downloadUrl)
            assertEquals(expectedSha, okResult.expectedSha256)

            // 2. HTTP 401 returns clear sign-in guidance
            server.enqueue(okhttp3.mockwebserver.MockResponse().setResponseCode(401).setBody("""{"detail":"Unauthorized"}"""))
            val unauthResult = coord.checkForUpdates(null)
            assertEquals(UpdateAvailabilityStatus.ERROR, unauthResult.status)
            assertEquals("Sign in required to check for updates (HTTP 401).", unauthResult.errorMessage)
        } finally {
            com.secureshield.ai.network.ApiClient.authTokenProvider = prevAuthProvider
            com.secureshield.ai.network.ApiClient.resetBaseUrl()
            server.shutdown()
        }
    }

    @Test
    fun checkForUpdates_handlesNetworkUnavailableAndInvalidMetadata() = runBlocking {
        val networkErr = AppUpdateCoordinator(
            apiProvider = {
                fakeApi { throw IOException("No route to host") }
            },
            currentVersionCodeProvider = { 8 },
            currentVersionNameProvider = { "1.0.8" }
        ).checkForUpdates(null)
        assertEquals(UpdateAvailabilityStatus.ERROR, networkErr.status)
        assertTrue(networkErr.errorMessage!!.contains("Network unavailable"))

        val invalidArtifactErr = AppUpdateCoordinator(
            apiProvider = {
                fakeApi {
                    Response.success(
                        JsonParser.parseString(
                            """
                            {
                              "release_available": true,
                              "latest_version_code": 9,
                              "latest_version_name": "1.0.9",
                              "apk_download_url": "http://insecure.example.com/app.apk",
                              "apk_sha256": "short"
                            }
                            """.trimIndent()
                        ).asJsonObject
                    )
                }
            },
            currentVersionCodeProvider = { 8 },
            currentVersionNameProvider = { "1.0.8" }
        ).checkForUpdates(null)
        assertEquals(UpdateAvailabilityStatus.ERROR, invalidArtifactErr.status)
        assertTrue(invalidArtifactErr.errorMessage!!.contains("Invalid update metadata"))

        val missingFieldsErr = AppUpdateCoordinator(
            apiProvider = {
                fakeApi {
                    Response.success(
                        JsonParser.parseString("""{"release_available": true}""").asJsonObject
                    )
                }
            },
            currentVersionCodeProvider = { 8 },
            currentVersionNameProvider = { "1.0.8" }
        ).checkForUpdates(null)
        assertEquals(UpdateAvailabilityStatus.ERROR, missingFieldsErr.status)
        assertTrue(missingFieldsErr.errorMessage!!.contains("Invalid update metadata"))
    }

    @Test
    fun fileProviderIntentAndInstalledVersion_areConfiguredProperly() {
        val (code, name) = AppUpdateCoordinator.getInstalledVersion(context)
        assertEquals(com.secureshield.ai.BuildConfig.VERSION_CODE, code)
        assertEquals(com.secureshield.ai.BuildConfig.VERSION_NAME, name)
        assertEquals(10, code)
        assertEquals("1.0.10", name)

        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val apkFile = File(updatesDir, "secureshield-update.apk").apply { writeText("apk") }
        try {
            val intent = DirectApkUpdater.buildPackageInstallerIntent(context, apkFile)
            assertEquals(android.content.Intent.ACTION_VIEW, intent.action)
            assertEquals("application/vnd.android.package-archive", intent.type)
            assertEquals("${context.packageName}.fileprovider", intent.data?.authority)
            assertTrue((intent.flags and android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0)
        } finally {
            apkFile.delete()
        }
    }

    @Test
    fun mainActivity_wiresCheckUpdateButton_andDisplaysDynamicVersion() {
        val auth = AuthResponse(
            status = "authenticated",
            message = "OK",
            token = "ss_token_ui_test",
            user = UserResponse(
                user_id = "usr_ui_01",
                email = "ui@secureshield.ai",
                full_name = "UI User",
                provider = "google",
                db_file = "secureshield_user_usr_ui_01.db",
                created_at = "2026-01-01T00:00:00Z",
                last_login_at = "2026-01-01T00:00:00Z"
            )
        )
        assertTrue(UserSessionManager.saveSession(context, auth))

        val activity = org.robolectric.Robolectric.buildActivity(com.secureshield.ai.MainActivity::class.java)
            .setup()
            .get()
        try {
            val currentVersionView = activity.findViewById<android.widget.TextView>(com.secureshield.ai.R.id.text_current_app_version)
            val checkUpdateButton = activity.findViewById<android.view.View>(com.secureshield.ai.R.id.btn_app_update)
            assertEquals("Current: v1.0.10 (10)", currentVersionView.text.toString())
            assertTrue(checkUpdateButton.hasOnClickListeners())
        } finally {
            activity.finish()
        }
    }
}
