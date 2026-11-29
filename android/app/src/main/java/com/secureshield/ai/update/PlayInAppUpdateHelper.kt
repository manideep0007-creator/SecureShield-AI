package com.secureshield.ai.update

import android.content.Context
import android.os.Build
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.IntentSenderRequest
import com.google.android.play.core.appupdate.AppUpdateInfo
import com.google.android.play.core.appupdate.AppUpdateManager
import com.google.android.play.core.appupdate.AppUpdateManagerFactory
import com.google.android.play.core.appupdate.AppUpdateOptions
import com.google.android.play.core.install.model.AppUpdateType
import com.google.android.play.core.install.model.UpdateAvailability
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Wraps Google Play Core In-App Updates for builds installed from Google Play.
 */
object PlayInAppUpdateHelper {

    private const val PLAY_STORE_PACKAGE = "com.android.vending"

    fun isInstalledFromPlayStore(context: Context): Boolean {
        return try {
            val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(context.packageName)
            }
            installer == PLAY_STORE_PACKAGE
        } catch (_: Exception) {
            false
        }
    }

    suspend fun queryPlayUpdate(context: Context): Pair<AppUpdateManager, AppUpdateInfo?>? {
        if (!isInstalledFromPlayStore(context)) return null
        val manager = AppUpdateManagerFactory.create(context.applicationContext)
        val info = suspendCancellableCoroutine<AppUpdateInfo?> { cont ->
            manager.appUpdateInfo
                .addOnSuccessListener { appUpdateInfo ->
                    if (cont.isActive) cont.resume(appUpdateInfo)
                }
                .addOnFailureListener {
                    if (cont.isActive) cont.resume(null)
                }
        }
        return manager to info
    }

    fun isUpdateAvailable(info: AppUpdateInfo?): Boolean {
        if (info == null) return false
        return info.updateAvailability() == UpdateAvailability.UPDATE_AVAILABLE &&
            (info.isUpdateTypeAllowed(AppUpdateType.FLEXIBLE) || info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE))
    }

    fun startUpdateFlow(
        manager: AppUpdateManager,
        info: AppUpdateInfo,
        launcher: ActivityResultLauncher<IntentSenderRequest>,
        preferImmediate: Boolean = false
    ): Boolean {
        val updateType = if (preferImmediate && info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE)) {
            AppUpdateType.IMMEDIATE
        } else if (info.isUpdateTypeAllowed(AppUpdateType.FLEXIBLE)) {
            AppUpdateType.FLEXIBLE
        } else if (info.isUpdateTypeAllowed(AppUpdateType.IMMEDIATE)) {
            AppUpdateType.IMMEDIATE
        } else {
            return false
        }

        return try {
            manager.startUpdateFlowForResult(
                info,
                launcher,
                AppUpdateOptions.newBuilder(updateType).build()
            )
        } catch (_: Exception) {
            false
        }
    }
}

