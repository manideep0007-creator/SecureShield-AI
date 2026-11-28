package com.secureshield.ai.vpn

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat

data class NetworkProtectionSnapshot(
    val userEnabled: Boolean,
    val vpnRunning: Boolean,
    val statusLabel: String,
    val lastDnsInspectionMillis: Long,
    val domainsChecked: Long,
    val threatsBlocked: Long,
    val backendStatus: String,
    val feedFreshness: String,
    val otherVpnActive: Boolean,
    val latencyP95Ms: Double
)

/**
 * Coordinates VPN consent, conflict detection with third-party VPNs,
 * start/stop lifecycle intents, and live measured telemetry.
 */
object NetworkProtectionManager {

    const val ACTION_VPN_STATE_CHANGED = "com.secureshield.ai.ACTION_VPN_STATE_CHANGED"
    private const val PREFS_NAME = "network_protection_prefs"
    private const val KEY_USER_ENABLED = "vpn_protection_enabled"

    @Volatile
    var isVpnRunning: Boolean = false
        internal set

    @Volatile
    var statusLabel: String = "Disabled"
        internal set

    @Volatile
    var lastDnsInspectionMillis: Long = 0L
        internal set

    @Volatile
    var domainsChecked: Long = 0L
        internal set

    @Volatile
    var threatsBlocked: Long = 0L
        internal set

    @Volatile
    var backendStatus: String = "Standby"
        internal set

    @Volatile
    var feedFreshness: String = "Not synced"
        internal set

    @Volatile
    var latencyP95Ms: Double = 0.0
        internal set

    fun isUserEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_USER_ENABLED, false)

    fun setUserEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_USER_ENABLED, enabled)
            .apply()
    }

    /**
     * Returns null if VPN permission is already granted, or an Intent to launch Android's system consent dialog.
     */
    fun prepareVpn(context: Context): Intent? = VpnService.prepare(context)

    /**
     * Detects whether another VPN is currently active while SecureShield's VPN is not running.
     */
    fun isAnotherVpnActive(context: Context): Boolean {
        if (isVpnRunning) return false
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    fun startVpnService(context: Context) {
        setUserEnabled(context, true)
        val intent = Intent(context, SecureShieldVpnService::class.java).apply {
            action = SecureShieldVpnService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ContextCompat.startForegroundService(context, intent)
        } else {
            context.startService(intent)
        }
    }

    fun stopVpnService(context: Context) {
        setUserEnabled(context, false)
        val intent = Intent(context, SecureShieldVpnService::class.java).apply {
            action = SecureShieldVpnService.ACTION_STOP
        }
        context.startService(intent)
    }

    fun snapshot(context: Context): NetworkProtectionSnapshot =
        NetworkProtectionSnapshot(
            userEnabled = isUserEnabled(context),
            vpnRunning = isVpnRunning,
            statusLabel = statusLabel,
            lastDnsInspectionMillis = lastDnsInspectionMillis,
            domainsChecked = domainsChecked,
            threatsBlocked = threatsBlocked,
            backendStatus = backendStatus,
            feedFreshness = feedFreshness,
            otherVpnActive = isAnotherVpnActive(context),
            latencyP95Ms = latencyP95Ms
        )

    internal fun notifyStateChanged(context: Context) {
        context.sendBroadcast(Intent(ACTION_VPN_STATE_CHANGED).setPackage(context.packageName))
    }
}

