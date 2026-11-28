package com.secureshield.ai.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.secureshield.ai.MainActivity
import com.secureshield.ai.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer

/**
 * Local-first Android VpnService implementing DNS-level threat monitoring.
 * Routes only the virtual DNS server address (10.88.0.2/32) so ordinary app traffic
 * continues using the native network stack without an incomplete full-tunnel forwarder.
 */
class SecureShieldVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.secureshield.ai.vpn.ACTION_START"
        const val ACTION_STOP = "com.secureshield.ai.vpn.ACTION_STOP"
        private const val CHANNEL_ID = "SS_VPN_STATUS"
        private const val NOTIFICATION_ID = 4101
        private const val VPN_ADDRESS = "10.88.0.1"
        private const val VIRTUAL_DNS_SERVER = "10.88.0.2"
        private const val MTU = 1500
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunOutput: FileOutputStream? = null
    private val writeLock = Any()

    private var serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var tunReaderJob: Job? = null
    private var statsJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private var reputationStore: LocalReputationStore? = null
    private var eventProcessor: NetworkEventProcessor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopProtection()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                if (!NetworkProtectionManager.isUserEnabled(this)) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (prepare(this) != null) {
                    NetworkProtectionManager.statusLabel = "VPN permission required"
                    NetworkProtectionManager.isVpnRunning = false
                    NetworkProtectionManager.notifyStateChanged(this)
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForeground(NOTIFICATION_ID, buildStatusNotification("Active (DNS Shield)"))
                startProtection()
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startProtection() {
        if (vpnInterface != null) return

        val store = LocalReputationStore(applicationContext)
        reputationStore = store
        val cacheManager = ReputationCacheManager(store)
        val policyEngine = NetworkPolicyEngine(cacheManager)
        val dnsProxy = DnsProxy(socketProtector = { socket -> protect(socket) })

        val builder = Builder()
            .setSession("SecureShield DNS Shield")
            .setMtu(MTU)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VIRTUAL_DNS_SERVER)
            .addRoute(VIRTUAL_DNS_SERVER, 32)

        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            NetworkProtectionManager.statusLabel = "Failed to establish VPN: ${e.message}"
            NetworkProtectionManager.isVpnRunning = false
            NetworkProtectionManager.notifyStateChanged(this)
            stopSelf()
            return
        }

        if (pfd == null) {
            NetworkProtectionManager.statusLabel = "VPN revoked or unavailable"
            NetworkProtectionManager.isVpnRunning = false
            NetworkProtectionManager.notifyStateChanged(this)
            stopSelf()
            return
        }

        vpnInterface = pfd
        tunOutput = FileOutputStream(pfd.fileDescriptor)

        val processor = NetworkEventProcessor(
            context = applicationContext,
            policyEngine = policyEngine,
            cacheManager = cacheManager,
            dnsProxy = dnsProxy,
            packetWriter = { responsePacket -> writeTunPacket(responsePacket) }
        )
        eventProcessor = processor
        processor.start()

        NetworkProtectionManager.isVpnRunning = true
        NetworkProtectionManager.statusLabel = "Connected (DNS Monitoring)"
        NetworkProtectionManager.notifyStateChanged(this)

        registerNetworkCallback()

        tunReaderJob = serviceScope.launch {
            runTunReaderLoop(pfd)
        }
        statsJob = serviceScope.launch {
            while (isActive) {
                publishStats(processor)
                delay(1500L)
            }
        }
    }

    private fun runTunReaderLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteBuffer.allocate(MTU)
        val raw = buffer.array()
        while (serviceScope.isActive && vpnInterface != null) {
            try {
                val readBytes = input.read(raw)
                if (readBytes <= 0) {
                    if (readBytes < 0) break
                    continue
                }
                val parsed = DnsPacketParser.parseIpUdpDns(raw, readBytes)
                if (parsed != null) {
                    eventProcessor?.enqueuePacket(parsed)
                }
            } catch (_: Exception) {
                break
            }
        }
    }

    private fun writeTunPacket(packet: ByteArray) {
        val out = tunOutput ?: return
        synchronized(writeLock) {
            runCatching {
                out.write(packet)
                out.flush()
            }
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                NetworkProtectionManager.statusLabel = "Connected (DNS Monitoring)"
                NetworkProtectionManager.notifyStateChanged(applicationContext)
            }

            override fun onLost(network: Network) {
                NetworkProtectionManager.statusLabel = "Reconnecting network..."
                NetworkProtectionManager.notifyStateChanged(applicationContext)
            }
        }
        networkCallback = cb
        runCatching { cm.registerDefaultNetworkCallback(cb) }
    }

    private fun publishStats(processor: NetworkEventProcessor) {
        NetworkProtectionManager.domainsChecked = processor.domainsChecked.get()
        NetworkProtectionManager.threatsBlocked = processor.threatsBlocked.get()
        NetworkProtectionManager.lastDnsInspectionMillis = processor.lastDnsInspectionMillis.get()
        NetworkProtectionManager.backendStatus = processor.backendStatus
        NetworkProtectionManager.feedFreshness = processor.feedFreshness
        NetworkProtectionManager.latencyP95Ms = processor.getLatencyPercentiles().p95Ms
        NetworkProtectionManager.notifyStateChanged(this)
    }

    private fun stopProtection() {
        networkCallback?.let { cb ->
            runCatching {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                cm?.unregisterNetworkCallback(cb)
            }
        }
        networkCallback = null

        tunReaderJob?.cancel()
        statsJob?.cancel()
        eventProcessor?.let { proc ->
            publishStats(proc)
            proc.stop()
        }
        eventProcessor = null

        runCatching { tunOutput?.close() }
        tunOutput = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null

        runCatching { reputationStore?.close() }
        reputationStore = null

        NetworkProtectionManager.isVpnRunning = false
        NetworkProtectionManager.statusLabel = "Disabled"
        NetworkProtectionManager.notifyStateChanged(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    override fun onRevoke() {
        NetworkProtectionManager.setUserEnabled(this, false)
        stopProtection()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopProtection()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun buildStatusNotification(statusText: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "SecureShield Network Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Persistent status for SecureShield DNS protection"
                setShowBadge(false)
            }
            manager?.createNotificationChannel(channel)
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SecureShieldVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_protected)
            .setContentTitle("SecureShield DNS Protection")
            .setContentText(statusText)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openIntent)
            .addAction(0, "Stop", stopIntent)
            .build()
    }
}

