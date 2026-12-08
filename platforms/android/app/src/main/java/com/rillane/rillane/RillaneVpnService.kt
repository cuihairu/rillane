package com.rillane.rillane

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat

/**
 * VpnService face (RIL-150): establish() builds the TUN, then the fd is
 * detached and handed to Rust (rillane-ffi tun_start owns it and runs the
 * minimal data path).
 *
 * Lifecycle (acceptance core):
 * - Foreground service: onStartCommand's first action is startForeground
 *   (CONNECTED_DEVICE type, channel rillane_vpn/IMPORTANCE_LOW).
 * - onRevoke: the system withdraws authorization, so tear down the TUN first,
 *   then stop the runtime (never touch the fd afterwards), then
 *   stopForeground, StateBus REVOKED, stopSelf.
 * - onTrimMemory: do NOT tear down the VPN (a low-memory hint is not a
 *   termination; tearing down would drop the connection) — only republish the
 *   StateBus snapshot so the UI re-reads FFI.
 * - Network switch: registerDefaultNetworkCallback, network label (ignoring
 *   the VPN itself), StateBus.
 *
 * demo routing face: only the 10.111.0.0/24 test segment is taken over
 * (ping 10.111.0.1 goes through the tunnel; the ICMP echo is answered by
 * FFI); 0.0.0.0/0 global takeover opens only after the real proxy path lands
 * with P1-2 TunIngress. No UID list (no addAllowedApplication).
 */
class RillaneVpnService : VpnService() {
    companion object {
        private const val TAG = "RillaneVpn"
        const val ACTION_STOP = "com.rillane.rillane.STOP"
        private const val CHANNEL_ID = "rillane_vpn"
        private const val NOTIFICATION_ID = 1001

        /** FFI handle (reused across the service lifetime; 0 = not started) */
        @Volatile
        var ffiHandle: Long = 0
    }

    private var tunStarted = false

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        registerNetworkCallback()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // First action of the foreground service (go foreground right after the
        // notification channel is ready — FGS type is API 29+)
        startForegroundCompat(buildNotification())

        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopForegroundCompat()
            StateBus.update(state = VpnState.DISCONNECTED, reason = "user")
            stopSelf()
            return START_NOT_STICKY
        }

        StateBus.update(state = VpnState.CONNECTING)
        startVpn()
        return START_NOT_STICKY
    }

    /** The system withdrew VPN authorization (user turned VPN off / appops deny): full ordered teardown */
    override fun onRevoke() {
        Log.i(TAG, "onRevoke: authorization revoked by the system")
        stopVpn()
        stopForegroundCompat()
        StateBus.update(state = VpnState.REVOKED, reason = "revoked")
        stopSelf()
    }

    /** Low-memory hint: not a termination signal — keep the VPN up, only republish the snapshot */
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        Log.i(TAG, "onTrimMemory(level=$level): VPN kept up, republishing state snapshot only")
        StateBus.publish()
    }

    private fun startVpn() {
        // The runtime starts once and is reused across re-creations; config comes
        // from assets (skips the storage-permission boilerplate)
        if (ffiHandle == 0L || RillaneFfi.isRunning(ffiHandle) != 1) {
            if (ffiHandle != 0L) {
                RillaneFfi.stop(ffiHandle)
                ffiHandle = 0
            }
            // RIL-164 segment three: a confirmed import wins; the bundled asset
            // remains the fallback whenever there is no usable import (blank or
            // missing file never bricks startup — see ImportedConfigSource).
            val bundled = assets.open("rillane.yaml").bufferedReader().use { it.readText() }
            val imported = ImportedConfigStore.read(this)
            val config = ImportedConfigSource.resolve(imported, bundled)
            Log.i(
                TAG,
                "runtime config source: ${ImportedConfigSource.sourceName(imported, bundled)}"
            )
            ffiHandle = RillaneFfi.start(config)
            if (ffiHandle == 0L) {
                Log.e(TAG, "rillane runtime start failed: ${RillaneFfi.lastError() ?: "unknown error"}")
                StateBus.update(state = VpnState.ERROR, reason = RillaneFfi.lastError())
                stopSelf()
                return
            }
            Log.i(TAG, "rillane runtime started (rillane-ffi ${RillaneFfi.version()})")
        }

        val tun: ParcelFileDescriptor = Builder()
            .addAddress("10.111.0.2", 24)
            .addRoute("10.111.0.0", 24) // demo takes over the test segment only, see class doc
            .setMtu(1500)
            .setSession("RILLANE demo")
            .establish()
            ?: run {
                Log.e(TAG, "establish() returned null (VPN consent not granted or interface error)")
                StateBus.update(state = VpnState.ERROR, reason = "establish 失败") // i18n-keep: user-visible state reason
                stopSelf()
                return
            }

        // The key handoff of one round of traffic: after detachFd the fd belongs
        // to Rust; JNI tunStart owns it and starts the ICMP echo rotation
        // (crates/rillane-ffi/src/tun.rs)
        val fd = tun.detachFd()
        if (RillaneFfi.tunStart(ffiHandle, fd) != 0) {
            Log.e(TAG, "TUN attach failed: ${RillaneFfi.lastError() ?: "unknown error"}")
            StateBus.update(state = VpnState.ERROR, reason = RillaneFfi.lastError())
            stopSelf()
            return
        }
        tunStarted = true
        StateBus.update(state = VpnState.CONNECTED)
        Log.i(TAG, "TUN attached (fd=$fd); ping 10.111.0.1 verifies one round of traffic")
    }

    /** Ordered teardown: stop the TUN first (join the thread; the fd closes with it), then stop the runtime — never touch the fd afterwards */
    private fun stopVpn() {
        if (ffiHandle != 0L) {
            RillaneFfi.stop(ffiHandle) // stops the TUN thread first internally (fd closes with it)
            ffiHandle = 0
            tunStarted = false
            Log.i(TAG, "rillane runtime stopped")
        }
    }

    override fun onDestroy() {
        stopVpn() // idempotent fallback
        unregisterNetworkCallback()
        super.onDestroy()
    }

    // ------------------------------------------------------------------
    // Foreground service notification
    // ------------------------------------------------------------------

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "VPN",
                NotificationManager.IMPORTANCE_LOW,
            ).apply { setShowBadge(false) }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val launchIntent = Intent(this, MainActivity::class.java)
        val contentIntent = PendingIntent.getActivity(
            this, 0, launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("RILLANE VPN 已连接") // i18n-keep: user-visible notification copy
            .setContentText("接管 10.111.0.0/24（demo 数据面）") // i18n-keep: user-visible notification copy
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    // ------------------------------------------------------------------
    // Network-switch label (ignores the VPN itself; UI syncs instantly via StateBus)
    // ------------------------------------------------------------------

    private var connectivityManager: ConnectivityManager? = null
    @Volatile
    private var lastNetworkLabel: String = "未知" // i18n-keep: user-visible label

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        connectivityManager = cm
        try {
            cm.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    notifyNetworkChanged("available")
                    refreshNetworkLabel(cm)
                }
                override fun onLost(network: Network) = refreshNetworkLabel(cm)
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                    refreshNetworkLabel(cm)
            })
        } catch (t: Throwable) {
            Log.w(TAG, "registerDefaultNetworkCallback failed: ${t.message}")
        }
        refreshNetworkLabel(cm)
    }

    private fun refreshNetworkLabel(cm: ConnectivityManager) {
        val label = networkTypeLabel(cm)
        if (label != lastNetworkLabel) {
            lastNetworkLabel = label
            StateBus.update(networkType = label)
        }
    }

    /**
     * Core of the network-change notification (RIL-044): onAvailable is the
     * semantic moment the new underlying network becomes ready — flush the DNS
     * cache so answers cached from the old network are not reused. Guards a
     * non-zero handle; -1 is only logged, the handle is untouched (this call
     * does not change handle validity). The current-network callback fired at
     * first registration also goes through here (idempotent flush, harmless).
     * Real-device switch (Wi-Fi ↔ cellular) acceptance belongs to the RIL-046 batch.
     */
    private fun notifyNetworkChanged(cause: String) {
        val h = ffiHandle
        if (h == 0L) return
        val rc = RillaneFfi.networkChanged(h)
        if (rc != 0) {
            Log.w(TAG, "networkChanged($cause) failed rc=$rc: ${RillaneFfi.lastError() ?: "unknown error"}")
        }
    }

    /** Label of the current default network; ignores the VPN itself (TRANSPORT_VPN) so "VPN" is not displayed */
    private fun networkTypeLabel(cm: ConnectivityManager): String {
        val network = cm.activeNetwork ?: return "无网络" // i18n-keep: user-visible label
        val caps = cm.getNetworkCapabilities(network) ?: return "未知" // i18n-keep: user-visible label
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "蜂窝" // i18n-keep: user-visible label
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "以太网" // i18n-keep: user-visible label
            else -> "其他" // i18n-keep: user-visible label
        }
    }

    private fun unregisterNetworkCallback() {
        // The DefaultNetworkCallback is unregistered by the system when the service
        // is destroyed; no explicit unregister needed here
    }
}
