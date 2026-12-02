package com.rillane.rillane

import android.os.Handler
import android.os.Looper
import java.util.concurrent.CopyOnWriteArrayList

/** VPN lifecycle state (REVOKED = authorization withdrawn by the system, distinct from DISCONNECTED) */
enum class VpnState { DISCONNECTED, CONNECTING, CONNECTED, ERROR, REVOKED }

/** Snapshot for instant UI sync (state + current network label + trigger reason) */
data class VpnSnapshot(
    val state: VpnState,
    val networkType: String,
    val reason: String?
)

/**
 * In-process state bus: VpnService lifecycle / network switches sync the UI
 * instantly (1s polling is only for the usage panel). Listeners are dispatched
 * on the main thread; subscribing immediately delivers the current snapshot
 * (no blank first frame).
 */
object StateBus {
    @Volatile
    var snapshot: VpnSnapshot = VpnSnapshot(VpnState.DISCONNECTED, "未知", null) // i18n-keep: user-visible label
        private set

    private val listeners = CopyOnWriteArrayList<(VpnSnapshot) -> Unit>()
    private val handler = Handler(Looper.getMainLooper())

    /** Update the snapshot (null fields keep their current value; reason resets when state changes) */
    fun update(state: VpnState? = null, networkType: String? = null, reason: String? = null) {
        val next = VpnSnapshot(
            state = state ?: snapshot.state,
            networkType = networkType ?: snapshot.networkType,
            reason = if (state != null) reason else snapshot.reason,
        )
        if (next == snapshot) return
        snapshot = next
        handler.post { listeners.forEach { it(next) } }
    }

    /** Subscribe to snapshots (main-thread callbacks; returns an unsubscribe function) */
    fun subscribe(onSnapshot: (VpnSnapshot) -> Unit): () -> Unit {
        listeners.add(onSnapshot)
        onSnapshot(snapshot)
        return { listeners.remove(onSnapshot) }
    }

    /** Republish the current snapshot (low-memory hints etc.: the UI re-reads FFI, state unchanged) */
    fun publish() {
        handler.post { listeners.forEach { it(snapshot) } }
    }
}
