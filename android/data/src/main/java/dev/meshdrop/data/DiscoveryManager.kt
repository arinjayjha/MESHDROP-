package dev.meshdrop.data

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log
import dev.meshdrop.core.MeshDropEngine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Arbitrates mDNS between screens that only browse (Devices, Send) and the receive service,
 * which also advertises. Holds a Wi-Fi multicast lock while discovery runs: without it many
 * devices filter the multicast responses mDNS depends on.
 */
class DiscoveryManager(context: Context, private val engine: MeshDropEngine) {
    private val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private val lock = wifi.createMulticastLock("meshdrop-mdns").apply { setReferenceCounted(false) }
    private val mutex = Mutex()
    private var browsers = 0
    private var advertising = false
    /** `null` = stopped, otherwise whether the running instance advertises. */
    private var current: Boolean? = null

    suspend fun acquireBrowse() = mutex.withLock { browsers++; apply() }

    suspend fun releaseBrowse() = mutex.withLock { browsers = (browsers - 1).coerceAtLeast(0); apply() }

    suspend fun setAdvertising(on: Boolean) = mutex.withLock { advertising = on; apply() }

    private suspend fun apply() {
        val want: Boolean? = when {
            advertising -> true
            browsers > 0 -> false
            else -> null
        }
        if (want == current) return
        try {
            if (want == null) {
                engine.stopDiscovery()
                if (lock.isHeld) lock.release()
            } else {
                if (!lock.isHeld) lock.acquire()
                engine.startDiscovery(want)
            }
            current = want
        } catch (e: Exception) {
            Log.w("MeshDrop", "discovery change failed", e)
            current = null
            if (lock.isHeld) lock.release()
        }
    }
}
