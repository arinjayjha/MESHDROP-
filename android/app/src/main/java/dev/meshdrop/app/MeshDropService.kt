package dev.meshdrop.app

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import android.util.Log
import androidx.core.app.ServiceCompat
import dev.meshdrop.core.userMessage
import dev.meshdrop.engine.MeshDropException
import dev.meshdrop.engine.TransferDirection
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.sample
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Foreground service that keeps the receiver and mDNS advertisement alive while the UI is in the
 * background. Type `dataSync`; on Android 15 the system may time it out (see [onTimeout]).
 */
class MeshDropService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var started = false
    private val notified = mutableSetOf<ULong>()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        ServiceCompat.startForeground(
            this, Notifications.ID_SERVICE, Notifications.service(this, emptyList()),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
        )
        if (!started) {
            started = true
            begin()
        }
        // Not sticky: restarting a foreground service from the background is restricted on Android 12+.
        return START_NOT_STICKY
    }

    @OptIn(FlowPreview::class)
    private fun begin() {
        val graph = graph
        val engine = graph.engine
        scope.launch {
            // A previous instance may still be stopping the receiver; never race it.
            pendingStop?.join()
            try {
                engine.startReceiver(graph.coordinator.receiveDir.absolutePath)
            } catch (_: MeshDropException.AlreadyRunning) {
                // already listening
            } catch (e: Exception) {
                Log.w(TAG, "receiver failed to start", e)
                Notifications.showResult(this@MeshDropService, "receiver", "Could not start receiving: ${e.userMessage()}", null)
                stopSelf()
                return@launch
            }
            graph.discovery.setAdvertising(graph.settings.current().discoverable)
        }
        scope.launch {
            engine.offers.collect { offers ->
                val ids = offers.map { it.requestId }.toSet()
                (notified - ids).forEach { Notifications.cancelOffer(this@MeshDropService, it) }
                notified.retainAll(ids)
                offers.filter { notified.add(it.requestId) }.forEach { Notifications.showOffer(this@MeshDropService, it) }
            }
        }
        scope.launch {
            engine.progress.sample(1_000).collect { active ->
                Notifications.updateService(this@MeshDropService, active.values)
            }
        }
        scope.launch {
            graph.coordinator.notices.collect { notice ->
                val r = notice.result ?: return@collect
                if (r.direction == TransferDirection.INCOMING) {
                    Notifications.showResult(this@MeshDropService, r.jobId, notice.text, notice.savedUris.singleOrNull())
                }
            }
        }
        scope.launch {
            // Skip the current value; react only to the receiver stopping while we run.
            engine.receiver.drop(1).collect { state ->
                if (!state.running && state.error != null) {
                    Notifications.showResult(this@MeshDropService, "receiver", "Receiving stopped: ${state.error}", null)
                    stopSelf()
                }
            }
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.i(TAG, "foreground service time limit reached; stopping receiver")
        stopSelf()
    }

    override fun onDestroy() {
        val graph = graph
        scope.cancel()
        notified.forEach { Notifications.cancelOffer(this, it) }
        pendingStop = graph.scope.launch {
            withContext(NonCancellable) {
                graph.discovery.setAdvertising(false)
                graph.engine.stopReceiver()
            }
        }
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "dev.meshdrop.action.STOP_RECEIVING"

        /** Teardown of the last instance; a new instance waits for it before starting. */
        @Volatile
        private var pendingStop: Job? = null
        private const val TAG = "MeshDrop"
    }
}
