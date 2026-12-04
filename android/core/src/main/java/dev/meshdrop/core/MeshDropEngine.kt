package dev.meshdrop.core

import dev.meshdrop.engine.InviteInfo
import dev.meshdrop.engine.IncomingOffer
import dev.meshdrop.engine.MeshDropNode
import dev.meshdrop.engine.NearbyDevice
import dev.meshdrop.engine.NodeConfig
import dev.meshdrop.engine.NodeEventListener
import dev.meshdrop.engine.PairingSession
import dev.meshdrop.engine.PeerInfo
import dev.meshdrop.engine.ResumableTransfer
import dev.meshdrop.engine.TransferProgress
import dev.meshdrop.engine.TransferResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

/** Static configuration for [MeshDropEngine]. */
data class EngineConfig(
    /** Private directory for the device key, trust store and sender resume state. */
    val homeDir: String,
    val deviceName: String,
    val appVersion: String,
    /** Fixed UDP port so pairing invites and mDNS adverts stay valid across receiver restarts. */
    val receivePort: Int = DEFAULT_RECEIVE_PORT,
) {
    companion object {
        const val DEFAULT_RECEIVE_PORT = 47820
    }
}

/** Receiver lifecycle as observed by the UI and the foreground service. */
data class ReceiverState(
    val running: Boolean = false,
    val port: Int? = null,
    val destination: String? = null,
    /** Set when the receiver stopped unexpectedly. */
    val error: String? = null,
)

/**
 * Kotlin-friendly facade over the Rust [MeshDropNode].
 *
 * Engine callbacks arrive on Rust worker threads and are folded into thread-safe [StateFlow]s.
 * Blocking FFI calls run on [io]; the Rust side never blocks on Kotlin.
 */
class MeshDropEngine(
    config: EngineConfig,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : AutoCloseable {

    private val hub = EventHub()
    private val node = MeshDropNode(
        NodeConfig(
            homeDir = config.homeDir,
            deviceName = config.deviceName,
            platform = "android",
            appVersion = config.appVersion,
            receivePort = config.receivePort.toUShort(),
        ),
        hub,
    )

    private val _peers = MutableStateFlow(node.listPeers())
    private val _deviceName = MutableStateFlow(node.deviceName())

    /** Offers waiting for a decision, oldest first. */
    val offers: StateFlow<List<IncomingOffer>> = hub.offers.asStateFlow()

    /** Progress of active transfers keyed by job id. */
    val progress: StateFlow<Map<String, TransferProgress>> = hub.progress.asStateFlow()

    /** Every finished transfer (any outcome). Hot: collect from application start. */
    val results: SharedFlow<TransferResult> = hub.results.asSharedFlow()

    /** Devices currently visible on the LAN, keyed by device id (unverified hints). */
    val nearby: StateFlow<Map<String, NearbyDevice>> = hub.nearby.asStateFlow()

    val receiver: StateFlow<ReceiverState> = hub.receiver.asStateFlow()

    /** Paired devices (trusted and revoked). */
    val peers: StateFlow<List<PeerInfo>> = _peers.asStateFlow()

    val deviceName: StateFlow<String> = _deviceName.asStateFlow()

    val deviceId: String = node.deviceId()
    val shortDeviceId: String = node.shortDeviceId()

    // ----- identity & trust -----------------------------------------------------------------

    suspend fun setDeviceName(name: String) = call {
        node.setDeviceName(name.trim())
        _deviceName.value = node.deviceName()
    }

    suspend fun refreshPeers() = call { _peers.value = node.listPeers() }

    suspend fun renamePeer(deviceId: String, label: String) = mutatePeers { node.renamePeer(deviceId, label.trim()) }

    suspend fun revokePeer(deviceId: String) = mutatePeers { node.revokePeer(deviceId) }

    suspend fun removePeer(deviceId: String) = mutatePeers { node.removePeer(deviceId) }

    fun peer(deviceId: String): PeerInfo? = _peers.value.firstOrNull { it.deviceId == deviceId }

    // ----- pairing ---------------------------------------------------------------------------

    /** Starts hosting a single-use invite; show [PairingSession.inviteUri] as a QR code. */
    suspend fun startPairing(ttlSecs: Int = 120, advertiseIps: List<String> = emptyList()): PairingSession =
        call { node.startPairing(ttlSecs.toUInt(), advertiseIps) }

    /** Waits until a joiner completes pairing with [session]. */
    suspend fun awaitPairing(session: PairingSession): PeerInfo =
        session.wait().also { refreshPeers() }

    suspend fun parseInvite(uri: String): InviteInfo = call { node.parseInvite(uri.trim()) }

    suspend fun joinPairing(uri: String): PeerInfo =
        node.joinPairing(uri.trim()).also { refreshPeers() }

    // ----- receiving -------------------------------------------------------------------------

    /** Starts the receiver (paired peers only). Offers always arrive for an explicit decision. */
    suspend fun startReceiver(destinationDir: String): Int = call {
        val port = node.startReceiver(destinationDir, false).toInt()
        hub.receiver.value = ReceiverState(running = true, port = port, destination = destinationDir)
        port
    }

    suspend fun stopReceiver() = call {
        runCatching { node.stopReceiver() }
        hub.receiver.update { it.copy(running = false, port = null) }
    }

    suspend fun respondToOffer(requestId: ULong, accept: Boolean, reason: String? = null) = call {
        node.respondToOffer(requestId, accept, reason)
        hub.removeOffer(requestId)
    }

    // ----- sending ---------------------------------------------------------------------------

    /** Starts sending [paths] to a paired device; returns the job id. */
    suspend fun sendFiles(peerDeviceId: String, paths: List<String>, note: String? = null): String =
        call { node.sendFiles(peerDeviceId, null, paths, note?.takeIf { it.isNotBlank() }) }

    suspend fun resumeTransfer(transferId: String): String = call { node.resumeTransfer(transferId, null) }

    suspend fun listResumableTransfers(): List<ResumableTransfer> = call { node.listResumableTransfers() }

    suspend fun discardResumableTransfer(transferId: String) = call { node.discardResumableTransfer(transferId) }

    suspend fun pauseTransfer(jobId: String) = call { node.pauseTransfer(jobId) }

    suspend fun cancelTransfer(jobId: String) = call { node.cancelTransfer(jobId) }

    // ----- discovery -------------------------------------------------------------------------

    suspend fun startDiscovery(advertise: Boolean) = call {
        try {
            node.startDiscovery(advertise)
        } catch (_: dev.meshdrop.engine.MeshDropException.AlreadyRunning) {
            node.stopDiscovery()
            node.startDiscovery(advertise)
        }
    }

    suspend fun stopDiscovery() = call {
        runCatching { node.stopDiscovery() }
        hub.nearby.value = emptyMap()
    }

    override fun close() {
        node.close()
    }

    private suspend fun <T> call(block: () -> T): T = withContext(io) { block() }

    private suspend fun mutatePeers(block: () -> Unit) = call {
        block()
        _peers.value = node.listPeers()
    }

    /** Receives engine callbacks on Rust threads. Must never block. */
    private inner class EventHub : NodeEventListener {
        val offers = MutableStateFlow<List<IncomingOffer>>(emptyList())
        val progress = MutableStateFlow<Map<String, TransferProgress>>(emptyMap())
        val results = MutableSharedFlow<TransferResult>(extraBufferCapacity = 256)
        val nearby = MutableStateFlow<Map<String, NearbyDevice>>(emptyMap())
        val receiver = MutableStateFlow(ReceiverState())

        fun removeOffer(requestId: ULong) = offers.update { list -> list.filterNot { it.requestId == requestId } }

        override fun onIncomingOffer(offer: IncomingOffer) = offers.update { it + offer }

        override fun onOfferClosed(requestId: ULong) = removeOffer(requestId)

        override fun onTransferProgress(progress: TransferProgress) =
            this.progress.update { it + (progress.jobId to progress) }

        override fun onTransferFinished(result: TransferResult) {
            progress.update { it - result.jobId }
            results.tryEmit(result)
        }

        override fun onReceiverStopped(error: String?) =
            receiver.update { it.copy(running = false, port = null, error = error) }

        override fun onDeviceFound(device: NearbyDevice) = nearby.update { it + (device.deviceId to device) }

        override fun onDeviceLost(deviceId: String) = nearby.update { it - deviceId }
    }
}
