package dev.meshdrop.data

import android.net.Uri
import android.util.Log
import dev.meshdrop.core.MeshDropEngine
import dev.meshdrop.core.userMessage
import dev.meshdrop.engine.IncomingOffer
import dev.meshdrop.engine.TransferDirection
import dev.meshdrop.engine.TransferOutcome
import dev.meshdrop.engine.TransferResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.sample
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/** User-visible event raised by background coordination (shown as snackbar / notification). */
data class Notice(val text: String, val result: TransferResult? = null, val savedUris: List<String> = emptyList())

/**
 * Application-scoped glue between the engine and Android: history rows, staging of picked
 * files, publishing of received files, auto-accept and low-storage declines, restart recovery.
 */
class TransferCoordinator(
    private val engine: MeshDropEngine,
    private val history: HistoryRepository,
    private val settings: SettingsRepository,
    private val stager: FileStager,
    private val publisher: FilePublisher,
    /** Private directory the engine writes incoming files to. */
    val receiveDir: File,
    private val scope: CoroutineScope,
) {
    private val stagedByJob = ConcurrentHashMap<String, String>()
    private val decided = ConcurrentHashMap.newKeySet<ULong>()
    private val _notices = MutableSharedFlow<Notice>(extraBufferCapacity = 32)
    val notices: SharedFlow<Notice> = _notices.asSharedFlow()

    @OptIn(FlowPreview::class)
    fun start() {
        scope.launch {
            runCatching { history.recoverAfterRestart() }.onFailure { Log.w(TAG, "history recovery", it) }
            runCatching {
                val keep = engine.listResumableTransfers().flatMap { t -> t.files.mapNotNull { it.path } }.toSet()
                stager.sweep(keep)
            }.onFailure { Log.w(TAG, "staging sweep", it) }
        }
        scope.launch { engine.results.collect { onFinished(it) } }
        scope.launch {
            engine.progress.sample(1_000).collect { active ->
                active.values.forEach { runCatching { history.updateProgress(it.jobId, it.transferredBytes.toLong()) } }
            }
        }
        scope.launch {
            engine.offers.collect { offers ->
                decided.retainAll(offers.map { it.requestId }.toSet())
                offers.forEach { evaluate(it) }
            }
        }
    }

    /** Free space check for an incoming offer under current settings. */
    suspend fun hasRoomFor(offer: IncomingOffer): Boolean {
        val publishing = settings.current().saveToDownloads
        val required = StorageGuard.requiredForIncoming(offer.files.map { it.sizeBytes.toLong() }, publishing)
        return StorageGuard.hasRoomFor(StorageGuard.availableBytes(receiveDir), required)
    }

    suspend fun accept(offer: IncomingOffer) {
        if (!decided.add(offer.requestId)) return
        if (!hasRoomFor(offer)) {
            decided.remove(offer.requestId)
            decline(offer, LOW_STORAGE_REASON)
            return
        }
        history.recordIncomingAccepted(offer)
        try {
            engine.respondToOffer(offer.requestId, true)
        } catch (e: Exception) {
            _notices.tryEmit(Notice("Could not accept: ${e.userMessage()}"))
        }
    }

    suspend fun decline(offer: IncomingOffer, reason: String? = null) {
        decided.add(offer.requestId)
        runCatching { engine.respondToOffer(offer.requestId, false, reason) }
        if (reason != null) history.recordDeclined(offer, reason)
    }

    /** Stages picked documents and starts sending them. Returns the job id. */
    suspend fun send(peerDeviceId: String, uris: List<Uri>, note: String?): String {
        val batch = stager.stage(uris)
        try {
            val jobId = engine.sendFiles(peerDeviceId, batch.paths, note)
            stagedByJob[jobId] = batch.paths.first()
            history.recordOutgoingStarted(jobId, peerDeviceId, engine.peer(peerDeviceId)?.label, batch.names, batch.totalBytes)
            return jobId
        } catch (e: Exception) {
            batch.dir.deleteRecursively()
            throw e
        }
    }

    suspend fun resume(transferId: String): String {
        val saved = engine.listResumableTransfers().firstOrNull { it.transferId == transferId }
        val jobId = engine.resumeTransfer(transferId)
        if (saved != null) {
            saved.files.firstOrNull()?.path?.let { stagedByJob[jobId] = it }
            history.recordOutgoingStarted(
                jobId, saved.peerDeviceId, saved.peerLabel, saved.files.map { it.name }, saved.totalBytes.toLong(),
                resumedTransferId = transferId,
            )
        }
        return jobId
    }

    suspend fun discard(transferId: String) {
        val saved = engine.listResumableTransfers().firstOrNull { it.transferId == transferId }
        engine.discardResumableTransfer(transferId)
        saved?.files?.firstOrNull()?.path?.let(stager::releaseContaining)
    }

    private suspend fun evaluate(offer: IncomingOffer) {
        if (offer.requestId in decided) return
        val s = settings.current()
        when {
            !hasRoomFor(offer) -> {
                decline(offer, LOW_STORAGE_REASON)
                _notices.tryEmit(Notice("Declined ${offer.files.size} file(s) from ${offer.peerName}: not enough storage"))
            }
            s.autoAcceptPaired && offer.peerPaired -> accept(offer)
        }
    }

    private suspend fun onFinished(result: TransferResult) {
        var saved = emptyList<String>()
        var message: String? = null
        if (result.direction == TransferDirection.INCOMING && result.outcome == TransferOutcome.COMPLETED) {
            val paths = result.files.mapNotNull { it.path }
            saved = if (settings.current().saveToDownloads) {
                runCatching { publisher.publish(paths) }.getOrElse {
                    message = "Saved in app storage (Downloads unavailable: ${it.userMessage()})"
                    paths
                }
            } else {
                paths
            }
        }
        if (result.direction == TransferDirection.OUTGOING && !result.resumable) {
            stagedByJob.remove(result.jobId)?.let(stager::releaseContaining)
        }
        runCatching { history.recordFinished(result, saved) }.onFailure { Log.w(TAG, "history write", it) }
        _notices.tryEmit(Notice(message ?: describe(result), result, saved))
    }

    companion object {
        private const val TAG = "MeshDrop"
        const val LOW_STORAGE_REASON = "Receiver is low on storage"

        fun describe(r: TransferResult): String {
            val who = r.peerName ?: r.peerDeviceId.take(8)
            val what = if (r.files.size == 1) r.files[0].name else "${r.files.size} files"
            return when (r.outcome) {
                TransferOutcome.COMPLETED -> if (r.direction == TransferDirection.INCOMING) "Received $what from $who" else "Sent $what to $who"
                TransferOutcome.REJECTED -> "$who declined${r.message?.let { ": $it" } ?: ""}"
                TransferOutcome.PAUSED -> "Paused — resume from Transfers"
                TransferOutcome.CANCELLED -> "Transfer cancelled"
                TransferOutcome.FAILED -> "Transfer failed${r.message?.let { ": $it" } ?: ""}" + if (r.resumable) " (resumable)" else ""
            }
        }
    }
}
