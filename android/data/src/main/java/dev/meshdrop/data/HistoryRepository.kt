package dev.meshdrop.data

import dev.meshdrop.engine.IncomingOffer
import dev.meshdrop.engine.TransferDirection
import dev.meshdrop.engine.TransferOutcome
import dev.meshdrop.engine.TransferResult
import kotlinx.coroutines.flow.Flow

/** Transfer history persisted in Room; keyed per app session because engine job ids restart. */
class HistoryRepository(
    private val dao: TransferDao,
    private val session: String = System.currentTimeMillis().toString(),
    private val clock: () -> Long = System::currentTimeMillis,
) {
    fun observe(): Flow<List<TransferRecordEntity>> = dao.observeRecent()

    fun rowId(jobId: String) = "$session-$jobId"

    /** Marks rows left `IN_PROGRESS` by an earlier process as interrupted; prunes > 180 days. */
    suspend fun recoverAfterRestart(): Int {
        val now = clock()
        dao.pruneOlderThan(now - RETENTION_MS)
        return dao.markInterrupted(now, "$session-%")
    }

    suspend fun recordOutgoingStarted(
        jobId: String,
        peerDeviceId: String,
        peerName: String?,
        names: List<String>,
        totalBytes: Long,
        resumedTransferId: String? = null,
    ) {
        dao.upsert(
            TransferRecordEntity(
                id = rowId(jobId), jobId = jobId, transferId = resumedTransferId, direction = Direction.OUTGOING,
                peerDeviceId = peerDeviceId, peerName = peerName, status = TransferStatus.IN_PROGRESS,
                message = null, fileNames = joinNames(names), fileCount = names.size, totalBytes = totalBytes,
                transferredBytes = 0, startedAtMs = clock(), finishedAtMs = null, savedUris = null,
            ),
        )
        // A resumed transfer replaces its earlier paused/failed entry in the list.
        resumedTransferId?.let { dao.deleteSuperseded(it, rowId(jobId)) }
    }

    suspend fun recordIncomingAccepted(offer: IncomingOffer) =
        dao.upsert(
            TransferRecordEntity(
                id = rowId(offer.jobId), jobId = offer.jobId, transferId = offer.transferId,
                direction = Direction.INCOMING, peerDeviceId = offer.peerDeviceId, peerName = offer.peerName,
                status = TransferStatus.IN_PROGRESS, message = null,
                fileNames = joinNames(offer.files.map { it.name }), fileCount = offer.files.size,
                totalBytes = offer.totalBytes.toLong(), transferredBytes = 0, startedAtMs = clock(),
                finishedAtMs = null, savedUris = null,
            ),
        )

    suspend fun updateProgress(jobId: String, bytes: Long) = dao.updateProgress(rowId(jobId), bytes)

    /** Writes the final state; creates the row if the start was never recorded. */
    suspend fun recordFinished(result: TransferResult, savedUris: List<String> = emptyList()) {
        val existing = dao.get(rowId(result.jobId))
        val now = clock()
        dao.upsert(
            TransferRecordEntity(
                id = rowId(result.jobId),
                jobId = result.jobId,
                transferId = result.transferId ?: existing?.transferId,
                direction = if (result.direction == TransferDirection.INCOMING) Direction.INCOMING else Direction.OUTGOING,
                peerDeviceId = result.peerDeviceId,
                peerName = result.peerName ?: existing?.peerName,
                status = statusOf(result.outcome),
                message = result.message,
                fileNames = if (result.files.isNotEmpty()) joinNames(result.files.map { it.name }) else existing?.fileNames.orEmpty(),
                fileCount = if (result.files.isNotEmpty()) result.files.size else existing?.fileCount ?: 0,
                totalBytes = result.totalBytes.toLong().takeIf { it > 0 } ?: existing?.totalBytes ?: 0,
                transferredBytes = if (result.outcome == TransferOutcome.COMPLETED) result.totalBytes.toLong() else existing?.transferredBytes ?: 0,
                startedAtMs = existing?.startedAtMs ?: (now - result.durationMs.toLong()),
                finishedAtMs = now,
                savedUris = savedUris.takeIf { it.isNotEmpty() }?.joinToString("\n"),
            ),
        )
    }

    /** Records an offer that was declined without the user (e.g. low storage). */
    suspend fun recordDeclined(offer: IncomingOffer, reason: String) {
        recordIncomingAccepted(offer)
        dao.get(rowId(offer.jobId))?.let {
            dao.upsert(it.copy(status = TransferStatus.REJECTED, message = reason, finishedAtMs = clock()))
        }
    }

    suspend fun delete(id: String) = dao.delete(id)

    suspend fun clearFinished() = dao.clearFinished()

    companion object {
        const val RETENTION_MS = 180L * 24 * 60 * 60 * 1000

        fun statusOf(outcome: TransferOutcome): TransferStatus = when (outcome) {
            TransferOutcome.COMPLETED -> TransferStatus.COMPLETED
            TransferOutcome.REJECTED -> TransferStatus.REJECTED
            TransferOutcome.PAUSED -> TransferStatus.PAUSED
            TransferOutcome.CANCELLED -> TransferStatus.CANCELLED
            TransferOutcome.FAILED -> TransferStatus.FAILED
        }

        internal fun joinNames(names: List<String>) = names.joinToString("\n") { it.replace('\n', ' ') }
    }
}
