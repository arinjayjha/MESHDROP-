package dev.meshdrop.data

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Upsert
import android.content.Context
import kotlinx.coroutines.flow.Flow

/** Lifecycle of a history row. `IN_PROGRESS` rows left by a crash become `INTERRUPTED`. */
enum class TransferStatus { IN_PROGRESS, COMPLETED, REJECTED, PAUSED, CANCELLED, FAILED, INTERRUPTED }

enum class Direction { INCOMING, OUTGOING }

/** One transfer job as shown in History. File lists are newline-joined (names cannot contain `\n`). */
@Entity(
    tableName = "transfers",
    indices = [Index("started_at_ms"), Index("peer_device_id"), Index("transfer_id")],
)
data class TransferRecordEntity(
    /** `<app session>-<engine job id>`: engine job ids restart with each process. */
    @PrimaryKey val id: String,
    @androidx.room.ColumnInfo(name = "job_id") val jobId: String,
    @androidx.room.ColumnInfo(name = "transfer_id") val transferId: String?,
    val direction: Direction,
    @androidx.room.ColumnInfo(name = "peer_device_id") val peerDeviceId: String,
    @androidx.room.ColumnInfo(name = "peer_name") val peerName: String?,
    val status: TransferStatus,
    val message: String?,
    @androidx.room.ColumnInfo(name = "file_names") val fileNames: String,
    @androidx.room.ColumnInfo(name = "file_count") val fileCount: Int,
    @androidx.room.ColumnInfo(name = "total_bytes") val totalBytes: Long,
    @androidx.room.ColumnInfo(name = "transferred_bytes") val transferredBytes: Long,
    @androidx.room.ColumnInfo(name = "started_at_ms") val startedAtMs: Long,
    @androidx.room.ColumnInfo(name = "finished_at_ms") val finishedAtMs: Long?,
    /** content:// URIs (or paths) of saved incoming files, newline-joined. */
    @androidx.room.ColumnInfo(name = "saved_uris") val savedUris: String?,
) {
    val files: List<String> get() = fileNames.split('\n').filter { it.isNotEmpty() }
    val savedLocations: List<String> get() = savedUris?.split('\n')?.filter { it.isNotEmpty() }.orEmpty()
}

@Dao
interface TransferDao {
    @Query("SELECT * FROM transfers ORDER BY started_at_ms DESC LIMIT :limit")
    fun observeRecent(limit: Int = 500): Flow<List<TransferRecordEntity>>

    @Query("SELECT * FROM transfers WHERE id = :id")
    suspend fun get(id: String): TransferRecordEntity?

    @Upsert
    suspend fun upsert(record: TransferRecordEntity)

    @Query("UPDATE transfers SET transferred_bytes = :bytes WHERE id = :id AND status = 'IN_PROGRESS'")
    suspend fun updateProgress(id: String, bytes: Long)

    /** Crash/restart recovery: anything still running belonged to a previous process. */
    @Query(
        "UPDATE transfers SET status = 'INTERRUPTED', finished_at_ms = :now, " +
            "message = COALESCE(message, 'App stopped before the transfer finished') " +
            "WHERE status = 'IN_PROGRESS' AND id NOT LIKE :currentSessionPrefix",
    )
    suspend fun markInterrupted(now: Long, currentSessionPrefix: String): Int

    @Query("DELETE FROM transfers WHERE id = :id")
    suspend fun delete(id: String)

    /** Removes earlier PAUSED/FAILED/INTERRUPTED rows of a transfer that has been resumed as [keepId]. */
    @Query(
        "DELETE FROM transfers WHERE transfer_id = :transferId AND id != :keepId " +
            "AND status IN ('PAUSED', 'FAILED', 'INTERRUPTED')",
    )
    suspend fun deleteSuperseded(transferId: String, keepId: String): Int

    @Query("DELETE FROM transfers WHERE status != 'IN_PROGRESS'")
    suspend fun clearFinished()

    @Query("DELETE FROM transfers WHERE started_at_ms < :cutoffMs AND status != 'IN_PROGRESS'")
    suspend fun pruneOlderThan(cutoffMs: Long): Int
}

@Database(entities = [TransferRecordEntity::class], version = 1, exportSchema = true)
abstract class HistoryDatabase : RoomDatabase() {
    abstract fun transfers(): TransferDao

    companion object {
        const val NAME = "meshdrop-history.db"

        fun create(context: Context): HistoryDatabase =
            Room.databaseBuilder(context, HistoryDatabase::class.java, NAME).build()
    }
}
