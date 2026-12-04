package dev.meshdrop.data

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** Instrumented (device/emulator) test of crash recovery semantics in the history DAO. */
@RunWith(AndroidJUnit4::class)
class HistoryDaoTest {
    private lateinit var db: HistoryDatabase

    @Before fun setUp() {
        db = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), HistoryDatabase::class.java).build()
    }

    @After fun tearDown() = db.close()

    @Test fun inProgressRowsFromEarlierSessionsBecomeInterrupted() = runTest {
        val old = HistoryRepository(db.transfers(), session = "100", clock = { 1_000 })
        old.recordOutgoingStarted("out-1", "ab".repeat(32), "Laptop", listOf("a.txt"), 10)
        val current = HistoryRepository(db.transfers(), session = "200", clock = { 2_000 })
        current.recordOutgoingStarted("out-1", "ab".repeat(32), "Laptop", listOf("b.txt"), 20)

        assertEquals(1, current.recoverAfterRestart())
        val rows = current.observe().first().associateBy { it.id }
        assertEquals(TransferStatus.INTERRUPTED, rows.getValue("100-out-1").status)
        assertEquals(TransferStatus.IN_PROGRESS, rows.getValue("200-out-1").status)
    }

    @Test fun resumingReplacesThePausedEntry() = runTest {
        val repo = HistoryRepository(db.transfers(), session = "300", clock = { 3_000 })
        val tid = "cd".repeat(16)
        repo.recordOutgoingStarted("out-1", "ab".repeat(32), "Laptop", listOf("a.bin"), 10)
        db.transfers().get(repo.rowId("out-1"))!!.let {
            db.transfers().upsert(it.copy(transferId = tid, status = TransferStatus.PAUSED))
        }
        repo.recordOutgoingStarted("out-2", "ab".repeat(32), "Laptop", listOf("a.bin"), 10, resumedTransferId = tid)
        val rows = repo.observe().first()
        assertEquals(listOf(repo.rowId("out-2")), rows.map { it.id })
    }
}
