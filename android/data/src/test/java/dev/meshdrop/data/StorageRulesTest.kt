package dev.meshdrop.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StorageRulesTest {
    @Test fun reserveIsKeptFree() {
        val reserve = StorageGuard.RESERVE_BYTES
        assertTrue(StorageGuard.hasRoomFor(availableBytes = reserve + 100, requiredBytes = 100))
        assertFalse(StorageGuard.hasRoomFor(availableBytes = reserve + 99, requiredBytes = 100))
        assertFalse(StorageGuard.hasRoomFor(availableBytes = 0, requiredBytes = 0))
        assertFalse(StorageGuard.hasRoomFor(availableBytes = Long.MAX_VALUE, requiredBytes = -1))
    }

    @Test fun publishingNeedsRoomForLargestFileTwice() {
        assertEquals(60L, StorageGuard.requiredForIncoming(listOf(10, 20, 30), publishing = false))
        assertEquals(90L, StorageGuard.requiredForIncoming(listOf(10, 20, 30), publishing = true))
        assertEquals(0L, StorageGuard.requiredForIncoming(emptyList(), publishing = true))
    }

    @Test fun fileNamesAreSanitized() {
        assertEquals("passwd", FileStager.sanitizeFileName("../../etc/passwd"))
        assertEquals("a_b_c.txt", FileStager.sanitizeFileName("a:b*c.txt"))
        assertEquals("file", FileStager.sanitizeFileName(".."))
        assertEquals("file", FileStager.sanitizeFileName("   "))
        assertEquals("evil.txt", FileStager.sanitizeFileName("C:\\Users\\x\\evil.txt"))
        val long = FileStager.sanitizeFileName("x".repeat(300) + ".jpeg")
        assertEquals(200, long.length)
        assertTrue(long.endsWith(".jpeg"))
    }

    @Test fun duplicateNamesGetSuffixes() {
        val used = mutableSetOf<String>()
        assertEquals("a.txt", FileStager.uniqueName("a.txt", used))
        assertEquals("A (1).txt", FileStager.uniqueName("A.txt", used))
        assertEquals("a (2).txt", FileStager.uniqueName("a.txt", used))
        assertEquals("README", FileStager.uniqueName("README", used))
        assertEquals("README (1)", FileStager.uniqueName("README", used))
    }
}
