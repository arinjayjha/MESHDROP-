package dev.meshdrop.core

import org.junit.Assert.assertEquals
import org.junit.Test

class FormatTest {
    @Test fun bytesUseBinaryUnits() {
        assertEquals("0 B", Format.bytes(0))
        assertEquals("1023 B", Format.bytes(1023))
        assertEquals("1.0 KB", Format.bytes(1024))
        assertEquals("1.5 MB", Format.bytes(1_572_864))
        assertEquals("100 GB", Format.bytes(100L * 1024 * 1024 * 1024))
    }

    @Test fun percentIsClampedAndSafe() {
        assertEquals(0, Format.percent(5, 0))
        assertEquals(50, Format.percent(50, 100))
        assertEquals(100, Format.percent(150, 100))
    }

    @Test fun etaAndRate() {
        assertEquals("—", Format.eta(null))
        assertEquals("—", Format.eta(Double.POSITIVE_INFINITY))
        assertEquals("45s", Format.eta(45.2))
        assertEquals("2m 5s", Format.eta(125.0))
        assertEquals("1h 1m", Format.eta(3660.0))
        assertEquals("—", Format.rate(0.0))
        assertEquals("2.0 MB/s", Format.rate(2.0 * 1024 * 1024))
    }

    @Test fun fingerprintGroupsHex() {
        assertEquals("abcd ef01 2345 6789", Format.fingerprint("abcdef0123456789" + "0".repeat(48)))
    }
}
