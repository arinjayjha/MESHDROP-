package dev.meshdrop.core

import java.util.Locale
import kotlin.math.abs

/** Formatting helpers shared by the UI and notifications (pure, unit-tested). */
object Format {
    private val units = arrayOf("B", "KB", "MB", "GB", "TB")

    fun bytes(value: Long): String {
        if (abs(value) < 1024) return "$value B"
        var v = value.toDouble()
        var i = 0
        while (abs(v) >= 1024 && i < units.lastIndex) {
            v /= 1024
            i++
        }
        return String.format(Locale.US, if (v >= 100) "%.0f %s" else "%.1f %s", v, units[i])
    }

    fun bytes(value: ULong): String = bytes(value.toLong())

    fun rate(bytesPerSec: Double?): String = bytesPerSec?.takeIf { it > 0 }?.let { "${bytes(it.toLong())}/s" } ?: "—"

    fun eta(seconds: Double?): String {
        val s = seconds?.takeIf { it.isFinite() && it >= 0 }?.toLong() ?: return "—"
        return when {
            s < 60 -> "${s}s"
            s < 3600 -> "${s / 60}m ${s % 60}s"
            else -> "${s / 3600}h ${(s % 3600) / 60}m"
        }
    }

    /** 0..100 progress, safe for zero totals. */
    fun percent(done: Long, total: Long): Int =
        if (total <= 0) 0 else ((done.coerceIn(0, total) * 100) / total).toInt()

    /** Groups a 64-hex device id into a readable fingerprint: `ab12 cd34 …` (first 16 chars). */
    fun fingerprint(deviceId: String): String = deviceId.take(16).chunked(4).joinToString(" ")
}
