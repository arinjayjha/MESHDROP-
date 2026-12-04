package dev.meshdrop.data

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import android.provider.OpenableColumns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.util.UUID

/** Free-space policy shared by sending (staging copies) and receiving (offer checks). */
object StorageGuard {
    /** Always leave this much free so the OS and other apps keep working. */
    const val RESERVE_BYTES: Long = 256L * 1024 * 1024

    fun hasRoomFor(availableBytes: Long, requiredBytes: Long, reserveBytes: Long = RESERVE_BYTES): Boolean =
        requiredBytes >= 0 && availableBytes - reserveBytes >= requiredBytes

    /** Peak bytes needed to receive [sizes]: all files, plus the largest again while publishing. */
    fun requiredForIncoming(sizes: List<Long>, publishing: Boolean): Long =
        sizes.sum() + if (publishing) (sizes.maxOrNull() ?: 0) else 0

    fun availableBytes(dir: File): Long = runCatching { StatFs(dir.apply { mkdirs() }.path).availableBytes }.getOrDefault(0)
}

/** Thrown when a staging copy or incoming transfer would exhaust device storage. */
class InsufficientStorageException(val requiredBytes: Long, val availableBytes: Long) :
    IOException("Not enough free storage: need ${dev.meshdrop.core.Format.bytes(requiredBytes)}, have ${dev.meshdrop.core.Format.bytes(availableBytes)}")

/** A batch of user-picked files copied into private storage so the engine can read (and resume) them by path. */
data class StagedBatch(val dir: File, val paths: List<String>, val names: List<String>, val totalBytes: Long)

/**
 * Copies SAF `content://` documents into `filesDir/outgoing-staging/<uuid>/`. The Rust engine needs
 * stable file paths, and resumable transfers need the bytes to outlive the picker's URI grant.
 */
class FileStager(private val context: Context) {
    val root: File = File(context.filesDir, "outgoing-staging")

    suspend fun stage(uris: List<Uri>): StagedBatch = withContext(Dispatchers.IO) {
        require(uris.isNotEmpty()) { "No files selected" }
        val resolver = context.contentResolver
        val metas = uris.map { uri -> uri to query(uri) }
        val required = metas.sumOf { it.second.second.coerceAtLeast(0) }
        val available = StorageGuard.availableBytes(root)
        if (!StorageGuard.hasRoomFor(available, required)) throw InsufficientStorageException(required, available)

        val dir = File(root, UUID.randomUUID().toString()).apply { mkdirs() }
        try {
            val used = mutableSetOf<String>()
            val files = metas.map { (uri, meta) ->
                val name = uniqueName(sanitizeFileName(meta.first), used)
                val target = File(dir, name)
                resolver.openInputStream(uri)?.use { input -> target.outputStream().use { input.copyTo(it, 256 * 1024) } }
                    ?: throw IOException("Cannot open $name")
                target
            }
            StagedBatch(dir, files.map { it.absolutePath }, files.map { it.name }, files.sumOf { it.length() })
        } catch (e: Throwable) {
            dir.deleteRecursively()
            throw e
        }
    }

    /** Deletes the batch that contains [path]. */
    fun releaseContaining(path: String) {
        val file = File(path)
        val batch = file.parentFile ?: return
        if (batch.parentFile?.canonicalPath == root.canonicalPath) batch.deleteRecursively()
    }

    /** Removes batches not referenced by [keepPaths] (resumable transfers) after a restart. */
    fun sweep(keepPaths: Set<String>): Int {
        val keepDirs = keepPaths.mapNotNull { File(it).parentFile?.canonicalPath }.toSet()
        return root.listFiles().orEmpty().count { dir ->
            dir.isDirectory && dir.canonicalPath !in keepDirs && dir.deleteRecursively()
        }
    }

    private fun query(uri: Uri): Pair<String, Long> {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val name = c.getString(0) ?: uri.lastPathSegment ?: "file"
                val size = if (c.isNull(1)) -1L else c.getLong(1)
                return name to size
            }
        }
        return (uri.lastPathSegment ?: "file") to -1L
    }

    companion object {
        private val illegal = Regex("[\\\\/:*?\"<>|\\p{Cntrl}]")

        /** Safe single path component: no separators/control chars, no dot-only names, ≤ 200 chars. */
        fun sanitizeFileName(raw: String): String {
            val cleaned = raw.substringAfterLast('/').substringAfterLast('\\').replace(illegal, "_").trim().trim('.')
            val name = cleaned.ifBlank { "file" }
            if (name.length <= 200) return name
            val ext = name.substringAfterLast('.', "").take(16)
            return if (ext.isEmpty()) name.take(200) else name.take(199 - ext.length) + "." + ext
        }

        fun uniqueName(name: String, used: MutableSet<String>): String {
            var candidate = name
            var i = 1
            val base = name.substringBeforeLast('.', name)
            val ext = name.substringAfterLast('.', "").let { if (it.isEmpty() || it == name) "" else ".$it" }
            while (!used.add(candidate.lowercase())) candidate = "$base (${i++})$ext"
            return candidate
        }
    }
}

/** Moves finished incoming files into the shared Downloads/MeshDrop collection via MediaStore. */
class FilePublisher(private val context: Context) {
    /** Returns the content URI string for each published file; the private copy is deleted. */
    suspend fun publish(paths: List<String>): List<String> = withContext(Dispatchers.IO) {
        paths.map { path -> publishOne(File(path)) }
    }

    private fun publishOne(file: File): String {
        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, file.name)
            put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/MeshDrop")
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("MediaStore refused ${file.name}")
        try {
            resolver.openOutputStream(uri)?.use { out -> file.inputStream().use { it.copyTo(out, 256 * 1024) } }
                ?: throw IOException("Cannot write ${file.name}")
            resolver.update(uri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
        } catch (e: Throwable) {
            resolver.delete(uri, null, null)
            throw e
        }
        file.delete()
        return uri.toString()
    }
}
