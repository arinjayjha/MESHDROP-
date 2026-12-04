package dev.meshdrop.core

import dev.meshdrop.engine.MeshDropException

/** Human-readable message for engine and platform errors. */
fun Throwable.userMessage(): String = when (this) {
    is MeshDropException.InvalidInput -> detail
    is MeshDropException.Storage -> "Storage problem: $detail"
    is MeshDropException.Network -> "Network problem: $detail"
    is MeshDropException.NotTrusted -> "Device is not trusted: $detail"
    is MeshDropException.Pairing -> "Pairing failed: $detail"
    is MeshDropException.AlreadyRunning -> "Already running"
    is MeshDropException.NotRunning -> "Not running"
    is MeshDropException.NotFound -> "Not found: $detail"
    else -> message ?: javaClass.simpleName
}
