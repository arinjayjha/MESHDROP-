package dev.meshdrop.features

import android.net.Uri
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.meshdrop.data.AppGraph
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext

val LocalAppGraph = staticCompositionLocalOf<AppGraph> { error("AppGraph not provided") }

/** ViewModel created from the process-wide [AppGraph]. */
@Composable
inline fun <reified VM : ViewModel> graphViewModel(key: String? = null, crossinline create: (AppGraph) -> VM): VM {
    val graph = LocalAppGraph.current
    return viewModel(key = key) { create(graph) }
}

/** Keeps LAN browsing (mDNS) active while the calling screen is composed. */
@Composable
fun BrowseNearbyWhileVisible() {
    val discovery = LocalAppGraph.current.discovery
    LaunchedEffect(discovery) {
        discovery.acquireBrowse()
        try {
            awaitCancellation()
        } finally {
            withContext(NonCancellable) { discovery.releaseBrowse() }
        }
    }
}

/** Files shared into the app (ACTION_SEND) waiting for the Send screen to pick them up. */
object ShareInbox {
    val pending = MutableStateFlow<List<Uri>>(emptyList())
    fun take(): List<Uri> = pending.value.also { pending.value = emptyList() }
}
