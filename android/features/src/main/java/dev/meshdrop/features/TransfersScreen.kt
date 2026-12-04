package dev.meshdrop.features

import android.text.format.DateUtils
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.foundation.layout.Row
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.meshdrop.core.Format
import dev.meshdrop.core.userMessage
import dev.meshdrop.engine.ResumableTransfer
import dev.meshdrop.engine.TransferDirection
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TransfersScreen() {
    val graph = LocalAppGraph.current
    val engine = graph.engine
    val offers by engine.offers.collectAsStateWithLifecycle()
    val progress by engine.progress.collectAsStateWithLifecycle()
    val peers by engine.peers.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var resumable by remember { mutableStateOf<List<ResumableTransfer>>(emptyList()) }
    var error by remember { mutableStateOf<String?>(null) }
    val refresh: () -> Unit = { scope.launch { resumable = runCatching { engine.listResumableTransfers() }.getOrDefault(emptyList()) } }
    // Refresh saved transfers whenever the set of active jobs changes (pause/fail adds entries).
    LaunchedEffect(progress.keys) { refresh() }
    LaunchedEffect(Unit) { graph.coordinator.notices.collect { refresh() } }

    Column(Modifier.fillMaxSize()) {
        TopAppBar(title = { Text("Transfers") })
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            error?.let { item { Text(it, color = MaterialTheme.colorScheme.error) } }
            if (offers.isNotEmpty()) {
                item { SectionTitle("Waiting for you") }
                items(offers, key = { "o${it.requestId}" }) { IncomingOfferCard(it) }
            }
            item { SectionTitle("Active") }
            if (progress.isEmpty()) item { Text("Nothing in progress.", style = MaterialTheme.typography.bodyMedium) }
            items(progress.values.toList(), key = { it.jobId }) { p ->
                ProgressRow(
                    p, peers.firstOrNull { it.deviceId == p.peerDeviceId }?.label,
                    onPause = if (p.direction == TransferDirection.OUTGOING) ({ scope.launch { runCatching { engine.pauseTransfer(p.jobId) } } }) else null,
                    onCancel = { scope.launch { runCatching { engine.cancelTransfer(p.jobId) } } },
                )
            }
            item { SectionTitle("Paused or interrupted") }
            if (resumable.isEmpty()) item { Text("Unfinished sends appear here and survive app restarts.", style = MaterialTheme.typography.bodyMedium) }
            items(resumable, key = { it.transferId }) { t ->
                ListItem(
                    headlineContent = { Text("To ${t.peerLabel ?: t.peerDeviceId.take(8)} · ${t.files.size} file(s)") },
                    supportingContent = {
                        Text("${Format.bytes(t.totalBytes)} · saved " + DateUtils.getRelativeTimeSpanString(t.savedAtMs.toLong()))
                    },
                    trailingContent = {
                        Row {
                            TextButton(onClick = {
                                scope.launch {
                                    runCatching { graph.coordinator.resume(t.transferId) }.onFailure { error = it.userMessage() }
                                    refresh()
                                }
                            }) { Text("Resume") }
                            TextButton(onClick = {
                                scope.launch {
                                    runCatching { graph.coordinator.discard(t.transferId) }.onFailure { error = it.userMessage() }
                                    refresh()
                                }
                            }) { Text("Discard") }
                        }
                    },
                )
            }
        }
    }
}

@Composable
fun OfferScreen(requestId: ULong?, onBack: () -> Unit) {
    val offers by LocalAppGraph.current.engine.offers.collectAsStateWithLifecycle()
    val offer = offers.firstOrNull { it.requestId == requestId }
    Column(Modifier.fillMaxSize()) {
        BackTopBar("Incoming files", onBack)
        Column(Modifier.padding(16.dp)) {
            if (offer == null) Text("This offer was already answered or has expired.") else IncomingOfferCard(offer, onDone = onBack)
        }
    }
}
