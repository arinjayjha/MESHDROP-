package dev.meshdrop.features

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.meshdrop.core.Format
import dev.meshdrop.engine.IncomingOffer
import dev.meshdrop.engine.TransferDirection
import dev.meshdrop.engine.TransferProgress
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BackTopBar(title: String, onBack: () -> Unit, actions: @Composable () -> Unit = {}) {
    TopAppBar(
        title = { Text(title) },
        navigationIcon = {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
        },
        actions = { actions() },
    )
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = modifier.padding(top = 16.dp, bottom = 8.dp),
    )
}

/** Incoming offer with file list and Accept/Decline; used on Home, Transfers and the offer screen. */
@Composable
fun IncomingOfferCard(offer: IncomingOffer, onDone: () -> Unit = {}) {
    val coordinator = LocalAppGraph.current.coordinator
    val scope = rememberCoroutineScope()
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("${offer.peerName} wants to send", style = MaterialTheme.typography.titleMedium)
            if (!offer.peerPaired) Text("Device is not paired", color = MaterialTheme.colorScheme.error)
            Text("${offer.files.size} file(s) · ${Format.bytes(offer.totalBytes)}", style = MaterialTheme.typography.bodyMedium)
            offer.files.take(5).forEach {
                Text("• ${it.name} (${Format.bytes(it.sizeBytes)})", maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall)
            }
            if (offer.files.size > 5) Text("…and ${offer.files.size - 5} more", style = MaterialTheme.typography.bodySmall)
            offer.note?.let { Text("“$it”", style = MaterialTheme.typography.bodyMedium) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                OutlinedButton(onClick = { scope.launch { coordinator.decline(offer, "Declined"); onDone() } }) { Text("Decline") }
                Spacer(Modifier.width(8.dp))
                Button(onClick = { scope.launch { coordinator.accept(offer); onDone() } }) { Text("Accept") }
            }
        }
    }
}

@Composable
fun ProgressRow(p: TransferProgress, peerName: String?, onPause: (() -> Unit)?, onCancel: () -> Unit) {
    val arrow = if (p.direction == TransferDirection.INCOMING) "↓" else "↑"
    val total = p.totalBytes.toLong()
    val done = p.transferredBytes.toLong()
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("$arrow ${peerName ?: p.peerDeviceId.take(8)}", style = MaterialTheme.typography.titleSmall)
            Text(
                "${p.currentFile} · file ${minOf(p.completedFiles + 1u, p.totalFiles)} of ${p.totalFiles}",
                maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall,
            )
            LinearProgressIndicator(
                progress = { if (total > 0) done.toFloat() / total else 0f },
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "${Format.bytes(done)} / ${Format.bytes(total)} · ${Format.rate(p.bytesPerSec)} · ${Format.eta(p.etaSecs)} left",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f),
                )
                if (onPause != null) TextButton(onClick = onPause) { Text("Pause") }
                TextButton(onClick = onCancel) { Text("Cancel") }
            }
        }
    }
}
