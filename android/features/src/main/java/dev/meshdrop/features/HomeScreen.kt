package dev.meshdrop.features

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import dev.meshdrop.core.Format
import dev.meshdrop.engine.TransferDirection
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(nav: NavHostController) {
    val graph = LocalAppGraph.current
    val engine = graph.engine
    val name by engine.deviceName.collectAsStateWithLifecycle()
    val receiver by engine.receiver.collectAsStateWithLifecycle()
    val offers by engine.offers.collectAsStateWithLifecycle()
    val progress by engine.progress.collectAsStateWithLifecycle()
    val peers by engine.peers.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()

    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("MeshDrop") },
            actions = { IconButton(onClick = { nav.navigate(Routes.SETTINGS) }) { Icon(Icons.Filled.Settings, "Settings") } },
        )
        LazyColumn(
            Modifier.fillMaxSize().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
                    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(name, style = MaterialTheme.typography.titleLarge)
                        Text("ID ${Format.fingerprint(engine.deviceId)}", style = MaterialTheme.typography.bodySmall)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text("Receive files", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    when {
                                        receiver.running -> "Ready · paired devices can send to you"
                                        receiver.error != null -> "Stopped: ${receiver.error}"
                                        else -> "Off"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            Switch(
                                checked = receiver.running,
                                onCheckedChange = { on ->
                                    if (on) graph.receiveController.startReceiving() else graph.receiveController.stopReceiving()
                                },
                            )
                        }
                    }
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(onClick = { nav.navigate(Routes.send()) }, modifier = Modifier.weight(1f)) {
                        Icon(Icons.AutoMirrored.Filled.Send, null); Text("  Send")
                    }
                    FilledTonalButton(onClick = { nav.navigate(Routes.PAIR_SHOW) }, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Filled.QrCode, null); Text("  Show QR")
                    }
                    FilledTonalButton(onClick = { nav.navigate(Routes.PAIR_SCAN) }, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Filled.QrCodeScanner, null); Text("  Scan")
                    }
                }
            }
            if (offers.isNotEmpty()) {
                item { SectionTitle("Incoming") }
                items(offers, key = { "offer-${it.requestId}" }) { IncomingOfferCard(it) }
            }
            if (progress.isNotEmpty()) {
                item { SectionTitle("Active transfers") }
                items(progress.values.toList(), key = { it.jobId }) { p ->
                    ProgressRow(
                        p,
                        peers.firstOrNull { it.deviceId == p.peerDeviceId }?.label,
                        onPause = if (p.direction == TransferDirection.OUTGOING) ({ scope.launch { runCatching { engine.pauseTransfer(p.jobId) } } }) else null,
                        onCancel = { scope.launch { runCatching { engine.cancelTransfer(p.jobId) } } },
                    )
                }
            }
            if (peers.isEmpty()) {
                item {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("No paired devices yet", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Pair once by scanning a QR code. After that, devices recognise each other " +
                                    "by their keys and transfers are end-to-end encrypted.",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                }
            }
        }
    }
}
