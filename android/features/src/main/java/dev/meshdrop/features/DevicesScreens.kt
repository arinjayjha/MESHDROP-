package dev.meshdrop.features

import android.text.format.DateUtils
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import dev.meshdrop.core.Format
import dev.meshdrop.core.userMessage
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DevicesScreen(nav: NavHostController) {
    val engine = LocalAppGraph.current.engine
    val peers by engine.peers.collectAsStateWithLifecycle()
    val nearby by engine.nearby.collectAsStateWithLifecycle()
    BrowseNearbyWhileVisible()

    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("Devices") },
            actions = {
                IconButton(onClick = { nav.navigate(Routes.PAIR_SHOW) }) { Icon(Icons.Filled.QrCode, "Show pairing QR") }
                IconButton(onClick = { nav.navigate(Routes.PAIR_SCAN) }) { Icon(Icons.Filled.QrCodeScanner, "Scan pairing QR") }
            },
        )
        val unpaired = nearby.values.filter { n -> peers.none { it.deviceId == n.deviceId } }
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
            item { SectionTitle("Paired") }
            if (peers.isEmpty()) item { Text("No paired devices. Use Show QR on one device and Scan on the other.") }
            items(peers, key = { it.deviceId }) { peer ->
                val here = nearby.containsKey(peer.deviceId)
                ListItem(
                    headlineContent = { Text(peer.label) },
                    supportingContent = {
                        Text(
                            buildString {
                                append(Format.fingerprint(peer.deviceId))
                                if (!peer.trusted) append(" · revoked")
                                if (here) append(" · nearby")
                            },
                        )
                    },
                    trailingContent = { if (here) Icon(Icons.Filled.Wifi, "Nearby") },
                    modifier = Modifier.clickable { nav.navigate(Routes.device(peer.deviceId)) },
                )
            }
            item { SectionTitle("Nearby, not paired") }
            if (unpaired.isEmpty()) item { Text("Looking for MeshDrop devices on this network…", style = MaterialTheme.typography.bodySmall) }
            items(unpaired, key = { "n-" + it.deviceId }) { n ->
                ListItem(
                    headlineContent = { Text(n.name) },
                    supportingContent = { Text("${Format.fingerprint(n.deviceId)} · scan its QR to pair") },
                )
            }
        }
    }
}

@Composable
fun DeviceDetailScreen(deviceId: String, nav: NavHostController) {
    val engine = LocalAppGraph.current.engine
    val peers by engine.peers.collectAsStateWithLifecycle()
    val nearby by engine.nearby.collectAsStateWithLifecycle()
    val peer = peers.firstOrNull { it.deviceId == deviceId }
    val scope = rememberCoroutineScope()
    var label by rememberSaveable(peer?.label) { mutableStateOf(peer?.label.orEmpty()) }
    var confirm by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    Column(Modifier.fillMaxSize()) {
        BackTopBar(peer?.label ?: "Device", onBack = { nav.popBackStack() })
        if (peer == null) {
            Text("This device is no longer paired.", Modifier.padding(16.dp))
            return@Column
        }
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(
                value = label, onValueChange = { label = it.take(64) }, label = { Text("Name on this device") },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
                trailingIcon = {
                    if (label.isNotBlank() && label != peer.label) {
                        TextButton(onClick = { scope.launch { runCatching { engine.renamePeer(deviceId, label) }.onFailure { error = it.userMessage() } } }) { Text("Save") }
                    }
                },
            )
            Text("Fingerprint", style = MaterialTheme.typography.labelLarge)
            Text(peer.deviceId.chunked(4).joinToString(" "), style = MaterialTheme.typography.bodySmall)
            Text(
                "Paired " + DateUtils.getRelativeTimeSpanString(peer.pairedAtMs.toLong()) +
                    (peer.revokedAtMs?.let { " · revoked " + DateUtils.getRelativeTimeSpanString(it.toLong()) } ?: ""),
                style = MaterialTheme.typography.bodyMedium,
            )
            val addresses = nearby[deviceId]?.addresses ?: peer.addressHints
            if (addresses.isNotEmpty()) Text("Last seen at ${addresses.joinToString()}", style = MaterialTheme.typography.bodySmall)
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Button(onClick = { nav.navigate(Routes.send(deviceId)) }, enabled = peer.trusted) { Text("Send files") }
                if (peer.trusted) OutlinedButton(onClick = { confirm = "revoke" }) { Text("Revoke") }
                OutlinedButton(onClick = { confirm = "remove" }) { Text("Forget") }
            }
            if (!peer.trusted) Text("Revoked devices cannot connect. Pair again to restore trust.", style = MaterialTheme.typography.bodySmall)
        }
    }

    confirm?.let { action ->
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text(if (action == "revoke") "Revoke ${peer?.label}?" else "Forget ${peer?.label}?") },
            text = {
                Text(
                    if (action == "revoke") "It will be refused immediately, including transfers in progress. The record is kept so you can see it was revoked."
                    else "The pairing record is deleted. The device will be treated as unknown and refused.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    scope.launch {
                        runCatching { if (action == "revoke") engine.revokePeer(deviceId) else engine.removePeer(deviceId) }
                            .onSuccess { if (action == "remove") nav.popBackStack() }
                            .onFailure { error = it.userMessage() }
                    }
                }) { Text(if (action == "revoke") "Revoke" else "Forget") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
    }
}
