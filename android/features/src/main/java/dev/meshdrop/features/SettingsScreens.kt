package dev.meshdrop.features

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import dev.meshdrop.core.Format
import dev.meshdrop.core.userMessage
import dev.meshdrop.data.SettingsRepository
import dev.meshdrop.data.StorageGuard
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(onBack: () -> Unit) {
    val graph = LocalAppGraph.current
    val settings by graph.settings.settings.collectAsStateWithLifecycle(initialValue = null)
    val scope = rememberCoroutineScope()
    val s = settings ?: return
    var name by rememberSaveable(s.deviceName) { mutableStateOf(s.deviceName) }
    var error by remember { mutableStateOf<String?>(null) }
    val free = remember { StorageGuard.availableBytes(graph.coordinator.receiveDir) }

    Column(Modifier.fillMaxSize()) {
        BackTopBar("Settings", onBack)
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = name, onValueChange = { name = it.take(64) }, label = { Text("Device name") }, singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                trailingIcon = {
                    if (name.isNotBlank() && name != s.deviceName) {
                        TextButton(onClick = {
                            scope.launch {
                                runCatching {
                                    graph.engine.setDeviceName(name)
                                    graph.settings.setDeviceName(name)
                                }.onFailure { error = it.userMessage() }
                            }
                        }) { Text("Save") }
                    }
                },
            )
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            ToggleRow("Auto-accept from paired devices", "Still declined automatically when storage is low", s.autoAcceptPaired) {
                scope.launch { graph.settings.setAutoAcceptPaired(it) }
            }
            ToggleRow("Visible on the network", "Announce this device over mDNS while receiving", s.discoverable) {
                scope.launch { graph.settings.setDiscoverable(it); graph.discovery.setAdvertising(it && graph.engine.receiver.value.running) }
            }
            ToggleRow("Save to Downloads/MeshDrop", "Otherwise files stay in the app's private storage", s.saveToDownloads) {
                scope.launch { graph.settings.setSaveToDownloads(it) }
            }
            SectionTitle("This device")
            Text("Device ID (share to verify):", style = MaterialTheme.typography.labelLarge)
            Text(graph.engine.deviceId.chunked(4).joinToString(" "), style = MaterialTheme.typography.bodySmall)
            Text("Free storage: ${Format.bytes(free)} (keeps ${Format.bytes(StorageGuard.RESERVE_BYTES)} in reserve)", style = MaterialTheme.typography.bodySmall)
            SectionTitle("Security")
            Text(
                "Transfers use QUIC with mutually authenticated TLS 1.3. Devices are identified by a key generated on " +
                    "this phone that never leaves it; only paired, non-revoked devices can connect or send.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun ToggleRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
fun OnboardingScreen(onDone: () -> Unit) {
    val graph = LocalAppGraph.current
    val scope = rememberCoroutineScope()
    var name by rememberSaveable { mutableStateOf(graph.engine.deviceName.value.ifBlank { SettingsRepository.defaultDeviceName() }) }
    var error by remember { mutableStateOf<String?>(null) }
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(32.dp))
        Text("Welcome to MeshDrop", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Send files directly between your devices on the same Wi-Fi: no cloud, no account. " +
                "Pair each device once with a QR code; after that they recognise each other by cryptographic keys.",
            style = MaterialTheme.typography.bodyLarge,
        )
        OutlinedTextField(
            value = name, onValueChange = { name = it.take(64) }, label = { Text("Name others will see") },
            singleLine = true, modifier = Modifier.fillMaxWidth(),
        )
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        Text(
            "MeshDrop shows a notification while receiving and when files arrive.",
            style = MaterialTheme.typography.bodySmall,
        )
        Button(
            onClick = {
                scope.launch {
                    runCatching {
                        graph.engine.setDeviceName(name)
                        graph.settings.setDeviceName(name)
                        graph.settings.setOnboarded(true)
                    }.onSuccess {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                        onDone()
                    }.onFailure { error = it.userMessage() }
                }
            },
            enabled = name.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Get started") }
    }
}
