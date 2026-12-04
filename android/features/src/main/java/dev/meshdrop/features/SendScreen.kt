package dev.meshdrop.features

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import dev.meshdrop.core.Format
import dev.meshdrop.core.userMessage
import dev.meshdrop.data.AppGraph
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class PickedFile(val uri: Uri, val name: String, val size: Long)

data class SendUiState(
    val files: List<PickedFile> = emptyList(),
    val peer: String? = null,
    val note: String = "",
    val sending: Boolean = false,
    val error: String? = null,
)

class SendViewModel(private val graph: AppGraph, initialPeer: String?) : ViewModel() {
    private val _state = MutableStateFlow(SendUiState(peer = initialPeer))
    val state = _state.asStateFlow()

    fun add(uris: List<Uri>) = viewModelScope.launch {
        val picked = withContext(Dispatchers.IO) { uris.map(::describe) }
        _state.update { s -> s.copy(files = (s.files + picked).distinctBy { it.uri }, error = null) }
    }

    fun remove(file: PickedFile) = _state.update { it.copy(files = it.files - file) }
    fun selectPeer(id: String) = _state.update { it.copy(peer = id) }
    fun setNote(note: String) = _state.update { it.copy(note = note.take(280)) }

    fun send(onSent: () -> Unit) {
        val s = _state.value
        val peer = s.peer ?: return
        if (s.files.isEmpty() || s.sending) return
        _state.update { it.copy(sending = true, error = null) }
        viewModelScope.launch {
            try {
                graph.coordinator.send(peer, s.files.map { it.uri }, s.note)
                _state.value = SendUiState(peer = peer)
                onSent()
            } catch (e: Exception) {
                _state.update { it.copy(sending = false, error = e.userMessage()) }
            }
        }
    }

    private fun describe(uri: Uri): PickedFile {
        graph.appContext.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) return PickedFile(uri, c.getString(0) ?: "file", if (c.isNull(1)) -1 else c.getLong(1))
        }
        return PickedFile(uri, uri.lastPathSegment ?: "file", -1)
    }
}

@Composable
fun SendScreen(initialPeer: String?, onBack: () -> Unit, onSent: () -> Unit) {
    val graph = LocalAppGraph.current
    val vm = graphViewModel(key = "send-$initialPeer") { SendViewModel(it, initialPeer) }
    val state by vm.state.collectAsStateWithLifecycle()
    val peers by graph.engine.peers.collectAsStateWithLifecycle()
    val nearby by graph.engine.nearby.collectAsStateWithLifecycle()
    val shared by ShareInbox.pending.collectAsStateWithLifecycle()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { if (it.isNotEmpty()) vm.add(it) }
    BrowseNearbyWhileVisible()
    LaunchedEffect(shared) { if (shared.isNotEmpty()) vm.add(ShareInbox.take()) }

    val trusted = peers.filter { it.trusted }
    Column(Modifier.fillMaxSize()) {
        BackTopBar("Send files", onBack)
        LazyColumn(Modifier.weight(1f).padding(horizontal = 16.dp)) {
            item {
                Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    SectionTitle("Files (${state.files.size})", Modifier.weight(1f))
                    OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }) { Text("Add files") }
                }
            }
            items(state.files, key = { it.uri.toString() }) { f ->
                ListItem(
                    headlineContent = { Text(f.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    supportingContent = { Text(if (f.size >= 0) Format.bytes(f.size) else "Unknown size") },
                    trailingContent = { IconButton(onClick = { vm.remove(f) }) { Icon(Icons.Filled.Close, "Remove") } },
                )
            }
            item { SectionTitle("To") }
            if (trusted.isEmpty()) item { Text("No paired devices. Pair a device first from the Devices tab.") }
            items(trusted, key = { it.deviceId }) { p ->
                ListItem(
                    headlineContent = { Text(p.label) },
                    supportingContent = { Text(if (nearby.containsKey(p.deviceId)) "Nearby" else "Last known address") },
                    leadingContent = { RadioButton(selected = state.peer == p.deviceId, onClick = null) },
                    modifier = Modifier.selectable(selected = state.peer == p.deviceId, onClick = { vm.selectPeer(p.deviceId) }),
                )
            }
            item {
                OutlinedTextField(
                    value = state.note, onValueChange = vm::setNote, label = { Text("Note (optional)") },
                    modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
                )
            }
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            val total = state.files.sumOf { it.size.coerceAtLeast(0) }
            Button(
                onClick = { vm.send(onSent) },
                enabled = !state.sending && state.files.isNotEmpty() && trusted.any { it.deviceId == state.peer },
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (state.sending) CircularProgressIndicator(Modifier.padding(end = 8.dp), strokeWidth = 2.dp)
                Text(if (state.sending) "Preparing…" else "Send ${state.files.size} file(s) · ${Format.bytes(total)}")
            }
        }
    }
}
