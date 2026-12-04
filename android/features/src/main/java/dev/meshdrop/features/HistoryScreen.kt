package dev.meshdrop.features

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.text.format.DateUtils
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material3.AssistChip
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.meshdrop.core.Format
import dev.meshdrop.data.Direction
import dev.meshdrop.data.TransferStatus
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryScreen() {
    val history = LocalAppGraph.current.history
    val rows by remember(history) { history.observe() }.collectAsStateWithLifecycle(initialValue = emptyList())
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    Column(Modifier.fillMaxSize()) {
        TopAppBar(
            title = { Text("History") },
            actions = {
                IconButton(onClick = { scope.launch { history.clearFinished() } }) { Icon(Icons.Filled.DeleteSweep, "Clear history") }
            },
        )
        if (rows.isEmpty()) Text("No transfers yet.", Modifier.padding(16.dp))
        LazyColumn(Modifier.fillMaxSize()) {
            items(rows, key = { it.id }) { r ->
                val arrow = if (r.direction == Direction.INCOMING) "↓ from" else "↑ to"
                val openable = r.direction == Direction.INCOMING && r.status == TransferStatus.COMPLETED && r.savedLocations.isNotEmpty()
                ListItem(
                    headlineContent = {
                        Text(
                            if (r.fileCount == 1) r.files.firstOrNull().orEmpty() else "${r.fileCount} files",
                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                    },
                    supportingContent = {
                        Text(
                            "$arrow ${r.peerName ?: r.peerDeviceId.take(8)} · ${Format.bytes(r.totalBytes)} · " +
                                DateUtils.getRelativeTimeSpanString(r.startedAtMs) +
                                (r.message?.let { "\n$it" } ?: ""),
                        )
                    },
                    trailingContent = { AssistChip(onClick = {}, label = { Text(label(r.status)) }) },
                    modifier = if (openable) Modifier.clickable { open(context, r.savedLocations.first()) } else Modifier,
                )
            }
        }
    }
}

private fun label(s: TransferStatus) = when (s) {
    TransferStatus.IN_PROGRESS -> "Running"
    TransferStatus.COMPLETED -> "Done"
    TransferStatus.REJECTED -> "Declined"
    TransferStatus.PAUSED -> "Paused"
    TransferStatus.CANCELLED -> "Cancelled"
    TransferStatus.FAILED -> "Failed"
    TransferStatus.INTERRUPTED -> "Interrupted"
}

private fun open(context: android.content.Context, location: String) {
    if (!location.startsWith("content://")) return
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(location)).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        // no viewer for this type
    }
}
