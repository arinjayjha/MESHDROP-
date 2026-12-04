package dev.meshdrop.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.meshdrop.features.LocalAppGraph
import dev.meshdrop.features.MeshDropApp
import dev.meshdrop.features.MeshDropTheme
import dev.meshdrop.features.ShareInbox

class MainActivity : ComponentActivity() {
    private var deepLink by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) handle(intent)
        val graph = application.graph
        setContent {
            MeshDropTheme {
                CompositionLocalProvider(LocalAppGraph provides graph) {
                    val settings by graph.settings.settings.collectAsStateWithLifecycle(initialValue = null)
                    val loaded = settings ?: return@CompositionLocalProvider
                    // Decide the start screen once; later setting changes must not rebuild the nav graph.
                    val onboarded = remember { loaded.onboarded }
                    MeshDropApp(onboarded, deepLink, onDeepLinkHandled = { deepLink = null })
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent?) {
        intent ?: return
        intent.getStringExtra(EXTRA_ROUTE)?.let { deepLink = it }
        val uris: List<Uri> = when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(intent.stream())
            Intent.ACTION_SEND_MULTIPLE -> intent.streams()
            else -> emptyList()
        }
        if (uris.isNotEmpty()) ShareInbox.pending.value = uris
    }

    @Suppress("DEPRECATION")
    private fun Intent.stream(): Uri? =
        if (Build.VERSION.SDK_INT >= 33) getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java) else getParcelableExtra(Intent.EXTRA_STREAM)

    @Suppress("DEPRECATION")
    private fun Intent.streams(): List<Uri> =
        (if (Build.VERSION.SDK_INT >= 33) getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java) else getParcelableArrayListExtra(Intent.EXTRA_STREAM))
            .orEmpty()

    companion object {
        const val EXTRA_ROUTE = "dev.meshdrop.ROUTE"
    }
}
