package dev.meshdrop.app

import android.app.Application
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import dev.meshdrop.data.AppGraph
import dev.meshdrop.data.ReceiveController
import dev.meshdrop.data.SettingsRepository
import kotlinx.coroutines.runBlocking

class MeshDropApplication : Application() {
    lateinit var graph: AppGraph
        private set

    override fun onCreate() {
        super.onCreate()
        // One small DataStore read: the engine needs the display name at construction.
        val settings = runBlocking { SettingsRepository(this@MeshDropApplication).current() }
        graph = AppGraph(this, settings, BuildConfig.VERSION_NAME, ServiceReceiveController(this))
        Notifications.ensureChannels(this)
    }
}

val Context.graph: AppGraph get() = (applicationContext as MeshDropApplication).graph

/** Receiving runs in [MeshDropService] so it survives the UI going to the background. */
private class ServiceReceiveController(private val context: Context) : ReceiveController {
    override fun startReceiving() {
        ContextCompat.startForegroundService(context, Intent(context, MeshDropService::class.java))
    }

    override fun stopReceiving() {
        context.stopService(Intent(context, MeshDropService::class.java))
    }
}
