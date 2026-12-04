package dev.meshdrop.data

import android.content.Context
import dev.meshdrop.core.EngineConfig
import dev.meshdrop.core.MeshDropEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File

/** Starts/stops the foreground receive service (implemented by the app module). */
interface ReceiveController {
    fun startReceiving()
    fun stopReceiving()
}

/** Process-wide dependency container, created once in `Application.onCreate`. */
class AppGraph(
    context: Context,
    initialSettings: AppSettings,
    appVersion: String,
    val receiveController: ReceiveController,
) {
    val appContext: Context = context.applicationContext
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val settings = SettingsRepository(appContext)
    val engine = MeshDropEngine(
        EngineConfig(
            homeDir = File(appContext.filesDir, "meshdrop").apply { mkdirs() }.absolutePath,
            deviceName = initialSettings.deviceName,
            appVersion = appVersion,
        ),
    )
    val database: HistoryDatabase = HistoryDatabase.create(appContext)
    val history = HistoryRepository(database.transfers())
    val stager = FileStager(appContext)
    val discovery = DiscoveryManager(appContext, engine)
    val coordinator = TransferCoordinator(
        engine = engine,
        history = history,
        settings = settings,
        stager = stager,
        publisher = FilePublisher(appContext),
        receiveDir = File(appContext.getExternalFilesDir(null) ?: appContext.filesDir, "received").apply { mkdirs() },
        scope = scope,
    )

    init {
        coordinator.start()
    }
}
