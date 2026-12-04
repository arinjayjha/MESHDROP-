package dev.meshdrop.data

import android.content.Context
import android.os.Build
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

data class AppSettings(
    val deviceName: String,
    val onboarded: Boolean = false,
    /** Accept offers from paired devices without prompting (storage checks still apply). */
    val autoAcceptPaired: Boolean = false,
    /** Announce this device over mDNS while receiving. */
    val discoverable: Boolean = true,
    /** Copy received files into Downloads/MeshDrop (otherwise kept in app storage). */
    val saveToDownloads: Boolean = true,
)

private val Context.settingsStore by preferencesDataStore(name = "settings")

class SettingsRepository(private val context: Context) {
    private object Keys {
        val deviceName = stringPreferencesKey("device_name")
        val onboarded = booleanPreferencesKey("onboarded")
        val autoAccept = booleanPreferencesKey("auto_accept_paired")
        val discoverable = booleanPreferencesKey("discoverable")
        val saveToDownloads = booleanPreferencesKey("save_to_downloads")
    }

    val settings: Flow<AppSettings> = context.settingsStore.data.map(::toSettings)

    suspend fun current(): AppSettings = settings.first()

    suspend fun setDeviceName(name: String) = edit { it[Keys.deviceName] = name.trim() }
    suspend fun setOnboarded(value: Boolean) = edit { it[Keys.onboarded] = value }
    suspend fun setAutoAcceptPaired(value: Boolean) = edit { it[Keys.autoAccept] = value }
    suspend fun setDiscoverable(value: Boolean) = edit { it[Keys.discoverable] = value }
    suspend fun setSaveToDownloads(value: Boolean) = edit { it[Keys.saveToDownloads] = value }

    private suspend fun edit(block: (androidx.datastore.preferences.core.MutablePreferences) -> Unit) {
        context.settingsStore.edit { block(it) }
    }

    private fun toSettings(p: Preferences) = AppSettings(
        deviceName = p[Keys.deviceName]?.takeIf { it.isNotBlank() } ?: defaultDeviceName(),
        onboarded = p[Keys.onboarded] ?: false,
        autoAcceptPaired = p[Keys.autoAccept] ?: false,
        discoverable = p[Keys.discoverable] ?: true,
        saveToDownloads = p[Keys.saveToDownloads] ?: true,
    )

    companion object {
        fun defaultDeviceName(): String {
            val model = Build.MODEL.orEmpty().trim()
            val maker = Build.MANUFACTURER.orEmpty().trim().replaceFirstChar { it.uppercase() }
            val name = if (model.startsWith(maker, ignoreCase = true)) model else "$maker $model".trim()
            return name.ifBlank { "Android device" }.take(64)
        }
    }
}
