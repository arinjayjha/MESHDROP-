package dev.meshdrop.app

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.meshdrop.core.Format
import dev.meshdrop.engine.IncomingOffer
import dev.meshdrop.engine.TransferProgress

object Notifications {
    const val CHANNEL_SERVICE = "receiving"
    const val CHANNEL_OFFERS = "offers"
    const val CHANNEL_RESULTS = "results"
    const val ID_SERVICE = 1
    private const val ID_RESULT_BASE = 10_000
    private const val ID_OFFER_BASE = 20_000

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannels(
            listOf(
                NotificationChannel(CHANNEL_SERVICE, "Receiving", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Shown while MeshDrop is ready to receive files"
                },
                NotificationChannel(CHANNEL_OFFERS, "Incoming files", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "Asks you to accept or decline files from paired devices"
                },
                NotificationChannel(CHANNEL_RESULTS, "Finished transfers", NotificationManager.IMPORTANCE_DEFAULT),
            ),
        )
    }

    private fun openApp(context: Context, route: String?, requestCode: Int): PendingIntent {
        val intent = Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        route?.let { intent.putExtra(MainActivity.EXTRA_ROUTE, it) }
        return PendingIntent.getActivity(context, requestCode, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun service(context: Context, active: Collection<TransferProgress>): Notification {
        val builder = NotificationCompat.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_stat_meshdrop)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp(context, null, 0))
            .addAction(0, "Stop", PendingIntent.getService(
                context, 1, Intent(context, MeshDropService::class.java).setAction(MeshDropService.ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE,
            ))
        if (active.isEmpty()) {
            builder.setContentTitle("Ready to receive").setContentText("Paired devices on this network can send you files")
        } else {
            val done = active.sumOf { it.transferredBytes.toLong() }
            val total = active.sumOf { it.totalBytes.toLong() }
            val pct = Format.percent(done, total)
            builder.setContentTitle(if (active.size == 1) "Transferring ${active.first().currentFile}" else "${active.size} transfers")
                .setContentText("${Format.bytes(done)} of ${Format.bytes(total)} · ${Format.rate(active.sumOf { it.bytesPerSec ?: 0.0 })}")
                .setProgress(100, pct, total == 0L)
        }
        return builder.build()
    }

    fun updateService(context: Context, active: Collection<TransferProgress>) =
        post(context, ID_SERVICE, service(context, active))

    fun offerId(requestId: ULong) = ID_OFFER_BASE + (requestId % 10_000u).toInt()

    fun showOffer(context: Context, offer: IncomingOffer) {
        val id = offerId(offer.requestId)
        fun action(accept: Boolean) = PendingIntent.getBroadcast(
            context, id * 2 + if (accept) 1 else 0,
            Intent(context, OfferActionReceiver::class.java)
                .putExtra(OfferActionReceiver.EXTRA_REQUEST, offer.requestId.toLong())
                .putExtra(OfferActionReceiver.EXTRA_ACCEPT, accept),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val what = if (offer.files.size == 1) offer.files[0].name else "${offer.files.size} files"
        val n = NotificationCompat.Builder(context, CHANNEL_OFFERS)
            .setSmallIcon(R.drawable.ic_stat_meshdrop)
            .setContentTitle("${offer.peerName} wants to send $what")
            .setContentText(Format.bytes(offer.totalBytes) + (offer.note?.let { " · “$it”" } ?: ""))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setContentIntent(openApp(context, "offer/${offer.requestId}", id))
            .addAction(0, "Decline", action(false))
            .addAction(0, "Accept", action(true))
            .setAutoCancel(true)
            .build()
        post(context, id, n)
    }

    fun cancelOffer(context: Context, requestId: ULong) = NotificationManagerCompat.from(context).cancel(offerId(requestId))

    fun showResult(context: Context, jobKey: String, title: String, openUri: String?) {
        val content = if (openUri != null && openUri.startsWith("content://")) {
            PendingIntent.getActivity(
                context, jobKey.hashCode(),
                Intent(Intent.ACTION_VIEW, Uri.parse(openUri)).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE,
            )
        } else {
            openApp(context, "history", jobKey.hashCode())
        }
        val n = NotificationCompat.Builder(context, CHANNEL_RESULTS)
            .setSmallIcon(R.drawable.ic_stat_meshdrop)
            .setContentTitle(title)
            .setContentIntent(content)
            .setAutoCancel(true)
            .build()
        post(context, ID_RESULT_BASE + (jobKey.hashCode() and 0x7fff), n)
    }

    private fun post(context: Context, id: Int, notification: Notification) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            android.os.Build.VERSION.SDK_INT >= 33
        ) return
        NotificationManagerCompat.from(context).notify(id, notification)
    }
}
