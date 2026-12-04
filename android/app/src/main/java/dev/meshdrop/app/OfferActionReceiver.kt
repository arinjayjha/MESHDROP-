package dev.meshdrop.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.launch

/** Handles Accept/Decline buttons on incoming-offer notifications. */
class OfferActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val requestId = intent.getLongExtra(EXTRA_REQUEST, -1).takeIf { it >= 0 }?.toULong() ?: return
        val accept = intent.getBooleanExtra(EXTRA_ACCEPT, false)
        val graph = context.graph
        val pending = goAsync()
        Notifications.cancelOffer(context, requestId)
        graph.scope.launch {
            try {
                val offer = graph.engine.offers.value.firstOrNull { it.requestId == requestId } ?: return@launch
                if (accept) graph.coordinator.accept(offer) else graph.coordinator.decline(offer, "Declined")
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        const val EXTRA_REQUEST = "request_id"
        const val EXTRA_ACCEPT = "accept"
    }
}
