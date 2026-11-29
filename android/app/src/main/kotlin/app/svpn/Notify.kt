package app.svpn

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager

/** Message notifications: one per chat, tap opens the chat. Sound/vibration follow Android's channel settings. */
object Notify {
    private fun nm(ctx: Context) = ctx.getSystemService(NotificationManager::class.java)

    fun allowed(ctx: Context) = ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    /** Nothing while the app is on screen: it shows new messages itself. `quiet`: no sound or vibration. */
    fun post(ctx: Context, m: PushMsg, unread: Int, quiet: Boolean = false) {
        if (App.I.onScreen || !allowed(ctx)) return
        // one channel per service, so Android's sound/vibration settings can differ
        // and a silent one for messages missed while disconnected
        val (channel, channelName) = when {
            quiet -> "missed" to "Missed messages"
            m.service == T.SERVICE_SIGNAL -> "signal" to "Signal messages"
            else -> "whatsapp" to "WhatsApp messages"
        }
        val importance = if (quiet) NotificationManager.IMPORTANCE_LOW else NotificationManager.IMPORTANCE_HIGH
        nm(ctx).createNotificationChannel(NotificationChannel(channel, channelName, importance))
        val body = m.preview.ifEmpty { "[${T.KIND_NAMES.getOrElse(m.kind) { "media" }}]" }
        val open = Intent(ctx, ChatActivity::class.java).putExtra("chat", m.chat).putExtra("fetch", true).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val n = Notification.Builder(ctx, channel)
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle(m.chatName)
            .setContentText(if (m.sender.isEmpty()) body else "${m.sender}: $body")
            .setNumber(unread)
            .setWhen(System.currentTimeMillis())
            .setCategory(Notification.CATEGORY_MESSAGE)
            .setAutoCancel(true)
            .setContentIntent(PendingIntent.getActivity(ctx, m.chat, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .build()
        nm(ctx).notify(m.chat, n)
    }

    fun cancel(ctx: Context, chat: Int) = nm(ctx).cancel(chat)
}
