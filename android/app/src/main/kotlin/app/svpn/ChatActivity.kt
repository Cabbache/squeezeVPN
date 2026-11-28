package app.svpn

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.graphics.BitmapFactory
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.Switch
import android.widget.TextView
import androidx.core.content.FileProvider
import java.io.File

/** One conversation, in the look of its service (bubbles, colours). "Fetch" pulls only this chat;
 *  media is downloaded only when tapped. */
class ChatActivity : Activity() {
    private lateinit var chat: PChat
    private lateinit var svc: Svc
    private lateinit var fetchBtn: Button
    private lateinit var list: ListView
    private var dark = false
    private var msgs: List<Record.Msg> = emptyList()
    private val adapter = object : BaseAdapter() {
        override fun getCount() = msgs.size
        override fun getItem(i: Int) = msgs[i]
        override fun getItemId(i: Int) = i.toLong()
        override fun getView(i: Int, convert: View?, parent: ViewGroup?) = bubble(msgs[i])
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        chat = App.I.store.chats[intent.getIntExtra("chat", 0)]
        svc = Svc.of(chat.service)
        dark = isDark()
        title = chat.name
        list = ListView(this).apply {
            adapter = this@ChatActivity.adapter
            divider = null
            transcriptMode = ListView.TRANSCRIPT_MODE_NORMAL
            setPadding(dp(8), dp(4), dp(8), dp(4))
            clipToPadding = false
            setOnItemClickListener { _, _, i, _ -> msgs[i].takeIf { it.kind != T.KIND_TEXT }?.let(::download) }
        }
        fetchBtn = Button(this).apply {
            isAllCaps = false
            setTextColor(0xFFFFFFFF.toInt())
            background = rounded(svc.accent, 18)
            setOnClickListener { fetch() }
        }
        val input = EditText(this).apply {
            hint = "Message"
            background = rounded(surface(), 22)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            maxLines = 5
        }
        val body = vbox(
            LinearLayout(this).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                addView(fetchBtn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(40)).apply { topMargin = dp(8) })
            },
            list.also { it.layoutParams = weight() },
            sendRow(input),
        )
        showWithHeader(header(svc.bar, chat.name, bellButton(), ignoreSwitch()), body, svc.bg(dark))
        refresh()
        list.setSelection(adapter.count - 1)
        // opened from a notification or with new messages waiting: that tap is the request to see them
        if (chat.unread > 0 || intent.getBooleanExtra("fetch", false)) fetch()
    }

    /** One message: own ones on the right in the service's colour, others on the left; in groups with
     *  the sender's name; the time small at the bottom. */
    private fun bubble(m: Record.Msg): View {
        val mine = m.sender == 0L
        val textColor = if (mine && svc.mineTextWhite) 0xFFFFFFFF.toInt() else textColor()
        val inner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(if (mine) svc.mine(dark) else svc.other(dark), 12)
            setPadding(dp(10), dp(6), dp(10), dp(5))
        }
        val maxW = (resources.displayMetrics.widthPixels * 0.78).toInt()
        if (!mine && chat.senders.size > 1) inner.addView(TextView(this).apply {
            text = chat.senderName(m.sender)
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(nameColor(m.sender))
        })
        inner.addView(TextView(this).apply {
            text = if (m.kind == T.KIND_TEXT) m.text else mediaText(m)
            textSize = 16f
            setTextColor(textColor)
            maxWidth = maxW
        })
        inner.addView(TextView(this).apply {
            text = shortTime(m.ts)
            textSize = 11f
            setTextColor(if (mine && svc.mineTextWhite) 0xCCFFFFFF.toInt() else greyText())
            gravity = Gravity.END
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        return LinearLayout(this).apply {
            gravity = if (mine) Gravity.END else Gravity.START
            setPadding(if (mine) dp(48) else 0, dp(3), if (mine) 0 else dp(48), dp(3))
            addView(inner, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
    }

    private fun mediaText(m: Record.Msg): String {
        val have = App.I.store.mediaFile(m.seq).exists()
        return "[${T.KIND_NAMES.getOrElse(m.kind) { "media" }} ${fmtBytes(m.mediaSize)}] ${m.text}".trimEnd() + "\n" + when {
            have -> "tap to open"
            App.I.downloads.containsKey(m.seq) -> "downloading ${App.I.downloads[m.seq]}%"
            else -> "tap to download"
        }
    }

    /** A steady colour per group member, like the apps do. */
    private fun nameColor(sender: Long): Int {
        val c = intArrayOf(0xFFE5426E.toInt(), 0xFF1F8FE0.toInt(), 0xFF2CA86A.toInt(), 0xFFD9822B.toInt(), 0xFF8E5BD8.toInt(), 0xFF0E9AA7.toInt())
        return c[(sender % c.size).toInt()]
    }

    private lateinit var bell: Button
    private fun bellText() = if (App.I.muted(chat)) "🔕" else "🔔"

    /** The bell: this chat's notifications on/off (kept on the server). */
    private fun bellButton(): Button = Button(this).apply {
        bell = this
        isAllCaps = false
        background = null
        textSize = 20f
        text = bellText()
        setOnClickListener {
            if (App.I.ignored(chat)) return@setOnClickListener toast("ignored chats never notify")
            val level = if (App.I.muted(chat)) 0 else 1
            isEnabled = false
            App.I.bg({ App.I.mute(chat, level) }) { r ->
                isEnabled = true
                r.onFailure { toast("not changed: ${it.message}") }
                text = bellText()
            }
        }
    }

    /** Ignore (spam groups): no notifications, and Check leaves the chat out. */
    private fun ignoreSwitch(): Switch {
        val s = Switch(this)
        s.text = "Ignore"
        s.setTextColor(0xFFFFFFFF.toInt())
        s.isChecked = App.I.ignored(chat)
        lateinit var onChange: (Boolean) -> Unit
        onChange = { on ->
            s.isEnabled = false
            App.I.bg({ App.I.mute(chat, if (on) 2 else 0) }) { r ->
                s.isEnabled = true
                r.onFailure {
                    toast("not changed: ${it.message}")
                    s.setOnCheckedChangeListener(null)
                    s.isChecked = !on
                    s.setOnCheckedChangeListener { _, v -> onChange(v) }
                }
                bell.text = bellText()
            }
        }
        s.setOnCheckedChangeListener { _, v -> onChange(v) }
        return s
    }

    /** The message box and a round send button. While sending, a spinner replaces the button until the
     *  server says WhatsApp/Signal accepted the message; the text stays in the box unless it was sent. */
    private fun sendRow(input: EditText): View {
        val spinner = ProgressBar(this).apply { visibility = View.GONE }
        lateinit var send: Button
        send = Button(this).apply {
            text = "➤"
            textSize = 18f
            setTextColor(0xFFFFFFFF.toInt())
            background = android.graphics.drawable.GradientDrawable().apply { shape = android.graphics.drawable.GradientDrawable.OVAL; setColor(svc.accent) }
            setOnClickListener {
                val text = input.text.toString().trim()
                if (text.isEmpty()) return@setOnClickListener
                send.visibility = View.GONE
                spinner.visibility = View.VISIBLE
                input.isEnabled = false
                App.I.bg({ App.I.send(chat, text) }) { r ->
                    send.visibility = View.VISIBLE
                    spinner.visibility = View.GONE
                    input.isEnabled = true
                    r.onSuccess { shown -> input.setText(""); if (!shown) fetch() }.onFailure { fail(it) }
                    refresh()
                }
            }
        }
        return LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(6), dp(8), dp(8))
            addView(input, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(send, LinearLayout.LayoutParams(dp(48), dp(48)).apply { marginStart = dp(6) })
            addView(spinner, LinearLayout.LayoutParams(dp(48), dp(48)).apply { marginStart = dp(6) })
        }
    }

    override fun onResume() {
        super.onResume()
        Notify.visibleChat = chat.idx
        Notify.cancel(this, chat.idx)
        App.I.onDownloads = { adapter.notifyDataSetChanged() }
        adapter.notifyDataSetChanged() // a download may have moved on or finished while away
    }

    override fun onPause() {
        super.onPause()
        Notify.visibleChat = -1
        App.I.onDownloads = null
    }

    private fun refresh(more: Boolean = false) {
        fetchBtn.text = when {
            more -> "↑ Load more"
            chat.unread > 0 -> "↓ ${chat.unread} new message${if (chat.unread == 1) "" else "s"}"
            else -> "↓ Fetch new messages"
        }
        msgs = chat.msgs.toList()
        adapter.notifyDataSetChanged()
    }

    private fun fetch() {
        val all = App.I.prefs.getBoolean("free", false)
        fetchBtn.isEnabled = false
        App.I.bg({ App.I.fetch(chat, all) }) { r ->
            fetchBtn.isEnabled = true
            r.onFailure { fail(it) }
            refresh(r.getOrDefault(false))
        }
    }

    private fun download(m: Record.Msg) {
        App.I.downloads[m.seq]?.let { return toast("downloading $it%") }
        if (!App.I.store.mediaFile(m.seq).exists()) toast("downloading…")
        App.I.bgMedia(m.seq) { r ->
            r.onFailure { fail(it) }
            r.onSuccess { f -> if (alive()) open(m, f) }
        }
        adapter.notifyDataSetChanged()
    }

    /** Images in a dialog; videos, audio and documents in the app Android picks for them. */
    private fun open(m: Record.Msg, f: File) {
        val bmp = if (m.kind == T.KIND_IMAGE || m.kind == 5) BitmapFactory.decodeFile(f.path) else null
        if (bmp != null) {
            AlertDialog.Builder(this).setView(ImageView(this).apply { setImageBitmap(bmp); adjustViewBounds = true })
                .setPositiveButton("Close", null).show()
            return
        }
        val type = when (m.kind) {
            2 -> "video/*"
            3 -> "audio/*"
            else -> android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(m.text.substringAfterLast('.', "").lowercase())
                ?: "application/octet-stream"
        }
        val uri = FileProvider.getUriForFile(this, "app.svpn.files", f)
        try {
            startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
        } catch (_: ActivityNotFoundException) {
            toast("no app to open this (${fmtBytes(f.length())})")
        }
    }
}
