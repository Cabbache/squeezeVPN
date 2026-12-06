package app.svpn

import android.content.Context

/**
 * The settings file (TOML): everything the user set, but no keys. Export it on the settings screen;
 * importing it after scanning a server's QR restores it, even on a new server, since chats are matched
 * by their WhatsApp/Signal id. Only what the file contains is changed.
 */
object SettingsFile {
    const val VIDEO_DEFAULT = 400

    data class Values(
        val apps: Set<String>, val decrypt: Set<String>,
        val webOn: Boolean, val webQ: Int, val webDim: Int, val videoKbps: Int,
        val chatQ: Int, val chatDim: Int,
        val notifyWhatsapp: Boolean, val notifySignal: Boolean, val autoCheck: Int, val freeData: Boolean,
    )

    /** A chat's bell in the file: 1 = muted, 2 = ignored (notifications on: not listed). */
    data class Chat(val id: String, val name: String, val mode: Int)

    fun current(ctx: Context): Values {
        val p = App.I.prefs
        return Values(
            Vpn.allowed(), Vpn.decrypting(ctx),
            p.getBoolean("proxy_on", true), p.getInt("proxy_q", 35), p.getInt("proxy_dim", 1280), p.getInt("proxy_video", VIDEO_DEFAULT),
            App.I.mediaQuality, App.I.mediaMaxDim,
            Push.enabled(T.SERVICE_WHATSAPP), Push.enabled(T.SERVICE_SIGNAL), App.I.autoRefreshSecs, p.getBoolean("free", false),
        )
    }

    private fun q(s: String) = buildString {
        append('"')
        for (c in s) when {
            c == '"' -> append("\\\"")
            c == '\\' -> append("\\\\")
            c == '\n' -> append("\\n")
            c < ' ' -> append("\\u%04x".format(c.code))
            else -> append(c)
        }
        append('"')
    }

    private fun list(s: Set<String>) = s.sorted().joinToString(", ", "[", "]") { q(it) }

    /** The file's text; `date` goes in the first line. */
    fun render(v: Values, chats: List<Chat>, date: String) = buildString {
        append("# squeezeVPN settings, $date. No keys: scan the server's QR, then import this.\n\n")
        append("[vpn]\napps = ${list(v.apps)}\ndecrypt = ${list(v.decrypt)}\n\n")
        append("[web_images]\non = ${v.webOn}\nquality = ${v.webQ}\nmax_px = ${v.webDim}      # 0 = as is\nvideo_kbps = ${v.videoKbps}   # 0 = no limit\n\n")
        append("[chat_images]\nquality = ${v.chatQ}\nmax_px = ${v.chatDim}\n\n")
        append("[app]\nnotify_whatsapp = ${v.notifyWhatsapp}\nnotify_signal = ${v.notifySignal}\nauto_check_s = ${v.autoCheck}   # 0 = off\nfree_data = ${v.freeData}\n")
        if (chats.isNotEmpty()) append("\n# chats with notifications off; the others notify. The id is the same on a new server.\n")
        for (c in chats.sortedBy { it.name.lowercase() }) {
            append("\n[[chat]]\nid = ${q(c.id)}\nname = ${q(c.name)}\nmode = ${q(if (c.mode == 2) "ignored" else "muted")}\n")
        }
    }

    /** `base` with whatever the file sets; and the file's chats. */
    fun read(text: String, base: Values): Pair<Values, List<Chat>> {
        val t = TomlReader(text)
        fun b(k: String, d: Boolean) = t.values[k] as? Boolean ?: d
        fun i(k: String, d: Int) = (t.values[k] as? Long)?.toInt() ?: d
        fun s(k: String, d: Set<String>) = (t.values[k] as? List<*>)?.filterIsInstance<String>()?.toSet() ?: d
        val v = Values(
            s("vpn.apps", base.apps), s("vpn.decrypt", base.decrypt),
            b("web_images.on", base.webOn), i("web_images.quality", base.webQ), i("web_images.max_px", base.webDim),
            i("web_images.video_kbps", base.videoKbps),
            i("chat_images.quality", base.chatQ), i("chat_images.max_px", base.chatDim),
            b("app.notify_whatsapp", base.notifyWhatsapp), b("app.notify_signal", base.notifySignal),
            i("app.auto_check_s", base.autoCheck), b("app.free_data", base.freeData),
        )
        val chats = t.tables["chat"].orEmpty().mapNotNull { m ->
            val id = m["id"] as? String ?: return@mapNotNull null
            val mode = when (m["mode"]) { "muted" -> 1; "ignored" -> 2; "on", "notify" -> 0; else -> return@mapNotNull null }
            Chat(id, m["name"] as? String ?: "", mode)
        }
        return v to chats
    }

    /** Builds the file (asks the server for the bells by chat id). Call off the UI thread. */
    fun export(ctx: Context): String {
        val chats = App.I.bells().map { b -> Chat(b.id, b.chat?.let { App.I.store.chats.getOrNull(it)?.name } ?: "", b.level) }
        val date = java.text.SimpleDateFormat("dd.MM.yyyy HH:mm", java.util.Locale.ROOT).format(java.util.Date())
        return render(current(ctx), chats, date)
    }

    /** Applies a file: on the phone, then the server's part (image settings, bells). Call off the UI
     *  thread. Returns what was restored, e.g. "5 apps, 12 chats". */
    fun import(ctx: Context, text: String): String {
        val (v, chats) = read(text, current(ctx))
        val p = App.I.prefs
        p.edit().putBoolean("proxy_on", v.webOn).putInt("proxy_q", v.webQ).putInt("proxy_dim", v.webDim)
            .putInt("proxy_video", v.videoKbps).putBoolean("free", v.freeData).apply()
        App.I.mediaQuality = v.chatQ
        App.I.mediaMaxDim = v.chatDim
        App.I.autoRefreshSecs = v.autoCheck
        Vpn.setAllowed(v.apps)
        Vpn.setDecrypting(v.decrypt)
        Push.setEnabled(ctx, T.SERVICE_WHATSAPP, v.notifyWhatsapp)
        Push.setEnabled(ctx, T.SERVICE_SIGNAL, v.notifySignal)
        // the server's part, as Save would send it
        val https = App.I.caInstalled() == true
        App.I.proxyCfg(v.webOn, v.webQ, v.webDim, https, v.videoKbps)
        p.edit().putString("proxy_sent", listOf(v.webOn, v.webQ, v.webDim, https, v.videoKbps).joinToString(",")).apply()
        chats.forEach { App.I.muteId(it.id, it.mode) }
        if (v.apps.isNotEmpty()) Vpn.apply(ctx)
        App.I.check() // brings the bells back for the chats this server has
        return "${v.apps.size} apps, ${chats.size} chats"
    }
}

/**
 * Reads the TOML the settings file uses: [tables], [[arrays of tables]], strings ("…" and '…'),
 * integers, booleans, arrays of these, and # comments. Anything it can't read is skipped, so a
 * hand-edited file never fails as a whole. Keys outside an array of tables are "table.key".
 */
class TomlReader(private val s: String) {
    val values = LinkedHashMap<String, Any>()
    val tables = LinkedHashMap<String, MutableList<MutableMap<String, Any>>>()
    private var i = 0

    init {
        var prefix = ""
        var row: MutableMap<String, Any>? = null
        while (true) {
            skip(lines = true)
            if (i >= s.length) break
            val start = i
            try {
                when {
                    s.startsWith("[[", i) -> {
                        i += 2
                        val name = upTo("]]")
                        row = LinkedHashMap<String, Any>().also { tables.getOrPut(name) { ArrayList() }.add(it) }
                    }
                    s[i] == '[' -> {
                        i++
                        prefix = upTo("]") + "."
                        row = null
                    }
                    else -> {
                        val key = key()
                        skip()
                        if (s.getOrNull(i) != '=') error("no =")
                        i++
                        skip()
                        val v = value()
                        if (row != null) row[key] = v else values[prefix + key] = v
                    }
                }
                skip()
                if (i < s.length && s[i] != '\n') error("junk after value")
            } catch (_: Exception) {
                i = start
                restOfLine()
            }
        }
    }

    /** Spaces and tabs; with `lines` also line breaks and comments. A comment at a line's end is skipped too. */
    private fun skip(lines: Boolean = false) {
        while (i < s.length) when {
            s[i] == ' ' || s[i] == '\t' || s[i] == '\r' -> i++
            s[i] == '#' -> restOfLine(keepNewline = !lines)
            lines && s[i] == '\n' -> i++
            else -> return
        }
    }

    private fun restOfLine(keepNewline: Boolean = false) {
        while (i < s.length && s[i] != '\n') i++
        if (!keepNewline && i < s.length) i++
    }

    private fun upTo(end: String): String {
        val j = s.indexOf(end, i)
        if (j < 0 || s.substring(i, j).contains('\n')) error("unclosed")
        return s.substring(i, j).trim().also { i = j + end.length }
    }

    private fun key(): String {
        if (s[i] == '"' || s[i] == '\'') return string()
        val j = i
        while (i < s.length && (s[i].isLetterOrDigit() || s[i] == '_' || s[i] == '-')) i++
        if (i == j) error("no key")
        return s.substring(j, i)
    }

    private fun value(): Any = when {
        s[i] == '"' || s[i] == '\'' -> string()
        s[i] == '[' -> {
            i++
            val out = ArrayList<Any>()
            while (true) {
                skip(lines = true)
                if (s.getOrNull(i) == ']') { i++; break }
                out += value()
                skip(lines = true)
                when (s.getOrNull(i)) {
                    ',' -> i++
                    ']' -> { i++; break }
                    else -> error("bad array")
                }
            }
            out
        }
        s.startsWith("true", i) -> { i += 4; true }
        s.startsWith("false", i) -> { i += 5; false }
        else -> {
            val j = i
            if (s[i] == '+' || s[i] == '-') i++
            while (i < s.length && (s[i].isDigit() || s[i] == '_')) i++
            s.substring(j, i).replace("_", "").toLong()
        }
    }

    private fun string(): String {
        val quote = s[i++]
        val b = StringBuilder()
        while (true) {
            val c = s.getOrNull(i++) ?: error("unclosed string")
            when {
                c == quote -> return b.toString()
                c == '\n' -> error("unclosed string")
                c == '\\' && quote == '"' -> when (val e = s.getOrNull(i++)) {
                    'n' -> b.append('\n')
                    't' -> b.append('\t')
                    'r' -> b.append('\r')
                    '"', '\\' -> b.append(e)
                    'u' -> { b.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                    else -> error("bad escape")
                }
                else -> b.append(c)
            }
        }
    }
}
