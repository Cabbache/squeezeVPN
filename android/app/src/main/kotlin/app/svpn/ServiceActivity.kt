package app.svpn

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView

/** One service's chats (WhatsApp or Signal), in roughly that app's look: search on top, then the chats
 *  newest first with avatar, last message, time and unread count. Ignored chats (spam groups) last, greyed. */
class ServiceActivity : Activity() {
    private lateinit var svc: Svc
    private var query = ""
    private var rows: List<PChat> = emptyList()
    private val adapter = object : BaseAdapter() {
        override fun getCount() = rows.size
        override fun getItem(i: Int) = rows[i]
        override fun getItemId(i: Int) = rows[i].idx.toLong()
        override fun getView(i: Int, convert: View?, parent: ViewGroup?) = row(rows[i])
    }
    private val empty by lazy { label("", 15f).apply { gravity = Gravity.CENTER; setPadding(dp(16), dp(32), dp(16), dp(16)) } }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        svc = Svc.of(intent.getIntExtra("service", T.SERVICE_WHATSAPP))
        title = svc.title
        val check = Button(this).apply {
            text = "Check"
            isAllCaps = false
            setTextColor(0xFFFFFFFF.toInt())
            background = null
            setOnClickListener { check(this) }
        }
        val search = EditText(this).apply {
            hint = "Search"
            isSingleLine = true
            background = rounded(surface(), 20)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(e: Editable) { query = e.toString(); refresh() }
            })
        }
        val list = ListView(this).apply {
            adapter = this@ServiceActivity.adapter
            divider = null
            setOnItemClickListener { _, _, i, _ ->
                startActivity(Intent(this@ServiceActivity, ChatActivity::class.java).putExtra("chat", rows[i].idx))
            }
        }
        val body = vbox(
            LinearLayout(this).apply {
                setPadding(dp(12), dp(10), dp(12), dp(6))
                addView(search, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            },
            empty,
            list.also { it.layoutParams = weight() },
        )
        showWithHeader(header(svc.bar, svc.title, check), body)
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        rows = chatRows(App.I.store.chats, svc.id, query) { App.I.ignored(it) }
        adapter.notifyDataSetChanged()
        empty.text = if (query.isNotBlank()) "No chat matches \"${query.trim()}\"" else "No ${svc.title} chats yet — tap Check"
        empty.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun check(btn: Button) {
        btn.isEnabled = false
        App.I.bg({ App.I.check() }) { r ->
            btn.isEnabled = true
            r.onSuccess { n -> if (n == 0) toast("nothing new") }.onFailure { fail(it) }
            refresh()
        }
    }

    /** avatar | name ........ time
     *         | last message  (3) */
    private fun row(c: PChat): View {
        val ignored = App.I.ignored(c)
        val unread = c.unread > 0 && !ignored
        val name = TextView(this).apply {
            text = c.name
            textSize = 17f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(textColor())
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        val time = TextView(this).apply {
            text = c.msgs.lastOrNull()?.let { shortTime(it.ts) } ?: ""
            textSize = 12f
            setTextColor(if (unread) svc.accent else greyText())
        }
        val last = TextView(this).apply {
            text = if (ignored) "ignored" else preview(c)
            textSize = 14f
            setTextColor(greyText())
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        val line1 = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(name, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(time)
        }
        val line2 = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(last, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            if (unread) addView(badge(svc.accent).apply { text = c.unread.toString() })
        }
        val text = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(line1)
            addView(line2)
        }
        return LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(10), dp(14), dp(10))
            alpha = if (ignored) 0.45f else 1f
            addView(avatar(c.name, if (ignored) greyText() else svc.bar))
            addView(text, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(12) })
        }
    }
}
