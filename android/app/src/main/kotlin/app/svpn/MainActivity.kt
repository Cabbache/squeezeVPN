package app.svpn

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView

/** Home: one tile per messaging service (WhatsApp, Signal) with its connection dot and how many
 *  chats have new messages, then Check, settings, data usage and Sync. The VPN switch is on top. Nothing goes over the network
 *  unless the user taps something (or explicitly set an auto-check interval in settings). */
class MainActivity : Activity() {
    private val status by lazy { label() }
    private val serverDot by lazy { status("Server") }
    /** The VPN on/off, right on the home screen (dot: green = on and the server answers). */
    private val vpnSwitch by lazy {
        Switch(this).apply {
            textSize = 18f
            setPadding(0, dp(6), 0, dp(6))
            setOnCheckedChangeListener { _, on -> if (on != Vpn.isUp) { isEnabled = false; Vpn.toggle(this@MainActivity) { refresh() } } }
        }
    }
    /** Shown while other apps still reach the internet past the VPN (Android's lockdown is off). */
    private val lockRow by lazy {
        status("Other apps still use the internet (tap)").apply {
            dot(Col.BAD)
            setOnClickListener {
                toast("squeezeVPN ⚙ → turn on Always-on VPN and Block connections without VPN")
                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
            }
        }
    }
    private val tiles = LinkedHashMap<Svc, Pair<View, TextView>>()
    private lateinit var free: Switch
    private var resumed = false
    private val handler = Handler(Looper.getMainLooper())
    /** Right after switching on, the server hasn't answered yet: look again each second until it has
     *  (reads the phone's own counters; nothing goes over the network). */
    private val vpnWait = Runnable { refresh() }
    private val autoCheck = object : Runnable {
        override fun run() {
            check(quiet = true)
            App.I.autoRefreshSecs.takeIf { it > 0 }?.let { handler.postDelayed(this, it * 1000L) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        free = Switch(this).apply {
            text = "Free data — Sync"
            isChecked = App.I.prefs.getBoolean("free", false)
            setOnCheckedChangeListener { _, on ->
                App.I.prefs.edit().putBoolean("free", on).apply()
                if (on) sync()
            }
        }
        val tileRow = LinearLayout(this).apply {
            setPadding(0, dp(16), 0, dp(16))
            for (svc in Svc.entries) {
                val (tile, info) = tile(svc)
                tiles[svc] = tile to info
                addView(tile, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(6); marginEnd = dp(6) })
            }
        }
        show(vbox(
            vpnSwitch,
            lockRow,
            row(serverDot),
            status,
            tileRow,
            hbox(iconButton(R.drawable.ic_refresh, "Check for new messages") { check(quiet = false) },
                iconButton(R.drawable.ic_chart, "Data usage") { startActivity(Intent(this, UsageActivity::class.java)) },
                iconButton(R.drawable.ic_settings, "VPN & settings") { startActivity(Intent(this, VpnActivity::class.java)) }),
            free,
        ))
    }

    /** A big icon with the service's name; below it a dot (connected or not) and "3 new". */
    private fun tile(svc: Svc): Pair<View, TextView> {
        val info = label("", 14f).apply { gravity = Gravity.CENTER }
        val tile = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(8), dp(18), dp(8), dp(14))
            background = rounded(surface(), 18)
            addView(ImageView(context).apply { setImageResource(svc.icon) }, LinearLayout.LayoutParams(dp(72), dp(72)))
            addView(label(svc.title, 18f).apply { setTypeface(typeface, android.graphics.Typeface.BOLD); gravity = Gravity.CENTER })
            addView(info)
            setOnClickListener { startActivity(Intent(this@MainActivity, ServiceActivity::class.java).putExtra("service", svc.id)) }
        }
        return tile to info
    }

    override fun onResume() {
        super.onResume()
        if (!App.I.provisioned) {
            startActivity(Intent(this, SetupActivity::class.java))
            return
        }
        resumed = true
        refresh()
        App.I.autoRefreshSecs.takeIf { it > 0 }?.let { handler.postDelayed(autoCheck, it * 1000L) }
    }

    @Deprecated("framework Activity API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        Vpn.onConsent(this, requestCode, resultCode) { refresh() }
        refresh() // consent refused: the switch goes back to off
    }

    override fun onPause() {
        super.onPause()
        resumed = false
        handler.removeCallbacks(autoCheck)
        handler.removeCallbacks(vpnWait)
    }

    private fun refresh() {
        val a = App.I
        serverDot.dot(a.serverOk?.let { if (it) Col.OK else Col.BAD })
        val (vpnColor, vpnText) = Vpn.state(this)
        vpnSwitch.isEnabled = true
        vpnSwitch.isChecked = Vpn.isUp // the listener ignores this: it only acts when the state differs
        vpnSwitch.text = vpnText
        vpnSwitch.dot(vpnColor)
        lockRow.visibility = if (Vpn.lockdown(this) == false) View.VISIBLE else View.GONE
        handler.removeCallbacks(vpnWait)
        if (Vpn.isUp && vpnColor != Col.OK && resumed) handler.postDelayed(vpnWait, 1000)
        status.text = "↑ ${fmtBytes(a.bytesUp)}  ↓ ${fmtBytes(a.bytesDown)}" + (if (a.status.isNotEmpty()) "  ·  ${a.status}" else "")
        for ((svc, t) in tiles) {
            val state = if (svc == Svc.SIGNAL) a.sigState else a.waState
            // shown when it has chats here, or the server says it is used (WhatsApp: unless it says it isn't)
            val hasChats = a.store.chats.any { it.service == svc.id }
            val used = hasChats || if (svc == Svc.SIGNAL) state >= 0 && state != T.WA_OFF else state != T.WA_OFF
            t.first.visibility = if (used) View.VISIBLE else View.GONE
            val news = a.store.chats.count { it.service == svc.id && it.unread > 0 && !a.ignored(it) }
            t.second.text = if (news > 0) "$news new" else "up to date"
            t.second.dot(if (state < 0) null else if (state == T.WA_CONNECTED) Col.OK else Col.BAD)
        }
    }

    private fun check(quiet: Boolean) {
        App.I.bg({ App.I.check() }) { r ->
            r.onSuccess { n -> if (!quiet) toast(if (n == 0) "nothing new" else "$n chat(s) with new messages") }
            r.onFailure { if (!quiet) fail(it) }
            refresh()
        }
    }

    private fun sync() {
        App.I.status = "syncing…"
        refresh()
        App.I.bg({ App.I.sync { line -> runOnUiThread { App.I.status = line; refresh() } } }) { r ->
            r.onFailure {
                App.I.status = "sync failed: ${it.message}"
                free.isChecked = false // the switch shows a Sync in progress / free-data mode, not a failed one
                fail(it)
            }
            refresh()
        }
    }
}
