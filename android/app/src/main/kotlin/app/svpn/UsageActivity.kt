package app.svpn

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.text.style.StyleSpan
import android.widget.ListView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** "Data usage" since the last reset: per phone app (counted on the phone, received and sent) and per
 *  site (from the server, by kind: video, images, …). Asks the server only when opened and on Refresh / Reset. */
class UsageActivity : Activity() {
    private val head by lazy { label(size = 16f) }
    private lateinit var sites: ListAdapter<App.SiteUse>
    private var apps: List<Triple<Int, Long, Long>> = emptyList() // uid, received, sent
    private val appsAdapter = object : android.widget.BaseAdapter() {
        override fun getCount() = apps.size
        override fun getItem(i: Int) = apps[i]
        override fun getItemId(i: Int) = i.toLong()
        override fun getView(i: Int, convert: android.view.View?, parent: android.view.ViewGroup?) = appRow(apps[i])
    }
    private lateinit var list: ListView
    private lateinit var appsTab: android.view.View
    private lateinit var sitesTab: android.view.View
    private var showApps = true
    private var serverUsage: App.Usage? = null
    /** Apps (uids) whose sites are shown under them. */
    private val expanded = mutableSetOf<Int>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        sites = ListAdapter(this, emptyList()) { row(it) }
        list = ListView(this).apply {
            layoutParams = weight()
            setOnItemClickListener { _, _, i, _ -> if (showApps) toggle(apps[i].first) }
        }
        appsTab = iconButton(R.drawable.ic_apps, "Per app") { showApps = true; render() }
        sitesTab = iconButton(R.drawable.ic_globe, "Per site") { showApps = false; render() }
        show(vbox(
            head,
            hbox(appsTab, sitesTab, iconButton(R.drawable.ic_refresh, "Refresh") { load(reset = false) }, iconButton(R.drawable.ic_reset, "Reset") {
                AlertDialog.Builder(this).setMessage("Start a new measurement from zero?")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Reset") { _, _ -> load(reset = true) }
                    .show()
            }),
            list,
        ))
        load(reset = false)
    }

    private fun load(reset: Boolean) {
        if (reset) AppUsage.reset(this)
        apps = AppUsage.take(this).map { (uid, v) -> Triple(uid, v.first, v.second) }.sortedByDescending { it.second + it.third }
        render()
        App.I.bg({ App.I.usage(reset) }) { r ->
            r.onFailure { fail(it) }.onSuccess { u ->
                serverUsage = u
                sites.items = if (reset) emptyList() else u.sites
                render()
                if (reset) {
                    toast("new measurement started")
                    load(reset = false)
                }
            }
        }
    }

    /** Received and Sent through the VPN (all apps, counted on the phone); Saved: what shrinking removed. */
    private fun render() {
        val rx = apps.sumOf { it.second }
        val tx = apps.sumOf { it.third }
        val u = serverUsage
        val since = if (u != null && u.since > 0) SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.ROOT).format(Date(u.since * 1000)) else "—"
        head.text = "Received ${fmtBytes(rx)} · Sent ${fmtBytes(tx)}" + (u?.let { " · Saved ${fmtBytes(it.saved)}" } ?: "") + "\nsince $since"
        // the tab shown is in full colour, the other faded
        appsTab.alpha = if (showApps) 1f else 0.35f
        sitesTab.alpha = if (showApps) 0.35f else 1f
        val want: android.widget.ListAdapter = if (showApps) appsAdapter else sites
        if (list.adapter !== want) list.adapter = want
        appsAdapter.notifyDataSetChanged()
        sites.notifyDataSetChanged()
    }

    /** Tapping an app shows its sites under it; tapping again hides them. */
    private fun toggle(uid: Int) {
        if (!expanded.remove(uid)) expanded += uid
        appsAdapter.notifyDataSetChanged()
    }

    /** icon | App name
     *       | ↓ 12.0 MB  ↑ 1.1 MB
     *       | saved 3.4 MB · 15.4 MB without shrinking   (green, only if something was saved)
     *       |   example.com   6.3 MB                     (its sites, when expanded) */
    private fun appRow(a: Triple<Int, Long, Long>): android.view.View {
        val (name, icon) = AppUsage.label(this, a.first)
        val saved = AppUsage.savedOf(a.first, serverUsage?.appSaved.orEmpty())
        val text = label(size = 16f).apply {
            val b = SpannableStringBuilder(name)
            b.setSpan(StyleSpan(android.graphics.Typeface.BOLD), 0, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            val k0 = b.length
            b.append("\n↓ ${fmtBytes(a.second)}   ↑ ${fmtBytes(a.third)}")
            b.setSpan(ForegroundColorSpan(0xFF9E9E9E.toInt()), k0, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (saved > 0) {
                val s0 = b.length
                b.append("\nsaved ${fmtBytes(saved)} · ${fmtBytes(a.second + saved)} without shrinking")
                b.setSpan(ForegroundColorSpan(Col.OK), s0, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
            b.setSpan(RelativeSizeSpan(0.85f), k0, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            this.text = b
        }
        val row = android.widget.LinearLayout(this).apply {
            gravity = android.view.Gravity.CENTER_VERTICAL
            addView(android.widget.ImageView(context).apply { setImageDrawable(icon) }, android.widget.LinearLayout.LayoutParams(dp(36), dp(36)))
            addView(text, android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(10) })
        }
        return android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            setPadding(dp(4), dp(4), dp(4), dp(4))
            addView(row)
            if (a.first in expanded) addView(label(size = 14f).apply {
                // from the server, which learns the app from the phone's source address
                val list = AppUsage.sitesOf(a.first, serverUsage?.appSites.orEmpty())
                this.text = if (list.isEmpty()) "No sites known for this app yet"
                    else list.joinToString("\n") { (site, bytes) -> "$site   ${fmtBytes(bytes)}" }
                setTextColor(0xFF9E9E9E.toInt())
                setPadding(dp(46), dp(4), 0, dp(4))
            })
        }
    }

    /** "example.com   6.3 MB · 14 connections" in bold, then the kinds, largest first, smaller and grey. */
    private fun row(s: App.SiteUse): CharSequence {
        val b = SpannableStringBuilder()
        val start = b.length
        b.append("${s.name}   ${fmtBytes(s.total)} · ${s.streams} connections")
        b.setSpan(StyleSpan(android.graphics.Typeface.BOLD), start, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        val kinds = s.kinds.sortedByDescending { it.second }.joinToString(" · ") { (k, bytes, saved) ->
            "$k ${fmtBytes(bytes)}" + if (saved > 0) " (−${fmtBytes(saved)})" else ""
        }
        val k0 = b.length
        b.append("\n").append(kinds)
        b.setSpan(RelativeSizeSpan(0.85f), k0, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        b.setSpan(ForegroundColorSpan(0xFF9E9E9E.toInt()), k0, b.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        return b
    }
}
