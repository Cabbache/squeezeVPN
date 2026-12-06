package app.svpn

import android.content.Context
import android.graphics.drawable.Drawable

/** Bytes each phone app received and sent through the VPN, since the last Reset. The WireGuard fork
 *  counts per uid from 0 at every VPN start; this keeps lasting totals in the prefs. */
object AppUsage {
    /** uid -1: DNS and anything whose app isn't known. */
    const val UNKNOWN = -1

    /** "uid:rx:tx;…" → uid to (received, sent). Malformed parts are skipped. */
    fun parse(s: String?): Map<Int, Pair<Long, Long>> =
        s.orEmpty().split(';').mapNotNull { e ->
            val f = e.split(':')
            if (f.size != 3) null else f[0].toIntOrNull()?.let { uid ->
                val rx = f[1].toLongOrNull() ?: return@mapNotNull null
                val tx = f[2].toLongOrNull() ?: return@mapNotNull null
                uid to (rx to tx)
            }
        }.toMap()

    fun format(m: Map<Int, Pair<Long, Long>>) = m.entries.joinToString("") { (uid, v) -> "$uid:${v.first}:${v.second};" }

    /** Adds what the tunnel counted since `last` to `totals`; returns the new totals and the snapshot
     *  to compare with next time. A counter below its last value means a new tunnel (counting from 0). */
    fun merge(
        totals: Map<Int, Pair<Long, Long>>, last: Map<Int, Pair<Long, Long>>, now: Map<Int, Pair<Long, Long>>,
    ): Pair<Map<Int, Pair<Long, Long>>, Map<Int, Pair<Long, Long>>> {
        val out = totals.toMutableMap()
        for ((uid, n) in now) {
            val p = last[uid] ?: (0L to 0L)
            val rx = if (n.first >= p.first) n.first - p.first else n.first
            val tx = if (n.second >= p.second) n.second - p.second else n.second
            if (rx > 0 || tx > 0) {
                val t = out[uid] ?: (0L to 0L)
                out[uid] = (t.first + rx) to (t.second + tx)
            }
        }
        return out to now
    }

    private val prefs get() = App.I.prefs

    /** Folds the running tunnel's counts into the totals and returns them. */
    @Synchronized
    fun take(ctx: Context): Map<Int, Pair<Long, Long>> {
        val totals = parse(prefs.getString("app_usage", null))
        val now = Vpn.appUsage(ctx)?.let(::parse) ?: return totals
        val (t, last) = merge(totals, parse(prefs.getString("app_usage_last", null)), now)
        prefs.edit().putString("app_usage", format(t)).putString("app_usage_last", format(last)).apply()
        return t
    }

    /** A new tunnel counts from 0 again. */
    @Synchronized
    fun tunnelStarted() = prefs.edit().remove("app_usage_last").apply()

    /** Starts from zero: what the tunnel counted so far no longer counts. */
    @Synchronized
    fun reset(ctx: Context) {
        val now = Vpn.appUsage(ctx)?.let(::parse).orEmpty()
        prefs.edit().remove("app_usage").putString("app_usage_last", format(now)).apply()
    }

    /** The per-app part at the end of a usage reply (absent from an older server): varint apps; per
     *  app: varint app (uid & 0xFFFF), varint n, n × (str site, varint bytes). */
    fun parseAppSites(rd: Rd): Map<Int, List<Pair<String, Long>>> {
        if (rd.eof()) return emptyMap()
        return (0 until rd.uv()).associate {
            val app = rd.uv().toInt()
            app to (0 until rd.uv()).map { rd.str() to rd.uv() }.sortedByDescending { it.second }
        }
    }

    /** A phone app's sites (the server knows apps by the low 16 bits of their uid). */
    fun sitesOf(uid: Int, appSites: Map<Int, List<Pair<String, Long>>>) =
        if (uid < 0) emptyList() else appSites[uid and 0xFFFF].orEmpty()

    /** What shrinking saved per app (after the per-app sites); empty from an older server. */
    fun parseAppSaved(rd: Rd): Map<Int, Long> {
        if (rd.eof()) return emptyMap()
        return (0 until rd.uv()).associate { rd.uv().toInt() to rd.uv() }
    }

    /** What shrinking saved for a phone app (matched like [sitesOf]). */
    fun savedOf(uid: Int, appSaved: Map<Int, Long>) = if (uid < 0) 0L else appSaved[uid and 0xFFFF] ?: 0L

    /** The app's name and icon for a uid; several apps sharing one uid show as "Name +2". */
    fun label(ctx: Context, uid: Int): Pair<String, Drawable?> {
        if (uid == UNKNOWN) return "DNS / system" to null
        val pm = ctx.packageManager
        val pkgs = pm.getPackagesForUid(uid).orEmpty()
        val info = pkgs.firstNotNullOfOrNull { runCatching { pm.getApplicationInfo(it, 0) }.getOrNull() }
            ?: return "app $uid (uninstalled)" to null
        val more = if (pkgs.size > 1) " +${pkgs.size - 1}" else ""
        return (info.loadLabel(pm).toString() + more) to runCatching { info.loadIcon(pm) }.getOrNull()
    }
}
