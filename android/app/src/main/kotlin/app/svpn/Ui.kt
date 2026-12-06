package app.svpn

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

/** Tiny helpers for building framework views in code (no XML, no AndroidX). */
fun Activity.dp(v: Int) = (v * resources.displayMetrics.density).toInt()

fun Activity.vbox(vararg views: View) = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    views.forEach { addView(it) }
}

/** Every screen but the main one (and first-time setup, which has nothing to go back to) gets a back arrow. */
private fun Activity.hasBack() = this !is MainActivity && (this !is SetupActivity || App.I.provisioned)

/** The back arrow at the top left. */
fun Activity.backButton(tint: Int? = null) = iconButton(R.drawable.ic_back, "Back", tint) { finish() }

/** setContentView that keeps the content out from under the title bar, status bar, navigation bar,
 *  camera cutout and keyboard (Android 15+ draws apps edge-to-edge). */
fun Activity.show(content: View) {
    val root = if (!hasBack()) content else vbox(
        LinearLayout(this).apply { addView(backButton()) },
        content.also { it.layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f) },
    )
    val pad = dp(12)
    root.setOnApplyWindowInsetsListener { v, insets ->
        val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
        v.setPadding(i.left + pad, i.top + pad, i.right + pad, i.bottom + pad)
        WindowInsets.CONSUMED
    }
    setContentView(root)
}

fun Activity.hbox(vararg views: View) = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    views.forEach { addView(it, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)) }
}

fun Activity.button(text: String, onClick: () -> Unit) = Button(this).apply {
    this.text = text
    isAllCaps = false
    setOnClickListener { onClick() }
}

/** A button that is just an icon (res/drawable/ic_*), in the text colour unless `tint` is given. Its
 *  name shows on long-press and is read out by TalkBack. */
fun Activity.iconButton(icon: Int, name: String, tint: Int? = null, onClick: () -> Unit) = android.widget.ImageButton(this).apply {
    setImageResource(icon)
    setColorFilter(tint ?: textColor())
    contentDescription = name
    tooltipText = name
    val bg = android.util.TypedValue()
    theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, bg, true)
    setBackgroundResource(bg.resourceId)
    minimumWidth = dp(48)
    minimumHeight = dp(48)
    setOnClickListener { onClick() }
}

/** Enabled = full colour, disabled = faded (an icon has no other way to look disabled). */
fun View.enable(on: Boolean) {
    isEnabled = on
    alpha = if (on) 1f else 0.35f
}

fun Activity.label(text: String = "", size: Float = 14f) = TextView(this).apply {
    this.text = text
    textSize = size
    setPadding(dp(4), dp(6), dp(4), dp(6))
}

/** A slider over `options` with its current value as the caption above it. Starts at `value` (or the
 *  nearest option); `onChange` runs for every new position while dragging. */
fun Activity.slider(options: List<Int>, value: Int, text: (Int) -> String, onChange: (Int) -> Unit): View {
    val caption = label("", 13f)
    val bar = android.widget.SeekBar(this).apply {
        max = options.size - 1
        progress = options.indexOf(value).takeIf { it >= 0 } ?: options.indices.minBy { kotlin.math.abs(options[it] - value) }
        caption.text = text(options[progress])
        setOnSeekBarChangeListener(object : android.widget.SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(s: android.widget.SeekBar, p: Int, fromUser: Boolean) {
                caption.text = text(options[p])
                onChange(options[p])
            }
            override fun onStartTrackingTouch(s: android.widget.SeekBar) {}
            override fun onStopTrackingTouch(s: android.widget.SeekBar) {}
        })
    }
    return vbox(caption, bar)
}

fun Activity.toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()

/** Is the screen still shown? A dialog on a screen the user has left crashes the app (and the VPN with it). */
fun Activity.alive() = !isFinishing && !isDestroyed

fun Activity.fail(e: Throwable) {
    val msg = e.message ?: e.toString()
    if (alive()) AlertDialog.Builder(this).setMessage(msg).setPositiveButton("OK", null).show()
    else Toast.makeText(applicationContext, msg, Toast.LENGTH_LONG).show()
}

fun fmtBytes(n: Long) = when {
    n < 1024 -> "$n B"
    n < 1024 * 1024 -> "%.1f KB".format(n / 1024.0)
    else -> "%.1f MB".format(n / 1048576.0)
}

fun weight() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f)

/** ListView adapter over a list, rendering each item with `render`. */
class ListAdapter<T>(private val act: Activity, var items: List<T>, private val render: (T) -> CharSequence) : BaseAdapter() {
    override fun getCount() = items.size
    override fun getItem(i: Int) = items[i]
    override fun getItemId(i: Int) = i.toLong()
    override fun getView(i: Int, convert: View?, parent: ViewGroup?): View =
        ((convert as? TextView) ?: act.label(size = 16f)).apply { text = render(items[i]) }
}

const val REQ_SAVE_CA = 2

/** Fetches the CA from the server first, then lets the user pick where to save it (no storage permission
 *  needed); the result arrives as REQ_SAVE_CA. Fetching first means a failed download never leaves an
 *  empty file behind. */
fun Activity.pickCaFile() = App.I.bg({ App.I.caCert() }) { r ->
    r.onSuccess {
        startActivityForResult(
            Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/x-x509-ca-cert").putExtra(Intent.EXTRA_TITLE, "squeezevpn-ca.crt"),
            REQ_SAVE_CA,
        )
    }.onFailure { fail(it) }
}

/** Writes the already fetched CA to the picked file. */
fun Activity.writeCa(uri: Uri, done: () -> Unit) = App.I.bg({
    val der = App.I.prefs.getString("ca_der", null)?.let { android.util.Base64.decode(it, android.util.Base64.NO_WRAP) }
        ?: error("certificate not fetched")
    contentResolver.openOutputStream(uri, "wt")!!.use { it.write(der) }
}) { r -> r.onSuccess { toast("saved — now tap Install it") }.onFailure { fail(it) }; done() }

/** Android 11+ doesn't let apps install CAs: open the screen where the user does it. */
fun Activity.openCaInstall() {
    toast("Encryption & credentials → Install a certificate → CA certificate → pick squeezevpn-ca.crt")
    startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
}

/** Status dot colours: green = working, red = not working. */
object Col {
    const val OK = 0xFF2E9D46.toInt()
    const val BAD = 0xFFD32F2F.toInt()
}

/** A small filled circle right before the text (`null` = no dot, state unknown). */
fun TextView.dot(color: Int?) {
    val d = color?.let {
        val size = (10 * resources.displayMetrics.density).toInt()
        GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(it); setSize(size, size); setBounds(0, 0, size, size) }
    }
    setCompoundDrawablesRelative(d, null, null, null)
    compoundDrawablePadding = (6 * resources.displayMetrics.density).toInt()
}

/** A plain label that carries a status dot. */
fun Activity.status(text: String) = label(text, 14f)

/** Labels side by side, each as wide as its text. */
fun Activity.row(vararg views: View) = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    views.forEach { addView(it, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = dp(18) }) }
}

/** A messaging service's look in our app: our own colours and icons, loosely like the real apps (not
 *  their logos). `bg*` is the chat background, `mine*` / `other*` the message bubbles. */
enum class Svc(
    val id: Int, val title: String, val icon: Int, val bar: Int, val accent: Int,
    private val mineLight: Long, private val mineDark: Long, val mineTextWhite: Boolean,
    private val otherLight: Long, private val otherDark: Long, private val bgLight: Long, private val bgDark: Long,
) {
    WHATSAPP(T.SERVICE_WHATSAPP, "WhatsApp", R.drawable.ic_svc_whatsapp, 0xFF008069.toInt(), 0xFF25D366.toInt(),
        0xFFD9FDD3, 0xFF005C4B, false, 0xFFFFFFFF, 0xFF202C33, 0xFFEFEAE2, 0xFF0B141A),
    SIGNAL(T.SERVICE_SIGNAL, "Signal", R.drawable.ic_svc_signal, 0xFF3A76F0.toInt(), 0xFF3A76F0.toInt(),
        0xFF3A76F0, 0xFF3A76F0, true, 0xFFE9E9EB, 0xFF2A2A2D, 0xFFFFFFFF, 0xFF121212);

    fun mine(dark: Boolean) = (if (dark) mineDark else mineLight).toInt()
    fun other(dark: Boolean) = (if (dark) otherDark else otherLight).toInt()
    fun bg(dark: Boolean) = (if (dark) bgDark else bgLight).toInt()

    companion object {
        fun of(id: Int) = entries.firstOrNull { it.id == id } ?: WHATSAPP
    }
}

fun android.content.Context.isDark() =
    (resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) == android.content.res.Configuration.UI_MODE_NIGHT_YES

/** Text colour that reads on the app's own background (light or dark). */
fun android.content.Context.textColor() = if (isDark()) 0xFFECECEC.toInt() else 0xFF111111.toInt()
fun android.content.Context.greyText() = if (isDark()) 0xFF9AA0A6.toInt() else 0xFF667781.toInt()
/** A raised surface on the app's background (tiles, the message box). */
fun android.content.Context.surface() = if (isDark()) 0xFF2A2C2F.toInt() else 0xFFF0F2F5.toInt()

fun Activity.rounded(color: Int, radiusDp: Int) = GradientDrawable().apply { setColor(color); cornerRadius = dp(radiusDp).toFloat() }

/** A round avatar with the name's first letter. */
fun Activity.avatar(name: String, color: Int, sizeDp: Int = 46) = TextView(this).apply {
    text = name.trim().firstOrNull { it.isLetterOrDigit() }?.uppercase() ?: "?"
    setTextColor(0xFFFFFFFF.toInt())
    textSize = 18f
    gravity = android.view.Gravity.CENTER
    background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(color) }
    layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp))
}

/** A small round count ("3") in `color`. */
fun Activity.badge(color: Int) = TextView(this).apply {
    setTextColor(0xFFFFFFFF.toInt())
    textSize = 12f
    gravity = android.view.Gravity.CENTER
    minWidth = dp(22)
    setPadding(dp(6), dp(1), dp(6), dp(1))
    background = rounded(color, 11)
}

/** A coloured bar with a bold white title and optional views on the right (like the apps' top bars). */
fun Activity.header(color: Int, title: String, vararg actions: View) = LinearLayout(this).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = android.view.Gravity.CENTER_VERTICAL
    setBackgroundColor(color)
    if (hasBack()) addView(backButton(0xFFFFFFFF.toInt()))
    addView(TextView(context).apply {
        text = title
        setTextColor(0xFFFFFFFF.toInt())
        textSize = 20f
        setTypeface(typeface, android.graphics.Typeface.BOLD)
        maxLines = 1
        ellipsize = android.text.TextUtils.TruncateAt.END
    }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    actions.forEach { addView(it) }
}

/** Like `show`, for screens with a coloured header: the header reaches under the status bar, the body
 *  keeps clear of the navigation bar and keyboard. */
fun Activity.showWithHeader(header: View, body: View, bodyBg: Int? = null) {
    val root = vbox(header, body.also { it.layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f) })
    bodyBg?.let { body.setBackgroundColor(it) }
    val pad = dp(12)
    root.setOnApplyWindowInsetsListener { _, insets ->
        val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
        header.setPadding(i.left + pad, i.top + pad, i.right + pad, pad)
        body.setPadding(i.left, 0, i.right, i.bottom)
        WindowInsets.CONSUMED
    }
    setContentView(root)
}

/** "14:05" today, "26.11" this year, "26.11.2025" before. */
fun shortTime(ts: Long, now: Long = System.currentTimeMillis() / 1000): String {
    val tz = java.util.TimeZone.getDefault()
    val day = { t: Long -> java.text.SimpleDateFormat("yyyyMMdd", java.util.Locale.ROOT).apply { timeZone = tz }.format(java.util.Date(t * 1000)) }
    val f = when {
        day(ts) == day(now) -> "HH:mm"
        day(ts).take(4) == day(now).take(4) -> "dd.MM"
        else -> "dd.MM.yyyy"
    }
    return java.text.SimpleDateFormat(f, java.util.Locale.ROOT).apply { timeZone = tz }.format(java.util.Date(ts * 1000))
}
