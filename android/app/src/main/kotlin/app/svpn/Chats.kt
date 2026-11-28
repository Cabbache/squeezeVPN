package app.svpn

/** One service's chat list: matching the search (any part of the name, any case), newest first,
 *  ignored chats last. */
fun chatRows(chats: List<PChat>, service: Int, query: String, ignored: (PChat) -> Boolean): List<PChat> {
    val q = query.trim()
    return chats.filter { it.service == service && (q.isEmpty() || it.name.contains(q, ignoreCase = true)) }
        .sortedWith(compareBy<PChat> { ignored(it) }.thenByDescending { it.msgs.lastOrNull()?.seq ?: 0L })
}

/** The last message as one short line, e.g. "Sam: on my way" or "[image]". */
fun preview(c: PChat): String {
    val m = c.msgs.lastOrNull() ?: return ""
    val body = m.text.ifEmpty { "[${T.KIND_NAMES.getOrElse(m.kind) { "media" }}]" }
    val who = when {
        m.sender == 0L -> "You: "
        c.senders.size > 1 -> "${c.senderName(m.sender)}: "
        else -> ""
    }
    return (who + body).replace('\n', ' ')
}
