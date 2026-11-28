package app.svpn

import org.junit.Assert.assertEquals
import org.junit.Test

class ChatRowsTest {
    private fun chat(idx: Int, name: String, service: Int, lastSeq: Long?) = PChat(idx, name, service).apply {
        lastSeq?.let { msgs.add(Record.Msg(it, 1, 1_700_000_000, T.KIND_TEXT, "hi", 0)) }
    }

    private val chats = listOf(
        chat(0, "Mum", T.SERVICE_WHATSAPP, 10),
        chat(1, "Climbing", T.SERVICE_SIGNAL, 50),
        chat(2, "Crypto Deals 🚀", T.SERVICE_WHATSAPP, 90),
        chat(3, "Alex", T.SERVICE_WHATSAPP, 40),
        chat(4, "Old friend", T.SERVICE_WHATSAPP, null),
    )
    private val spam = setOf(2)
    private fun names(service: Int, q: String) = chatRows(chats, service, q) { it.idx in spam }.map { it.name }

    @Test fun oneServiceNewestFirstIgnoredLast() =
        assertEquals(listOf("Alex", "Mum", "Old friend", "Crypto Deals 🚀"), names(T.SERVICE_WHATSAPP, ""))

    @Test fun otherService() = assertEquals(listOf("Climbing"), names(T.SERVICE_SIGNAL, ""))

    @Test fun searchAnyPartAnyCase() {
        assertEquals(listOf("Mum"), names(T.SERVICE_WHATSAPP, "  mU "))
        assertEquals(listOf("Old friend"), names(T.SERVICE_WHATSAPP, "FRIEND"))
        assertEquals(emptyList<String>(), names(T.SERVICE_WHATSAPP, "climb"))
    }

    @Test fun previewNamesTheSenderInGroupsAndYou() {
        val g = PChat(9, "Group", T.SERVICE_SIGNAL).apply {
            senders.addAll(listOf("Sam", "Kim"))
            msgs.add(Record.Msg(1, 2, 0, T.KIND_TEXT, "on my\nway", 0))
        }
        assertEquals("Kim: on my way", preview(g))
        g.msgs.add(Record.Msg(2, 0, 0, T.KIND_IMAGE, "", 100))
        assertEquals("You: [image]", preview(g))
    }
}
