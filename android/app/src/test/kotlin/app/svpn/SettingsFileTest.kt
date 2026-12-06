package app.svpn

import org.junit.Assert.assertEquals
import org.junit.Test

class SettingsFileTest {
    private val v = SettingsFile.Values(
        setOf("com.chess", "app.vanadium.browser"), setOf("app.vanadium.browser"),
        true, 35, 1280, 400, 40, 0, true, false, 300, false,
    )
    private val other = SettingsFile.Values(emptySet(), emptySet(), false, 1, 80, 0, 1, 80, false, true, 0, true)

    @Test fun roundTrip() {
        val chats = listOf(SettingsFile.Chat("123@lid", "Alex \"Al\" \\ 😀", 1), SettingsFile.Chat("g1@g.us", "Spam", 2))
        val text = SettingsFile.render(v, chats, "06.12.2026 14:05")
        val (back, backChats) = SettingsFile.read(text, other)
        assertEquals(v, back)
        assertEquals(chats.sortedBy { it.name.lowercase() }, backChats)
    }

    @Test fun onlyWhatTheFileSaysChanges() {
        val (back, chats) = SettingsFile.read("[web_images]\nquality = 60 # sharper\n", v)
        assertEquals(v.copy(webQ = 60), back)
        assertEquals(emptyList<SettingsFile.Chat>(), chats)
    }

    @Test fun handEditsAndJunkDontBreakIt() {
        val text = """
            # my phone
            [vpn]
            apps = [
              "a.b",   # browser
              'c.d',
            ]
            this line is junk
            decrypt = [1, 2   # unclosed: skipped

            [app]
            free_data = true
            auto_check_s = 1_800
            future_setting = "ignored"

            [[chat]]
            id = "x@lid"
            mode = "ignored"
            [[chat]]
            name = "no id: skipped"
            mode = "muted"
        """.trimIndent()
        val (back, chats) = SettingsFile.read(text, v)
        assertEquals(v.copy(apps = setOf("a.b", "c.d"), freeData = true, autoCheck = 1800), back)
        assertEquals(listOf(SettingsFile.Chat("x@lid", "", 2)), chats)
    }
}
