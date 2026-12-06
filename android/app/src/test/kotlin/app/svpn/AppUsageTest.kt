package app.svpn

import org.junit.Assert.assertEquals
import org.junit.Test

class AppUsageTest {
    @Test fun parsesAndSkipsJunk() {
        assertEquals(mapOf(10001 to (500L to 40L), -1 to (3L to 9L)), AppUsage.parse("10001:500:40;-1:3:9;bad;1:x:2;"))
        assertEquals(emptyMap<Int, Pair<Long, Long>>(), AppUsage.parse(null))
    }

    @Test fun formatRoundTrips() {
        val m = mapOf(10001 to (500L to 40L), -1 to (3L to 9L))
        assertEquals(m, AppUsage.parse(AppUsage.format(m)))
    }

    @Test fun addsOnlyWhatIsNewAndSurvivesATunnelRestart() {
        var totals = emptyMap<Int, Pair<Long, Long>>()
        var last = emptyMap<Int, Pair<Long, Long>>()
        fun step(now: Map<Int, Pair<Long, Long>>) { val r = AppUsage.merge(totals, last, now); totals = r.first; last = r.second }
        step(mapOf(1 to (100L to 10L)))
        step(mapOf(1 to (150L to 10L), 2 to (5L to 5L))) // +50 for app 1, app 2 new
        assertEquals(mapOf(1 to (150L to 10L), 2 to (5L to 5L)), totals)
        step(mapOf(1 to (20L to 3L))) // new tunnel: counting from 0 again
        assertEquals(170L to 13L, totals[1])
        assertEquals(5L to 5L, totals[2])
    }

    /** The per-app part of a usage reply, as the server writes it (activity.rs `usage`). */
    @Test fun parsesSitesPerApp() {
        val b = Buf().uv(2)
            .uv(10123).uv(2).str("chatgpt.example").uv(5_000_000).str("cdn.example").uv(7000)
            .uv(0x69CB).uv(1).str("work.example").uv(50)
            .toBytes()
        val m = AppUsage.parseAppSites(Rd(b))
        assertEquals(listOf("chatgpt.example" to 5_000_000L, "cdn.example" to 7000L), m[10123])
        // a work-profile uid is matched by its low 16 bits
        assertEquals(listOf("work.example" to 50L), AppUsage.sitesOf(1010123, m))
        assertEquals(emptyList<Pair<String, Long>>(), AppUsage.sitesOf(AppUsage.UNKNOWN, m))
        // an older server sends nothing after the sites
        assertEquals(emptyMap<Int, List<Pair<String, Long>>>(), AppUsage.parseAppSites(Rd(ByteArray(0))))
    }

    @Test
    fun savedPerApp() {
        val m = AppUsage.parseAppSaved(Rd(Buf().uv(2).uv(10123).uv(3_000_000).uv(0x69CB).uv(40).toBytes()))
        assertEquals(3_000_000L, AppUsage.savedOf(10123, m))
        assertEquals(40L, AppUsage.savedOf(1010123, m)) // work profile: low 16 bits
        assertEquals(0L, AppUsage.savedOf(10200, m))
        assertEquals(0L, AppUsage.savedOf(AppUsage.UNKNOWN, m))
        // an older server sends nothing after the per-app sites
        assertEquals(emptyMap<Int, Long>(), AppUsage.parseAppSaved(Rd(ByteArray(0))))
    }
}
