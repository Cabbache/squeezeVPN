package app.svpn

import org.junit.Assert.assertEquals
import org.junit.Test

class HttpsStateTest {
    private fun st(on: Boolean = true, ok: Long? = null, rejected: Long? = null, images: Long = 0) =
        HttpsStatus(on, ok, rejected, images)

    @Test fun noCertificate() = assertEquals(Col.BAD to "HTTPS shrinking · no certificate", httpsState(false, false, st(ok = 5)))

    @Test fun unsavedOrOffOnServer() {
        assertEquals(Col.BAD to "HTTPS shrinking · tap Save", httpsState(true, true, st(ok = 5)))
        assertEquals(Col.BAD to "HTTPS shrinking · tap Save", httpsState(true, false, st(on = false)))
    }

    @Test fun rejectedSinceLastAccepted() {
        assertEquals(Col.BAD to "HTTPS shrinking · certificate rejected", httpsState(true, false, st(rejected = 3)))
        assertEquals(Col.BAD to "HTTPS shrinking · certificate rejected", httpsState(true, false, st(ok = 60, rejected = 3)))
    }

    @Test fun working() = assertEquals(Col.OK to "HTTPS shrinking · 42 images", httpsState(true, false, st(ok = 3, rejected = 60, images = 42)))

    @Test fun unknown() {
        assertEquals(null to "HTTPS shrinking", httpsState(true, false, null))
        assertEquals(null to "HTTPS shrinking", httpsState(true, false, st()))
    }

    /** STATUS_REPLY body: u8 on, varint ok+1, varint rejected+1 (0 = never), varint images. */
    @Test fun parsesTheReply() {
        assertEquals(st(on = true, ok = 4, rejected = null, images = 300), HttpsStatus.parse(byteArrayOf(1, 5, 0, 0xAC.toByte(), 2)))
    }
}
