package app.openremote.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidPermissionsTest {

    @Test
    fun defaultSettingsKeepRelayAndUnattendedOff() {
        val defaults = AndroidSettingsState()
        assertFalse(defaults.allowRelayFallback)
        assertFalse(defaults.unattendedAccessEnabled)
        assertTrue(defaults.turnUrls.isEmpty())
    }

    @Test
    fun permissionsSerializeCleanly() {
        val perms = AndroidPermissionsState(
            viewScreen = true,
            remoteInput = false,
            fileTransfer = false,
            clipboardSync = true,
            audioStream = true
        )
        val json = perms.toJson()
        assertTrue(json.contains("\"clipboard_sync\":true"))
        assertTrue(json.contains("\"remote_input\":false"))
    }
}
